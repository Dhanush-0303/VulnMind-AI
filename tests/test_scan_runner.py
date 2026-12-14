"""Tests for the safe scan runner. No Nmap, no network: the executor and DNS are faked."""

from __future__ import annotations

import json
import logging
import socket
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.core.ownership import TargetRegistry
from app.core.scope import ScopeError, TargetNotAuthorizedError
from app.engines import scan_runner
from app.engines.scan_runner import (
    PROFILES,
    ScanBusyError,
    ScanError,
    ScanRefusedError,
    ScanRunner,
    ScanTimeoutError,
)
from app.parsers.nmap_parser import NmapParseError

HOST = "shop.example.com"


def nmap_xml(addresses: list[str], ports: tuple[int, ...] = (22,)) -> str:
    hosts = ""
    for address in addresses:
        port_xml = "".join(
            f'<port protocol="tcp" portid="{p}"><state state="open" reason="syn-ack"/>'
            f'<service name="svc" method="table"/></port>'
            for p in ports
        )
        hosts += (
            f'<host><status state="up"/><address addr="{address}" addrtype="ipv4"/>'
            f"<ports>{port_xml}</ports></host>"
        )
    return f'<?xml version="1.0"?><nmaprun scanner="nmap" version="7.93" start="1700000000">{hosts}</nmaprun>'


def resolver_for(*addresses: str):
    def resolver(host, port, family=0, type=0):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, 0)) for a in addresses]

    return resolver


def verified_registry(tmp_path: Path, owner: int = 1, host: str = HOST) -> TargetRegistry:
    holder: dict[str, str] = {}
    registry = TargetRegistry(tmp_path / "targets.db", fetcher=lambda h: holder["token"])
    holder["token"] = registry.register(owner, host).token
    registry.verify(owner, host)
    return registry


def make_runner(tmp_path: Path, registry: TargetRegistry, executor, resolver=None, **kwargs) -> ScanRunner:
    scope = tmp_path / "scope.json"
    scope.write_text(json.dumps({"authorized_assets": ["127.0.0.1"]}), encoding="utf-8")
    return ScanRunner(
        registry,
        scope_file=scope,
        executor=executor,
        resolver=resolver or resolver_for("8.8.8.8"),
        nmap_path="nmap-test",
        **kwargs,
    )


def never_called(command, timeout):
    raise AssertionError("Nmap must not be started.")


def test_verified_domain_is_scanned_with_a_fixed_command(tmp_path) -> None:
    seen = {}

    def executor(command, timeout):
        seen["command"], seen["timeout"] = command, timeout
        return nmap_xml(["8.8.8.8"], (22, 23))

    runner = make_runner(tmp_path, verified_registry(tmp_path), executor)
    outcome = runner.run(1, "Shop.Example.com", "quick")

    assert seen["command"] == ["nmap-test", *PROFILES["quick"].nmap_args, "-oX", "-", "8.8.8.8"]
    assert "--script" not in seen["command"]
    assert seen["timeout"] == PROFILES["quick"].timeout_seconds
    assert outcome.addresses == ("8.8.8.8",)
    assert outcome.basis == "verified-domain"
    assert outcome.result.summary["total_findings"] == 2


def test_unverified_domain_is_refused(tmp_path) -> None:
    registry = TargetRegistry(tmp_path / "t.db", fetcher=lambda h: "")
    registry.register(1, HOST)  # claimed but never verified
    runner = make_runner(tmp_path, registry, never_called)
    with pytest.raises(TargetNotAuthorizedError):
        runner.run(1, HOST, "quick")


def test_another_users_verification_does_not_count(tmp_path) -> None:
    runner = make_runner(tmp_path, verified_registry(tmp_path, owner=1), never_called)
    with pytest.raises(TargetNotAuthorizedError):
        runner.run(2, HOST, "quick")


@pytest.mark.parametrize("profile", ["deep", "quick; calc", "", "--script=vuln"])
def test_only_named_profiles_are_accepted(tmp_path, profile) -> None:
    runner = make_runner(tmp_path, verified_registry(tmp_path), never_called)
    with pytest.raises(ScanError):
        runner.run(1, HOST, profile)


def test_domain_resolving_to_private_address_is_refused(tmp_path) -> None:
    runner = make_runner(tmp_path, verified_registry(tmp_path), never_called, resolver=resolver_for("10.0.0.5"))
    with pytest.raises(ScanRefusedError):
        runner.run(1, HOST, "quick")


def test_domain_with_many_addresses_is_refused(tmp_path) -> None:
    resolver = resolver_for("8.8.8.8", "8.8.4.4", "1.1.1.1")
    runner = make_runner(tmp_path, verified_registry(tmp_path), never_called, resolver=resolver)
    with pytest.raises(ScanRefusedError):
        runner.run(1, HOST, "quick")


def test_lab_address_in_scope_file_can_be_scanned(tmp_path) -> None:
    runner = make_runner(
        tmp_path, verified_registry(tmp_path), lambda c, t: nmap_xml(["127.0.0.1"], (135,))
    )
    outcome = runner.run(1, "127.0.0.1", "quick")
    assert outcome.basis == "authorized-asset"
    assert outcome.addresses == ("127.0.0.1",)


def test_ip_outside_scope_file_is_refused(tmp_path) -> None:
    runner = make_runner(tmp_path, verified_registry(tmp_path), never_called)
    with pytest.raises(ScopeError):
        runner.run(1, "8.8.8.8", "quick")


def test_ranges_are_refused(tmp_path) -> None:
    runner = make_runner(tmp_path, verified_registry(tmp_path), never_called)
    with pytest.raises(ScanRefusedError):
        runner.run(1, "127.0.0.0/24", "quick")


def test_ip_scanning_can_be_switched_off(tmp_path) -> None:
    runner = make_runner(tmp_path, verified_registry(tmp_path), never_called, allow_authorized_assets=False)
    with pytest.raises(ScanRefusedError):
        runner.run(1, "127.0.0.1", "quick")


def test_hourly_limit(tmp_path) -> None:
    runner = make_runner(
        tmp_path, verified_registry(tmp_path), lambda c, t: nmap_xml(["8.8.8.8"]), scans_per_hour=2
    )
    runner.run(1, HOST, "quick")
    runner.run(1, HOST, "quick")
    with pytest.raises(ScanBusyError):
        runner.run(1, HOST, "quick")


def test_only_one_scan_at_a_time_per_user(tmp_path) -> None:
    holder: dict = {}
    seen: dict = {}

    def executor(command, timeout):
        try:
            holder["runner"].run(1, HOST, "quick")
        except ScanBusyError as exc:
            seen["error"] = exc
        return nmap_xml(["8.8.8.8"])

    runner = make_runner(tmp_path, verified_registry(tmp_path), executor)
    holder["runner"] = runner
    runner.run(1, HOST, "quick")
    assert "error" in seen


def test_failed_scan_frees_the_slot(tmp_path) -> None:
    calls = {"count": 0}

    def executor(command, timeout):
        calls["count"] += 1
        if calls["count"] == 1:
            raise ScanTimeoutError("too slow")
        return nmap_xml(["8.8.8.8"])

    runner = make_runner(tmp_path, verified_registry(tmp_path), executor)
    with pytest.raises(ScanTimeoutError):
        runner.run(1, HOST, "quick")
    assert runner.run(1, HOST, "quick").addresses == ("8.8.8.8",)


def test_output_for_other_addresses_is_rejected(tmp_path) -> None:
    runner = make_runner(tmp_path, verified_registry(tmp_path), lambda c, t: nmap_xml(["8.8.4.4"]))
    with pytest.raises(NmapParseError):
        runner.run(1, HOST, "quick")


def test_missing_nmap_gives_a_clear_error(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(scan_runner.shutil, "which", lambda name: None)
    monkeypatch.setattr(scan_runner, "WINDOWS_NMAP_PATHS", ())
    scope = tmp_path / "scope.json"
    scope.write_text(json.dumps({"authorized_assets": ["127.0.0.1"]}), encoding="utf-8")
    runner = ScanRunner(
        verified_registry(tmp_path), scope_file=scope, executor=never_called, resolver=resolver_for("8.8.8.8")
    )
    with pytest.raises(ScanError, match="not installed"):
        runner.run(1, HOST, "quick")


def test_default_executor_runs_without_a_shell(monkeypatch) -> None:
    captured = {}

    def fake_run(command, **kwargs):
        captured["command"], captured["kwargs"] = command, kwargs
        return SimpleNamespace(returncode=0, stdout=b"<nmaprun/>", stderr=b"")

    monkeypatch.setattr(scan_runner.subprocess, "run", fake_run)
    assert scan_runner.run_command(["nmap", "-oX", "-", "8.8.8.8"], 30) == "<nmaprun/>"
    assert isinstance(captured["command"], list)
    assert captured["kwargs"]["shell"] is False
    assert captured["kwargs"]["timeout"] == 30


def test_default_executor_timeout_and_failure(monkeypatch) -> None:
    def timeout_run(command, **kwargs):
        raise subprocess.TimeoutExpired(command, 1)

    monkeypatch.setattr(scan_runner.subprocess, "run", timeout_run)
    with pytest.raises(ScanTimeoutError):
        scan_runner.run_command(["nmap"], 1)

    monkeypatch.setattr(
        scan_runner.subprocess,
        "run",
        lambda command, **kwargs: SimpleNamespace(returncode=1, stdout=b"", stderr=b"boom"),
    )
    with pytest.raises(ScanError):
        scan_runner.run_command(["nmap"], 1)


def test_scan_is_audit_logged(tmp_path, caplog) -> None:
    runner = make_runner(tmp_path, verified_registry(tmp_path), lambda c, t: nmap_xml(["8.8.8.8"]))
    with caplog.at_level(logging.INFO, logger="vulnmind.audit"):
        runner.run(1, HOST, "quick")
    assert "scan_started" in caplog.text and "scan_finished" in caplog.text
    