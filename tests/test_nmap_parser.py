"""Tests for app/parsers/nmap_parser.py. Run with: python -m pytest -v"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import main as cli
from app.core.scope import AuthorizedScope
from app.engines.analyzer import analyze_data
from app.parsers.nmap_parser import NmapParseError, parse_nmap_xml

# Mirrors the layout real Nmap writes (including the DOCTYPE line).
NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///C:/Program Files (x86)/Nmap/nmap.xsl" type="text/xsl"?>
<!-- Nmap 7.93 scan initiated -->
<nmaprun scanner="nmap" args="nmap -sT -Pn -p 1-1024 --open -oX out.xml 127.0.0.1" start="1796898480" version="7.93" xmloutputversion="1.05">
<host starttime="1796898480" endtime="1796898481">
<status state="up" reason="user-set" reason_ttl="0"/>
<address addr="127.0.0.1" addrtype="ipv4"/>
<hostnames><hostname name="localhost" type="user"/></hostnames>
<ports>
<extraports state="closed" count="1019"><extrareasons reason="conn-refused" count="1019"/></extraports>
<port protocol="tcp" portid="110"><state state="open" reason="syn-ack" reason_ttl="0"/><service name="pop3" method="table" conf="3"/></port>
<port protocol="tcp" portid="135"><state state="open" reason="syn-ack" reason_ttl="0"/><service name="msrpc" method="table" conf="3"/></port>
<port protocol="tcp" portid="445"><state state="open" reason="syn-ack" reason_ttl="0"/><service name="microsoft-ds" method="table" conf="3"/></port>
<port protocol="tcp" portid="8080"><state state="open" reason="syn-ack" reason_ttl="0"/></port>
<port protocol="tcp" portid="22"><state state="closed" reason="conn-refused" reason_ttl="0"/><service name="ssh" method="table" conf="3"/></port>
<port protocol="tcp" portid="23"><state state="filtered" reason="no-response" reason_ttl="0"/></port>
</ports>
</host>
<runstats><finished time="1796898481"/></runstats>
</nmaprun>
"""


def write_xml(tmp_path: Path, content: str, name: str = "scan.xml") -> Path:
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    return path


@pytest.fixture()
def scope() -> AuthorizedScope:
    return AuthorizedScope(["127.0.0.1"])


# ---------- normal parsing ----------
def test_parses_only_open_ports(tmp_path: Path, scope: AuthorizedScope) -> None:
    data = parse_nmap_xml(write_xml(tmp_path, NMAP_XML), scope)
    ids = [v["id"] for v in data["vulnerabilities"]]
    assert ids == [
        "NMAP-127.0.0.1-tcp-110",
        "NMAP-127.0.0.1-tcp-135",
        "NMAP-127.0.0.1-tcp-445",
        "NMAP-127.0.0.1-tcp-8080",
    ]  # closed (22) and filtered (23) ports are ignored


def test_metadata(tmp_path: Path, scope: AuthorizedScope) -> None:
    meta = parse_nmap_xml(write_xml(tmp_path, NMAP_XML), scope)["scan_metadata"]
    assert meta["target"] == "127.0.0.1"
    assert meta["scanner"] == "Nmap 7.93"
    assert meta["scan_date"].startswith("2026-")


def test_severity_mapping(tmp_path: Path, scope: AuthorizedScope) -> None:
    findings = parse_nmap_xml(write_xml(tmp_path, NMAP_XML), scope)["vulnerabilities"]
    severity = {v["id"].rsplit("-", 1)[1]: v["severity"] for v in findings}
    assert severity == {"110": "Low", "135": "Low", "445": "Medium", "8080": "Info"}


def test_description_is_honest_about_evidence(tmp_path: Path, scope: AuthorizedScope) -> None:
    findings = parse_nmap_xml(write_xml(tmp_path, NMAP_XML), scope)["vulnerabilities"]
    text = findings[2]["description"]
    assert "not a confirmed vulnerability" in text
    assert "guess based on the port number" in text


def test_structured_fields(tmp_path: Path, scope: AuthorizedScope) -> None:
    smb = parse_nmap_xml(write_xml(tmp_path, NMAP_XML), scope)["vulnerabilities"][2]
    assert smb["confidence"] == "High"
    assert "state: open (reason: syn-ack)" in smb["evidence"]
    assert "method: table" in smb["evidence"]
    assert "firewall" in smb["recommendation"]
    assert "cwe_id" not in smb  # an open port is not a weakness type


def test_output_passes_analyzer_validation(tmp_path: Path, scope: AuthorizedScope) -> None:
    result = analyze_data(parse_nmap_xml(write_xml(tmp_path, NMAP_XML), scope))
    assert result.summary["total_findings"] == 4
    assert result.vulnerabilities[0].title.startswith("Open port 445")  # Medium first
    assert result.summary["total_risk_score"] == 4 + 1 + 1 + 0


def test_host_down_is_skipped(tmp_path: Path) -> None:
    xml = NMAP_XML.replace('<status state="up"', '<status state="down"')
    data = parse_nmap_xml(write_xml(tmp_path, xml))
    assert data["vulnerabilities"] == []


def test_no_open_ports(tmp_path: Path, scope: AuthorizedScope) -> None:
    xml = "<nmaprun><host><status state='up'/><address addr='127.0.0.1' addrtype='ipv4'/></host></nmaprun>"
    assert parse_nmap_xml(write_xml(tmp_path, xml), scope)["vulnerabilities"] == []


# ---------- scope enforcement ----------
def test_out_of_scope_host_refuses_whole_report(tmp_path: Path) -> None:
    other = AuthorizedScope(["192.168.56.0/24"])
    with pytest.raises(NmapParseError, match="not in the authorized scope"):
        parse_nmap_xml(write_xml(tmp_path, NMAP_XML), other)


# ---------- hostile / broken input ----------
def test_entity_expansion_bomb_rejected(tmp_path: Path) -> None:
    xml = (
        '<?xml version="1.0"?><!DOCTYPE nmaprun [<!ENTITY a "aaaaaaaaaa">'
        '<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;">]><nmaprun><host>&b;</host></nmaprun>'
    )
    with pytest.raises(NmapParseError, match="Unsafe XML"):
        parse_nmap_xml(write_xml(tmp_path, xml))


def test_external_entity_rejected(tmp_path: Path) -> None:
    xml = (
        '<?xml version="1.0"?><!DOCTYPE nmaprun [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
        "<nmaprun>&x;</nmaprun>"
    )
    with pytest.raises(NmapParseError, match="Unsafe XML"):
        parse_nmap_xml(write_xml(tmp_path, xml))


def test_malformed_xml_rejected(tmp_path: Path) -> None:
    with pytest.raises(NmapParseError, match="Invalid XML"):
        parse_nmap_xml(write_xml(tmp_path, "<nmaprun><host>"))


def test_wrong_root_element_rejected(tmp_path: Path) -> None:
    with pytest.raises(NmapParseError, match="Not an Nmap"):
        parse_nmap_xml(write_xml(tmp_path, "<html></html>"))


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(NmapParseError, match="not found"):
        parse_nmap_xml(tmp_path / "nope.xml")


def test_wrong_extension(tmp_path: Path) -> None:
    with pytest.raises(NmapParseError, match=".xml"):
        parse_nmap_xml(write_xml(tmp_path, NMAP_XML, "scan.txt"))


@pytest.mark.parametrize("portid", ["abc", "0", "70000", ""])
def test_bad_port_numbers_rejected(tmp_path: Path, portid: str) -> None:
    xml = NMAP_XML.replace('portid="110"', f'portid="{portid}"')
    with pytest.raises(NmapParseError):
        parse_nmap_xml(write_xml(tmp_path, xml))


def test_bad_ip_rejected(tmp_path: Path) -> None:
    xml = NMAP_XML.replace('addr="127.0.0.1"', 'addr="999.1.1.1"')
    with pytest.raises(NmapParseError, match="Invalid IP"):
        parse_nmap_xml(write_xml(tmp_path, xml))


def test_banner_text_is_sanitized(tmp_path: Path, scope: AuthorizedScope) -> None:
    # Newline (fake log line) and U+202E (right-to-left override) are legal in
    # XML, so the sanitizer - not the XML parser - must remove them.
    evil = "pop3&#10;FAKE LOG LINE&#x202E;"
    xml = NMAP_XML.replace('name="pop3"', f'name="{evil}"')
    findings = parse_nmap_xml(write_xml(tmp_path, xml), scope)["vulnerabilities"]
    title = findings[0]["title"]
    assert title == "Open port 110/tcp (pop3FAKE LOG LINE)"
    assert all(" " <= ch <= "~" for ch in title)


# ---------- command line ----------
def test_cli_with_nmap_xml(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    scope_file = tmp_path / "assets.json"
    scope_file.write_text(json.dumps({"authorized_assets": ["127.0.0.1"]}), encoding="utf-8")
    xml = write_xml(tmp_path, NMAP_XML)
    code = cli.main([str(xml), "--json"], log_dir=tmp_path / "logs", scope_file=scope_file)
    data = json.loads(capsys.readouterr().out)
    assert code == 0
    assert data["summary"]["total_findings"] == 4


def test_cli_refuses_out_of_scope_xml(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    scope_file = tmp_path / "assets.json"
    scope_file.write_text(json.dumps({"authorized_assets": ["192.168.56.0/24"]}), encoding="utf-8")
    xml = write_xml(tmp_path, NMAP_XML)
    code = cli.main([str(xml)], log_dir=tmp_path / "logs", scope_file=scope_file)
    assert code == 1
    assert "not in the authorized scope" in capsys.readouterr().err
    