"""Tests for security headers and the local certificate helper."""

from __future__ import annotations

import ssl
from pathlib import Path

from cryptography import x509
from fastapi.testclient import TestClient

from app.api import main as api
from app.api.main import create_app
from make_dev_cert import main as make_cert


def test_health_has_every_security_header(tmp_path: Path) -> None:
    client = TestClient(create_app(db_path=tmp_path / "h.db"))
    response = client.get("/health")
    for name, value in api.SECURITY_HEADERS.items():
        assert response.headers[name.lower()] == value


def test_error_responses_also_have_security_headers(tmp_path: Path) -> None:
    client = TestClient(create_app(db_path=tmp_path / "h.db"))
    response = client.get("/analyses")  # 401: no key
    assert response.status_code == 401
    for name, value in api.SECURITY_HEADERS.items():
        assert response.headers[name.lower()] == value


def test_certificate_helper_writes_a_usable_pair(tmp_path: Path) -> None:
    assert make_cert(tmp_path) == 0
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tmp_path / "localhost.crt", tmp_path / "localhost.key")


def test_certificate_is_valid_for_localhost(tmp_path: Path) -> None:
    make_cert(tmp_path)
    certificate = x509.load_pem_x509_certificate((tmp_path / "localhost.crt").read_bytes())
    names = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "localhost" in names.get_values_for_type(x509.DNSName)
    