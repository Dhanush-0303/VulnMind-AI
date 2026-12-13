"""Create a self-signed certificate for LOCAL HTTPS testing (Phase 6, Day 19).

Usage:
    python make_dev_cert.py

Writes certs\\localhost.crt and certs\\localhost.key. A self-signed certificate is
not trusted by browsers or curl, which is expected for local testing. Do not use
it on a real server: use a certificate from a trusted certificate authority.
"""

from __future__ import annotations

import ipaddress
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

PROJECT_ROOT = Path(__file__).resolve().parent
CERT_DIR = PROJECT_ROOT / "certs"
VALID_DAYS = 30


def main(cert_dir: Path = CERT_DIR) -> int:
    """Write a key and certificate pair into cert_dir and return an exit code."""
    cert_dir.mkdir(parents=True, exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=VALID_DAYS))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    key_path = cert_dir / "localhost.key"
    cert_path = cert_dir / "localhost.crt"
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    print(f"Wrote {cert_path} and {key_path} (valid {VALID_DAYS} days).")
    print("Keep the .key file private. The certs folder is gitignored.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
    