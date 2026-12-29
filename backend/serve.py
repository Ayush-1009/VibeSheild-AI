"""TLS for local Compose. Deployments can mount their own certificate and key."""
import ipaddress
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

cert = Path("/tls/cert.pem")
key = Path("/tls/key.pem")


def local_certificate():
    now = datetime.now(timezone.utc)
    private = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(private.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=90))
        .add_extension(x509.SubjectAlternativeName([
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
        ]), critical=False)
        .sign(private, hashes.SHA256())
    )
    key.parent.mkdir(exist_ok=True)
    with key.open("xb") as output:
        key.chmod(0o600)
        output.write(private.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ))
    cert.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))


if __name__ == "__main__":
    if os.getenv("LOCAL_TLS") == "1":
        if not cert.exists() and not key.exists():
            local_certificate()
    uvicorn.run("config.asgi:application", host="0.0.0.0", port=8000,
                ssl_certfile=str(cert), ssl_keyfile=str(key), proxy_headers=False)
