from __future__ import annotations

import ssl
import subprocess
import time
from pathlib import Path

import grpc
import pytest
from test_security_grpc import receiver as grpc_receiver
from test_security_grpc import transport as grpc_transport
from test_security_http import receiver as http_receiver
from test_security_http import transport as http_transport
from test_security_http import vector


@pytest.fixture(scope="module")
def certificates(
    tmp_path_factory: pytest.TempPathFactory,
) -> tuple[Path, Path]:
    directory = tmp_path_factory.mktemp("security-tls")
    cert, key = directory / "cert.pem", directory / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
            "-keyout",
            str(key),
            "-out",
            str(cert),
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


def test_https_custom_ca_and_mutual_tls(
    certificates: tuple[Path, Path],
) -> None:
    cert, key = certificates
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    tls.load_verify_locations(cert)
    tls.verify_mode = ssl.CERT_REQUIRED
    request = vector("finding-full")
    with http_receiver(tls=tls) as (endpoint, received):
        client = http_transport(
            endpoint,
            request.context,
            ca_file=str(cert),
            cert_file=str(cert),
            key_file=str(key),
        )
        try:
            assert not client.export_findings(
                request.findings, time.monotonic() + 2
            ).failed
            assert received[0][2] == request
        finally:
            client.close()


def test_grpc_custom_ca_and_mutual_tls(
    certificates: tuple[Path, Path],
) -> None:
    cert, key = certificates
    credentials = grpc.ssl_server_credentials(
        ((key.read_bytes(), cert.read_bytes()),),
        root_certificates=cert.read_bytes(),
        require_client_auth=True,
    )
    request = vector("finding-full")
    with grpc_receiver(credentials=credentials) as (endpoint, received):
        client = grpc_transport(
            endpoint,
            request.context,
            ca_file=str(cert),
            cert_file=str(cert),
            key_file=str(key),
        )
        try:
            assert not client.export_findings(
                request.findings, time.monotonic() + 2
            ).failed
            assert received[0][0] == request
        finally:
            client.close()
