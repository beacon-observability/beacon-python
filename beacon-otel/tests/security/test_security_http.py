from __future__ import annotations

import gzip
import json
import ssl
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from beacon_security.exporter import Exporter
from beacon_security.proto.beacon.security.v1 import export_pb2 as pb
from beacon_security.transport import Settings
from beacon_security.transport.http import HttpProtobufTransport, retry_after

VECTORS = Path(__file__).parent / "fixtures/wire-v1"
MANIFEST = json.loads((VECTORS / "manifest.json").read_text())


def vector(name: str) -> Any:
    cls = (
        pb.ExportFindingsRequest
        if name.startswith("finding")
        else pb.PublishSbomRequest
    )
    return cls.FromString((VECTORS / name / "request.bin").read_bytes())


@contextmanager
def receiver(
    plans: list | None = None, *, tls: ssl.SSLContext | None = None
) -> Iterator[tuple[str, list]]:
    received = []
    plans = plans if plans is not None else []

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self) -> None:
            data = self.rfile.read(int(self.headers["Content-Length"]))
            if self.headers.get("Content-Encoding") == "gzip":
                data = gzip.decompress(data)
            cls = (
                pb.ExportFindingsRequest
                if self.path.endswith("/findings")
                else pb.PublishSbomRequest
            )
            request = cls.FromString(data)
            received.append(
                (self.path, dict(self.headers), request, time.monotonic())
            )
            status, response, headers = (
                plans.pop(0) if plans else (200, b"", {})
            )
            if callable(response):
                response = response(request)
            if hasattr(response, "SerializeToString"):
                response = response.SerializeToString()
            self.send_response(status)
            self.send_header(
                "Content-Type",
                headers.pop("Content-Type", "application/x-protobuf"),
            )
            self.send_header(
                "Content-Length",
                headers.pop("Content-Length", str(len(response))),
            )
            for key, value in headers.items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(response)

        def log_message(self, *_args: Any) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    if tls is not None:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
    worker = threading.Thread(
        target=lambda: server.serve_forever(poll_interval=0.01), daemon=True
    )
    worker.start()
    try:
        yield (
            f"{'https' if tls else 'http'}://127.0.0.1:{server.server_port}",
            received,
        )
    finally:
        server.shutdown()
        server.server_close()
        worker.join(2)


def transport(
    endpoint: str, context: Any, **settings: Any
) -> HttpProtobufTransport:
    configured = replace(
        Settings.load(),
        mode="http",
        findings_endpoint=endpoint + "/v1/security/findings",
        sbom_endpoint=endpoint + "/v1/security/sbom/snapshots",
        initial_backoff=0.001,
        max_backoff=0.002,
        **settings,
    )
    return HttpProtobufTransport(configured, context, lambda: None)


@pytest.mark.parametrize(
    "entry", MANIFEST["vectors"], ids=lambda entry: entry["name"]
)
def test_http_shared_wire_vectors(entry: dict) -> None:
    request = vector(entry["name"])
    from google.protobuf.json_format import ParseDict

    response_cls = (
        pb.ExportFindingsResponse
        if isinstance(request, pb.ExportFindingsRequest)
        else pb.PublishSbomResponse
    )
    response = ParseDict(
        json.loads((VECTORS / entry["name"] / "response.json").read_text()),
        response_cls(),
    )
    with receiver([(200, response, {})]) as (endpoint, received):
        client = transport(
            endpoint,
            request.context,
            headers=(("authorization", "Bearer test"),),
        )
        try:
            result = (
                client.export_findings(request.findings, time.monotonic() + 2)
                if isinstance(request, pb.ExportFindingsRequest)
                else client.publish_sbom(
                    request.snapshot, time.monotonic() + 2
                )
            )
            assert bool(result.failed) == (not entry["valid"])
            assert len(received) == 1
            path, headers, decoded, _ = received[0]
            request.DiscardUnknownFields()
            decoded.DiscardUnknownFields()
            assert decoded == request
            assert set(result.failed) == {
                row.event_id for row in response.partial_success.rejected
            }
            assert (
                headers["Content-Type"]
                == headers["Accept"]
                == "application/x-protobuf"
            )
            assert headers["Content-Encoding"] == "gzip"
            assert headers["authorization"] == "Bearer test"
            assert headers["User-Agent"].startswith("beacon-python/")
            assert path == (
                "/v1/security/findings"
                if isinstance(request, pb.ExportFindingsRequest)
                else "/v1/security/sbom/snapshots"
            )
        finally:
            client.close()


def test_partial_success_retries_only_retryable_ids_and_honors_hint() -> None:
    request = vector("finding-multiple")
    rejected = pb.ExportFindingsResponse(
        partial_success=pb.PartialSuccess(
            rejected_events=2,
            rejected=[
                pb.RejectedEvent(
                    event_id=request.findings[0].event_id, retryable=True
                ),
                pb.RejectedEvent(
                    event_id=request.findings[1].event_id, retryable=False
                ),
            ],
            retry_after_ms=30,
        )
    )
    with receiver([(200, rejected, {})]) as (endpoint, received):
        client = transport(endpoint, request.context)
        try:
            result = client.export_findings(
                request.findings, time.monotonic() + 2
            )
            assert result.failed == {
                request.findings[1].event_id: "receiver_rejected"
            }
            assert len(received) == 2
            assert [f.event_id for f in received[1][2].findings] == [
                request.findings[0].event_id
            ]
            assert received[1][2].findings[0] == request.findings[0]
            assert received[1][3] - received[0][3] >= 0.025
        finally:
            client.close()


@pytest.mark.parametrize("status", [429, 503])
def test_http_retry_after(status: int) -> None:
    request = vector("finding-minimal")
    with receiver([(status, b"busy", {"Retry-After": "0.03"})]) as (
        endpoint,
        received,
    ):
        client = transport(endpoint, request.context)
        try:
            result = client.export_findings(
                request.findings, time.monotonic() + 2
            )
            assert not result.failed and result.attempts == 2
            assert received[1][3] - received[0][3] >= 0.025
            assert received[1][2] == received[0][2]
        finally:
            client.close()


@pytest.mark.parametrize("status", [400, 401, 403, 404, 415, 501])
def test_http_nonretryable_failures(status: int) -> None:
    request = vector("finding-minimal")
    with receiver([(status, b"", {})]) as (endpoint, received):
        client = transport(endpoint, request.context)
        try:
            result = client.export_findings(
                request.findings, time.monotonic() + 2
            )
            assert result.failed == {
                request.findings[0].event_id: f"http_{status}"
            }
            assert len(received) == 1
        finally:
            client.close()


@pytest.mark.parametrize("length", [0, 17])
def test_http_empty_reply_requires_complete_framing(length: int) -> None:
    request = vector("finding-multiple")
    headers = {"Content-Length": str(length), "Connection": "close"}
    with receiver([(200, b"", headers)]) as (endpoint, received):
        client = transport(endpoint, request.context)
        try:
            result = client.export_findings(
                request.findings, time.monotonic() + 2
            )
            assert len(received) == 1
            assert len(result.failed) == (2 if length else 0)
        finally:
            client.close()


@pytest.mark.parametrize(("attempts", "hint"), [(1, "0"), (3, "60")])
def test_split_respects_attempts_and_server_hint(
    attempts: int, hint: str
) -> None:
    request = vector("finding-multiple")
    with receiver([(413, b"", {"Retry-After": hint})]) as (endpoint, received):
        client = transport(endpoint, request.context, max_attempts=attempts)
        try:
            result = client.export_findings(
                request.findings, time.monotonic() + 0.6
            )
            assert len(received) == 1
            assert len(result.failed) == 2
        finally:
            client.close()


@pytest.mark.parametrize(
    "key,value",
    [
        ("HEADERS", "a=test,,b=test"),
        ("HEADERS", "a=test\r\n"),
        ("HEADERS", "a=test%0D"),
        ("HEADERS", "a=test%xx"),
        ("TIMEOUT_MS", "not-a-number"),
        ("TIMEOUT_MS", "0"),
    ],
)
def test_bad_settings_fail_closed(
    monkeypatch: pytest.MonkeyPatch, key: str, value: str
) -> None:
    monkeypatch.setenv("BEACON_SECURITY_EXPORTER_MODE", "http")
    monkeypatch.setenv(f"BEACON_SECURITY_EXPORTER_{key}", value)
    with pytest.raises(ValueError, match="invalid_security"):
        Settings.load()


def test_oversized_response_splits_only_findings_and_preserves_ids() -> None:
    request = vector("finding-multiple")
    with receiver([(413, b"", {"Retry-After": "0.03"})]) as (
        endpoint,
        received,
    ):
        client = transport(endpoint, request.context)
        try:
            result = client.export_findings(
                request.findings, time.monotonic() + 2
            )
            assert not result.failed
            assert [len(row[2].findings) for row in received] == [2, 1, 1]
            assert received[1][3] - received[0][3] >= 0.025
            assert received[1][2].findings[0] == request.findings[0]
            assert received[2][2].findings[0] == request.findings[1]
        finally:
            client.close()


def test_size_limit_splits_before_sending_and_rejects_single_oversize() -> (
    None
):
    request = vector("finding-multiple")
    single_size = pb.ExportFindingsRequest(
        context=request.context, findings=[request.findings[0]]
    ).ByteSize()
    with receiver() as (endpoint, received):
        client = transport(endpoint, request.context, max_bytes=single_size)
        try:
            assert not client.export_findings(
                request.findings, time.monotonic() + 2
            ).failed
            assert [len(row[2].findings) for row in received] == [1, 1]
            client.settings = replace(client.settings, max_bytes=1)
            assert client.export_findings(
                request.findings, time.monotonic() + 2
            ).failed
            assert len(received) == 2
        finally:
            client.close()


def test_retry_elapsed_bound_and_malformed_partial_success() -> None:
    request = vector("finding-minimal")
    with receiver([(503, b"", {"Retry-After": "1000"})]) as (
        endpoint,
        received,
    ):
        client = transport(endpoint, request.context)
        try:
            start = time.monotonic()
            result = client.export_findings(request.findings, start + 0.05)
            assert result.failed and time.monotonic() - start < 0.3
            assert len(received) == 1
        finally:
            client.close()
    bad = pb.ExportFindingsResponse(
        partial_success=pb.PartialSuccess(rejected_events=1)
    )
    with receiver([(200, bad, {})]) as (endpoint, received):
        client = transport(endpoint, request.context)
        try:
            result = client.export_findings(
                request.findings, time.monotonic() + 1
            )
            assert result.failed == {
                request.findings[0].event_id: "invalid_partial_success"
            }
            assert len(received) == 1
        finally:
            client.close()


def test_exporter_batches_and_shuts_down_independently_of_logs(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import opentelemetry._logs as logs

    monkeypatch.setattr(
        logs,
        "get_logger",
        lambda *_a, **_k: pytest.fail("Security used OTel Logs"),
    )
    monkeypatch.setattr(
        logs,
        "get_logger_provider",
        lambda: pytest.fail("Security flushed OTel Logs"),
    )
    monkeypatch.setenv("OTEL_LOGS_EXPORTER", "none")
    monkeypatch.setenv("BEACON_SECURITY_EXPORTER_MODE", "http")
    monkeypatch.setenv("BEACON_SECURITY_EXPORTER_BATCH_MAX_EVENTS", "3")
    with receiver() as (endpoint, received):
        monkeypatch.setenv("BEACON_SECURITY_EXPORTER_ENDPOINT", endpoint)
        exporter = Exporter({"instance_id": "process"}, "test", tmp_path)
        try:
            for index in range(3):
                assert exporter.emit(
                    dict(
                        event_name="beacon.security.finding",
                        occurrence_id=f"ev-{index}",
                        finding_id="finding-" + "a" * 64,
                        fingerprint_version=1,
                        rule="sql_injection",
                    )
                )
            assert exporter.flush(2)
            assert len(received) == 1 and len(received[0][2].findings) == 3
            assert all(
                finding.HasField("attack_evidence")
                and finding.attack_evidence.status == "unknown"
                and finding.attack_evidence.reason == "analysis_unavailable"
                for finding in received[0][2].findings
            )
            assert exporter.delivery()["counters"]["security.exported"] == 3
            assert exporter.delivery()["transport"] == "http"
            assert "otel_logs_config" not in exporter.delivery()
        finally:
            exporter.close(1)


def test_retry_after_http_date() -> None:
    from email.utils import formatdate

    delay = retry_after(formatdate(time.time() + 20, usegmt=True))
    assert 18 < delay <= 20
    assert retry_after("bad") == retry_after("-1") == 0


@pytest.mark.parametrize("phase", ["headers", "body"])
def test_slow_drip_response_obeys_total_deadline(phase: str) -> None:
    payload = pb.ExportFindingsResponse(
        partial_success=pb.PartialSuccess(error_message="hello world")
    ).SerializeToString()

    class Slow(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            self.rfile.read(int(self.headers["Content-Length"]))
            try:
                if phase == "headers":
                    self.wfile.write(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/x-protobuf\r\n"
                    )
                    data = b"Content-Length: 0\r\n\r\n"
                else:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/x-protobuf")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    data = payload
                for byte in data:
                    self.wfile.write(bytes([byte]))
                    self.wfile.flush()
                    time.sleep(0.02)
            except OSError:
                pass

        def log_message(self, *_args) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Slow)
    worker = threading.Thread(
        target=lambda: server.serve_forever(poll_interval=0.01), daemon=True
    )
    worker.start()
    request = vector("finding-minimal")
    client = transport(
        f"http://127.0.0.1:{server.server_port}",
        request.context,
        timeout=0.05,
        max_elapsed=0.05,
        max_attempts=1,
    )
    try:
        start = time.monotonic()
        result = client.export_findings(request.findings, start + 0.05)
        assert result.failed
        assert time.monotonic() - start < 0.15
    finally:
        client.close()
        server.shutdown()
        server.server_close()
        worker.join(1)
