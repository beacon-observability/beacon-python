from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any

import pytest
from beacon_security._sbom_events import encode_dependency_snapshot
from beacon_security.exporter import Exporter
from beacon_security.transport import Settings
from test_security_grpc import receiver as grpc_receiver
from test_security_http import receiver as http_receiver


def finding(index: int = 0) -> dict:
    return dict(
        event_name="beacon.security.finding",
        occurrence_id=f"ev-{index}",
        finding_id="finding-" + "a" * 64,
        fingerprint_version=1,
        rule="sql_injection",
    )


def configure(
    monkeypatch: pytest.MonkeyPatch, endpoint: str, mode: str = "http"
) -> None:
    monkeypatch.setenv("BEACON_SECURITY_EXPORTER_MODE", mode)
    monkeypatch.setenv("BEACON_SECURITY_EXPORTER_ENDPOINT", endpoint)
    monkeypatch.setenv("BEACON_SECURITY_EXPORTER_BATCH_MAX_EVENTS", "1")
    monkeypatch.setenv(
        "BEACON_SECURITY_EXPORTER_RETRY_INITIAL_BACKOFF_MS", "1"
    )
    monkeypatch.setenv("BEACON_SECURITY_EXPORTER_RETRY_MAX_BACKOFF_MS", "2")
    monkeypatch.setenv("OTEL_LOGS_EXPORTER", "none")


@pytest.mark.parametrize("mode", ["http", "grpc"])
def test_runtime_exports_both_signals_with_logs_disabled(
    mode: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import opentelemetry._logs as logs

    monkeypatch.setattr(
        logs, "get_logger", lambda *_a, **_k: pytest.fail("used Logs")
    )
    monkeypatch.setattr(
        logs, "get_logger_provider", lambda: pytest.fail("flushed Logs")
    )
    with (
        http_receiver() if mode == "http" else grpc_receiver() as (
            endpoint,
            received,
        )
    ):
        configure(monkeypatch, endpoint, mode)
        identity = {"instance_id": "process"}
        exporter = Exporter(identity, "test", tmp_path)
        try:
            exporter.emit(finding())
            snapshot = encode_dependency_snapshot(
                {"started_at": "2026-10-02T00:00:00Z", "uptime_ms": 0},
                [],
                identity,
            )[0]
            exporter.emit(snapshot)
            assert exporter.flush(2)
            assert len(received) == 2
            messages = [
                row[2] if mode == "http" else row[0] for row in received
            ]
            assert {row.DESCRIPTOR.name for row in messages} == {
                "ExportFindingsRequest",
                "PublishSbomRequest",
            }
            counters = exporter.delivery()["counters"]
            assert (
                counters["security.exported"] == counters["sbom.exported"] == 1
            )
        finally:
            exporter.close(1)


def test_signal_overrides_and_header_parsing_do_not_use_otlp(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    configure(monkeypatch, "http://base")
    monkeypatch.setenv(
        "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "http://wrong/v1/logs"
    )
    monkeypatch.setenv(
        "BEACON_SECURITY_FINDINGS_EXPORTER_ENDPOINT", "https://findings/custom"
    )
    monkeypatch.setenv("BEACON_SECURITY_SBOM_EXPORTER_ENABLED", "false")
    monkeypatch.setenv(
        "BEACON_SECURITY_EXPORTER_HEADERS",
        "authorization=Bearer%20token,x-custom=a%2Cb",
    )
    settings = Settings.load()
    assert settings.findings_endpoint == "https://findings/custom"
    assert settings.sbom_endpoint == ""
    assert settings.headers == (
        ("authorization", "Bearer token"),
        ("x-custom", "a,b"),
    )
    monkeypatch.delenv("BEACON_SECURITY_FINDINGS_EXPORTER_ENDPOINT")
    monkeypatch.delenv("BEACON_SECURITY_EXPORTER_ENDPOINT")
    assert Settings.load().findings_endpoint == ""


@pytest.mark.parametrize("mode", ["none", "http", "grpc"])
def test_remote_without_security_endpoint_stays_disabled(
    mode: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("BEACON_SECURITY_EXPORTER_MODE", mode)
    monkeypatch.setenv(
        "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "http://wrong/v1/logs"
    )
    exporter = Exporter({"instance_id": "process"}, "test", tmp_path)
    try:
        exporter.emit(finding())
        assert exporter.flush(1)
        assert exporter.delivery()["transport_status"] == "disabled"
        assert exporter.delivery()["dropped"] == 0
    finally:
        exporter.close(1)


def test_invalid_transport_fails_closed_with_redacted_diagnostic(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: Any
) -> None:
    configure(monkeypatch, "https://user:supersecret@example.invalid")
    monkeypatch.setenv(
        "BEACON_SECURITY_EVIDENCE_FILE", str(tmp_path / "events.jsonl")
    )
    exporter = Exporter({"instance_id": "process"}, "test", tmp_path)
    try:
        exporter.emit(finding(), evidence=True)
        assert exporter.flush(1)
        assert exporter.delivery()["transport_status"] == "configuration_error"
        assert exporter.delivery()["dropped"] == 1
        assert (tmp_path / "events.jsonl").exists()
        assert "supersecret" not in capsys.readouterr().err
    finally:
        exporter.close(1)


def test_slow_sbom_connection_does_not_block_findings(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    entered, release = threading.Event(), threading.Event()

    def delayed(_request: Any) -> bytes:
        entered.set()
        release.wait(2)
        return b""

    with http_receiver([(200, delayed, {})]) as (endpoint, received):
        configure(monkeypatch, endpoint)
        identity = {"instance_id": "process"}
        exporter = Exporter(identity, "test", tmp_path)
        try:
            exporter.emit(
                encode_dependency_snapshot(
                    {"started_at": "2026-10-02T00:00:00Z", "uptime_ms": 0},
                    [],
                    identity,
                )[0]
            )
            assert entered.wait(1)
            exporter.emit(finding())
            due = time.monotonic() + 1
            while len(received) < 2 and time.monotonic() < due:
                time.sleep(0.005)
            assert (
                len(received) == 2
                and received[1][0] == "/v1/security/findings"
            )
        finally:
            release.set()
            exporter.close(1)


def test_shutdown_cancels_retry_wait_and_counts_loss_once(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    with http_receiver([(503, b"", {"Retry-After": "1000"})]) as (
        endpoint,
        received,
    ):
        configure(monkeypatch, endpoint)
        exporter = Exporter({"instance_id": "process"}, "test", tmp_path)
        exporter.emit(finding())
        deadline = time.monotonic() + 1
        while not received and time.monotonic() < deadline:
            time.sleep(0.005)
        assert received
        start = time.monotonic()
        exporter.close(0.04)
        assert time.monotonic() - start < 0.25
        exporter.close(0.1)
        assert exporter.delivery()["security_dropped"] == 1
        assert len(received) == 1


def test_retry_failure_preserves_diagnostic_file_and_reports_loss(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    with http_receiver([(403, b"", {})]) as (endpoint, received):
        configure(monkeypatch, endpoint)
        monkeypatch.setenv(
            "BEACON_SECURITY_EVIDENCE_FILE", str(tmp_path / "events.jsonl")
        )
        exporter = Exporter({"instance_id": "process"}, "test", tmp_path)
        try:
            exporter.emit(finding(), evidence=True)
            assert exporter.flush(1)
            assert len(received) == 1
            assert exporter.delivery()["counters"]["security.http_403"] == 1
            assert exporter.delivery()["dropped"] == 1
            assert (
                len((tmp_path / "events.jsonl").read_text().splitlines()) == 1
            )
        finally:
            exporter.close(1)


@pytest.mark.parametrize("blocked_local", [False, True])
def test_shutdown_claims_dequeued_outcome_exactly_once(
    monkeypatch, tmp_path, blocked_local: bool
) -> None:
    from beacon_security.transport import DisabledTransport, ExportResult

    entered, release = threading.Event(), threading.Event()

    class Controlled(DisabledTransport):
        def export_findings(self, events, deadline):
            return ExportResult(
                failed={event.event_id: "test_failure" for event in events}
            )

    client = Controlled(status="ready")
    monkeypatch.setenv("BEACON_SECURITY_EXPORTER_BATCH_MAX_EVENTS", "1")
    exporter = Exporter(
        {"instance_id": "process"}, "test", tmp_path, transport=client
    )
    if blocked_local:

        def write(*_args):
            entered.set()
            release.wait(2)

        monkeypatch.setattr(exporter, "_write_local", write)
    else:
        loss = exporter._loss

        def after_loss(reason, event=None):
            loss(reason, event)
            if reason == "security.test_failure":
                entered.set()
                release.wait(2)

        monkeypatch.setattr(exporter, "_loss", after_loss)
    try:
        assert exporter.emit(finding())
        assert entered.wait(1)
        start = time.monotonic()
        exporter.close(0.02)
        assert time.monotonic() - start < 0.2
        assert exporter.delivery()["security_dropped"] == 1
    finally:
        release.set()
        exporter.close(1)
    assert exporter.delivery()["security_dropped"] == 1


def test_shutdown_is_bounded_during_system_dns_and_no_late_send(
    monkeypatch, tmp_path
) -> None:
    import socket

    entered, release = threading.Event(), threading.Event()
    lookup = socket.getaddrinfo

    def stalled(host, port, *args, **kwargs):
        if host == "resolver.invalid":
            entered.set()
            release.wait(2)
            host = "127.0.0.1"
        return lookup(host, port, *args, **kwargs)

    with http_receiver() as (endpoint, received):
        monkeypatch.setattr(socket, "getaddrinfo", stalled)
        configure(
            monkeypatch, endpoint.replace("127.0.0.1", "resolver.invalid")
        )
        exporter = Exporter({"instance_id": "process"}, "dns", tmp_path)
        try:
            exporter.emit(finding())
            assert entered.wait(1)
            start = time.monotonic()
            exporter.close(0.02)
            assert time.monotonic() - start < 0.2
            assert exporter.delivery()["security_dropped"] == 1
        finally:
            release.set()
            exporter._security_worker.join(1)
            exporter.close(1)
        assert not exporter._security_worker.is_alive()
        assert received == []


def test_completed_shutdown_task_counts_stalled_local_entry(
    monkeypatch, tmp_path
) -> None:
    entered, release = threading.Event(), threading.Event()
    exporter = Exporter({"instance_id": "process"}, "shutdown", tmp_path)

    def write(*_args):
        entered.set()
        release.wait(2)

    monkeypatch.setattr(exporter, "_write_local", write)
    try:
        exporter.emit(finding())
        assert entered.wait(1)
        # Wait beyond the task's own deadline so its normal completion path,
        # rather than close()'s caller-side Future timeout, owns cleanup.
        task = exporter.start_flush(time.monotonic() + 0.02, close=True)
        assert task.result(timeout=1) is False
        assert exporter._closed
        assert exporter.delivery()["security_dropped"] == 1
    finally:
        release.set()
        exporter.close(1)
