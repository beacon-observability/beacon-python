from __future__ import annotations

import json
from pathlib import Path
from platform import python_version
from typing import Any

import pytest
from beacon_security import log_binding, siem
from beacon_security._sbom_events import dependency_snapshot
from beacon_security.exporter import Exporter
from export_capture import capture_delivery, capture_legacy_logs
from jsonschema import Draft202012Validator, FormatChecker, ValidationError

FIXTURES = Path(__file__).parent / "fixtures" / "spec"
SIEM_VALIDATOR = Draft202012Validator(
    json.loads(
        (Path(siem.__file__).with_name("siem-v1.schema.json")).read_text()
    ),
    format_checker=FormatChecker(),
)
VALIDATOR = Draft202012Validator(
    json.loads(
        (
            Path(log_binding.__file__).with_name("log-body-v1.schema.json")
        ).read_text()
    ),
    format_checker=FormatChecker(),
)
VECTORS = json.loads((FIXTURES / "siem-v1.json").read_text())["vectors"]
IDENTITY = {
    "instance_id": "233cf30d-c73b-4365-b052-0e7159ee6268",
    "service": {"service.name": "orders", "tenant.id": "configured-tenant"},
}


@pytest.mark.parametrize("vector", VECTORS, ids=lambda v: v["name"])
def test_shared_vectors_without_unavailable_request_enrichment(
    vector: dict[str, Any],
) -> None:
    raw = (FIXTURES / vector["input"]).read_text(encoding="utf-8")
    expected = json.loads(
        (FIXTURES / vector["expected"]).read_text(encoding="utf-8")
    )
    # Runtime has no trusted per-request principal, tenant binding or client IP.
    if vector["context"]:
        expected.update(tenant_id="configured-tenant", actor="", ip="")
    result = siem.project(raw, vector["resource"])
    assert {key: result[key] for key in expected} == expected
    assert result["instance_id"] == json.loads(raw)["instance_id"]
    for key in ("trace_id", "span_id"):
        if key in json.loads(raw):
            assert result[key] == json.loads(raw)[key]
    SIEM_VALIDATOR.validate(result)
    assert set(result) == set(expected) | (
        set(json.loads(raw)) & set(siem.CORRELATION_FIELDS)
    )
    assert result["message"] == raw
    assert (
        siem.project(raw, vector["resource"])["event_id"] == result["event_id"]
    )


def test_raw_preservation_unicode_escaping_and_absent_identity() -> None:
    body = json.loads((FIXTURES / "examples/finding-v2.json").read_text())
    body["attack_evidence"] = {
        "status": "suspected",
        "reason": '中文 "quoted"\nline',
    }
    raw = json.dumps(body, ensure_ascii=False, indent=2) + "\n"
    result = siem.project(raw, {})
    assert result["message"] == raw
    assert result["outcome"] == "unknown"
    assert result["tenant_id"] == "default"
    assert result["service"] == result["actor"] == result["ip"] == ""
    SIEM_VALIDATOR.validate(result)


def test_export_boundary_and_final_byte_limit(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("BEACON_SECURITY_EXPORT_NO_EVIDENCE_ENABLED", "true")
    monkeypatch.setenv(
        "BEACON_SECURITY_EVIDENCE_FILE", str(tmp_path / "events.jsonl")
    )
    body = json.loads((FIXTURES / "examples/finding-v2.json").read_text())
    logged = []
    exporter = Exporter(IDENTITY, "test", tmp_path)
    capture_delivery(monkeypatch, exporter, lambda raw, *_: logged.append(raw))
    try:
        exporter.emit(body, evidence=True)
        assert exporter.flush(5)
        assert len(logged) == 1
        result = json.loads(logged[0])
        VALIDATOR.validate(result)
        assert result["finding_id"] == body["finding_id"]
        assert "message" not in result
        assert "observed_at" not in result
        assert "occurrence_id" not in result
        exporter._max_bytes = len(logged[0].encode("utf-8"))
        exporter.emit(body, evidence=True)
        assert exporter.flush(5)
        assert len(logged) == 2
        exporter._max_bytes = 1
        exporter.emit(body, evidence=True)
        assert exporter.flush(5)
        assert len(logged) == 2
        assert exporter.delivery()["counters"]["security.failed"] == 1
        diagnostics = [
            json.loads(line)
            for line in (tmp_path / "events.jsonl").read_text().splitlines()
        ]
        assert [row["body"] for row in diagnostics] == logged
        assert all(
            row["attributes"]["event_id"] == body["occurrence_id"]
            for row in diagnostics
        )
    finally:
        exporter.close()


def test_inventory_multipart_uses_final_body_bytes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("BEACON_SECURITY_EXPORT_NO_EVIDENCE_ENABLED", "true")
    monkeypatch.setenv("BEACON_SECURITY_EVIDENCE_MAX_BYTES", "1500")
    records = [
        {
            "type": "library",
            "name": '依赖"' + str(i),
            "version": "1",
            "properties": [
                {"name": "beacon:security:sbom:loaded", "value": "true"}
            ],
        }
        for i in range(30)
    ]
    events = dependency_snapshot(
        {"started_at": "2026-11-02T00:00:00Z", "uptime_ms": 1000},
        records,
        IDENTITY,
    )
    assert len(events) > 1
    assert sum(len(event["dependencies"]) for event in events) == len(records)
    assert len(
        {row["name"] for event in events for row in event["dependencies"]}
    ) == len(records)
    ids = set()
    timestamps = set()
    for index, event in enumerate(events):
        assert event["part_index"] == index
        assert event["part_count"] == len(events)
        encoded = log_binding.encode(event)
        assert len(encoded) <= 1500
        result = json.loads(encoded)
        VALIDATOR.validate(result)
        ids.add(log_binding.attributes(event)["event_id"])
        timestamps.add(log_binding.event_time(event["observed_at"]))
    assert len(ids) == len(events)
    assert len(timestamps) == 1


@pytest.mark.parametrize(
    "fixture",
    [
        "finding-v2.json",
        "finding-occurrence-v2.json",
        "sbom-inventory-v2.json",
        "siem/inputs/sbom-empty.json",
        "siem/inputs/sbom-part-0.json",
        "siem/inputs/sbom-part-1.json",
    ],
)
def test_legacy_diagnostic_binding_over_http(
    fixture: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    from opentelemetry.exporter.otlp.proto.http._log_exporter import (
        OTLPLogExporter,
    )
    from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import (
        ExportLogsServiceRequest,
    )
    from opentelemetry.sdk._logs import LoggerProvider
    from opentelemetry.sdk._logs.export import SimpleLogRecordProcessor
    from opentelemetry.sdk.resources import Resource

    received = []

    class Receiver(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            received.append(
                self.rfile.read(int(self.headers["Content-Length"]))
            )
            self.send_response(200)
            self.end_headers()

        def log_message(self, *_args: Any) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), Receiver)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    provider = LoggerProvider(resource=Resource.create(IDENTITY["service"]))
    provider.add_log_record_processor(
        SimpleLogRecordProcessor(
            OTLPLogExporter(
                endpoint=f"http://127.0.0.1:{server.server_port}/v1/logs",
                timeout=2,
            )
        )
    )
    monkeypatch.setenv("BEACON_SECURITY_EXPORT_NO_EVIDENCE_ENABLED", "true")
    exporter = Exporter(IDENTITY, "transport", tmp_path)
    capture_legacy_logs(
        monkeypatch, exporter, provider.get_logger("io.beacon.security")
    )
    try:
        event = json.loads((FIXTURES / "examples" / fixture).read_text())
        if "span_id" in event:
            event.setdefault("trace_flags", 0)
        exporter.emit(event)
        assert exporter.flush(5)
        assert len(received) == 1
        request = ExportLogsServiceRequest.FromString(received[0])
        resource_logs = request.resource_logs[0]
        scope_logs = resource_logs.scope_logs[0]
        record = scope_logs.log_records[0]
        assert scope_logs.scope.name == "io.beacon.security"
        assert record.severity_number == 9
        result = json.loads(record.body.string_value)
        VALIDATOR.validate(result)
        assert "observed_at" not in result
        assert "occurrence_id" not in result
        assert "event_id" not in result
        assert "message" not in result
        assert record.time_unix_nano == log_binding.event_time(
            event["observed_at"]
        )
        attributes = {a.key: a.value.string_value for a in record.attributes}
        assert attributes == log_binding.attributes(event)
        assert attributes["language_version"] == python_version()
        assert result == log_binding.payload(event)
        assert "\n" not in record.body.string_value
        assert "\r" not in record.body.string_value
        assert record.body.string_value == json.dumps(
            result, ensure_ascii=False, separators=(",", ":")
        )
        assert record.ByteSize() <= log_binding.record_size(
            record.body.string_value.encode(), event
        )
        assert result["instance_id"] == event["instance_id"]
        if "trace_id" in event:
            assert record.trace_id.hex() == event["trace_id"]
            assert record.span_id.hex() == event["span_id"]
        else:
            assert not record.trace_id and not record.span_id

    finally:
        exporter.close()
        provider.shutdown()
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)


def test_profile_retains_default_no_evidence_filter(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv(
        "BEACON_SECURITY_EXPORT_NO_EVIDENCE_ENABLED", raising=False
    )
    exporter = Exporter(IDENTITY, "filter", tmp_path)
    logged = []
    capture_delivery(monkeypatch, exporter, lambda *args: logged.append(args))
    try:
        event = json.loads((FIXTURES / "examples/finding-v2.json").read_text())
        assert event["attack_evidence"]["status"] == "no_evidence"
        exporter.emit(event)
        assert exporter.flush(5)
        assert logged == []
        assert exporter.delivery()["dropped"] == 0
        assert exporter.delivery()["counters"].get("security.queued", 0) == 0
    finally:
        exporter.close()


def test_truncated_v2_is_preserved_without_second_truncation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("BEACON_SECURITY_EXPORT_NO_EVIDENCE_ENABLED", "true")
    monkeypatch.setenv("BEACON_SECURITY_EVIDENCE_MAX_BYTES", "4500")
    event = json.loads((FIXTURES / "examples/finding-v2.json").read_text())
    event["stack"] = [{"function": "x" * 10000}]
    exporter = Exporter(IDENTITY, "truncated", tmp_path)
    logged: list[str] = []
    capture_delivery(monkeypatch, exporter, lambda raw, *_: logged.append(raw))
    try:
        exporter.emit(event)
        assert exporter.flush(5)
        assert len(logged) == 1
        body = json.loads(logged[0])
        VALIDATOR.validate(body)
        assert body["truncated"] is True
        assert body["evidence_sampled"] is False
        assert body["truncation_reason"] == "record_byte_limit"
        assert "stack" not in body
        assert len(logged[0].encode()) <= 4500
    finally:
        exporter.close()


def test_detected_span_takes_precedence_over_request_context() -> None:
    from opentelemetry.trace import SpanContext, TraceFlags, TraceState

    request_context = SpanContext(
        trace_id=1,
        span_id=2,
        is_remote=False,
        trace_flags=TraceFlags(1),
        trace_state=TraceState(),
    )
    event = {"trace_id": f"{1:032x}", "span_id": f"{3:016x}", "trace_flags": 1}
    context = Exporter._otel_context(request_context, event)
    from opentelemetry.trace import get_current_span

    detected = get_current_span(context).get_span_context()
    assert detected.trace_id == 1
    assert detected.span_id == 3
    assert int(detected.trace_flags) == 1


def test_missing_span_does_not_fabricate_export_field(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("BEACON_SECURITY_EXPORT_NO_EVIDENCE_ENABLED", "true")
    event = json.loads((FIXTURES / "examples/finding-v2.json").read_text())
    event.pop("span_id")
    logged: list[str] = []
    exporter = Exporter(IDENTITY, "missing-span", tmp_path)
    capture_delivery(monkeypatch, exporter, lambda raw, *_: logged.append(raw))
    try:
        exporter.emit(event)
        assert exporter.flush(5)
        assert len(logged) == 1
        body = json.loads(logged[0])
        VALIDATOR.validate(body)
        assert "span_id" not in body
        assert "server_span_id" not in body
        assert "current_span_id" not in body
    finally:
        exporter.close()


@pytest.mark.parametrize("vector", VECTORS, ids=lambda v: v["name"])
def test_schema_requires_process_identity(vector: dict[str, Any]) -> None:
    event = json.loads(
        (FIXTURES / vector["expected"]).read_text(encoding="utf-8")
    )
    SIEM_VALIDATOR.validate(event)
    del event["instance_id"]
    with pytest.raises(ValidationError, match="instance_id"):
        SIEM_VALIDATOR.validate(event)


@pytest.mark.parametrize(
    "name",
    [
        "finding",
        "finding-occurrence",
        "sbom-empty",
        "sbom-inventory",
        "sbom-part-0",
        "sbom-part-1",
    ],
)
def test_shared_log_binding_vectors(name: str) -> None:
    expected = json.loads(
        (FIXTURES / "examples/log-records" / f"{name}.json").read_text()
    )
    if name in ("finding", "finding-occurrence"):
        source = (
            "finding-v2.json"
            if name == "finding"
            else "finding-occurrence-v2.json"
        )
        event = json.loads((FIXTURES / "examples" / source).read_text())
    elif name == "sbom-inventory":
        event = json.loads(
            (FIXTURES / "examples/sbom-inventory-v2.json").read_text()
        )
    else:
        event = json.loads(
            (FIXTURES / "examples/siem/inputs" / f"{name}.json").read_text()
        )
    encoded = log_binding.encode(event)
    assert encoded.decode() == expected["body"]
    assert (
        str(log_binding.event_time(event["observed_at"]))
        == expected["time_unix_nano"]
    )
    assert log_binding.attributes(event) == {
        **expected["attributes"],
        "language_version": python_version(),
    }
    VALIDATOR.validate(json.loads(encoded))


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2026-10-02T00:00:00.000Z", 1790899200000000000),
        ("2026-10-02T00:00:00.123456789Z", 1790899200123456789),
        ("1970-01-01T00:00:00.000000001Z", 1),
        ("2262-04-11T23:47:16.854775807Z", 9223372036854775807),
    ],
)
def test_exact_event_time(value: str, expected: int) -> None:
    assert log_binding.event_time(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "",
        "invalid",
        "2026-02-30T00:00:00Z",
        "2026-10-02T00:00:00.1234567890Z",
        "1970-01-01T00:00:00Z",
        "1969-12-31T23:59:59Z",
        "2262-04-11T23:47:16.854775808Z",
    ],
)
def test_invalid_event_time(value: str) -> None:
    with pytest.raises(ValueError):
        log_binding.event_time(value)


def test_compact_body_preserves_nested_unicode_and_values() -> None:
    event = json.loads((FIXTURES / "examples/finding-v2.json").read_text())
    event["attack_evidence"]["reason"] = '中文 "quoted"\nline\rnext'
    original = json.loads(json.dumps(event))
    encoded = log_binding.encode(event)
    assert b"\n" not in encoded and b"\r" not in encoded
    assert json.loads(encoded) == {
        key: value
        for key, value in original.items()
        if key not in ("observed_at", "occurrence_id")
    }
    assert event == original
    assert log_binding.encode(event) == encoded


@pytest.mark.parametrize(
    "invalid",
    ["bad-time", "1970-01-01T00:00:00Z", "2262-04-11T23:47:16.854775808Z"],
)
def test_invalid_time_fails_export_without_file_or_otel(
    invalid: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("BEACON_SECURITY_EXPORT_NO_EVIDENCE_ENABLED", "true")
    monkeypatch.setenv(
        "BEACON_SECURITY_EVIDENCE_FILE", str(tmp_path / "events.jsonl")
    )
    event = json.loads((FIXTURES / "examples/finding-v2.json").read_text())
    event["observed_at"] = invalid
    emitted = []
    exporter = Exporter(IDENTITY, "invalid-time", tmp_path)
    capture_delivery(monkeypatch, exporter, lambda *args: emitted.append(args))
    try:
        exporter.emit(event, evidence=True)
        assert exporter.flush(5)
        assert not emitted
        assert not (tmp_path / "events.jsonl").exists()
        assert exporter.delivery()["counters"]["security.failed"] == 1
    finally:
        exporter.close()


def test_retransmission_retains_metadata_after_queue_delay(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from opentelemetry.sdk._logs import LoggerProvider
    from opentelemetry.sdk._logs.export import (
        InMemoryLogRecordExporter,
        SimpleLogRecordProcessor,
    )

    event = json.loads(
        (FIXTURES / "examples/sbom-inventory-v2.json").read_text()
    )
    logs = InMemoryLogRecordExporter()
    provider = LoggerProvider()
    provider.add_log_record_processor(SimpleLogRecordProcessor(logs))
    exporter = Exporter(IDENTITY, "retry", tmp_path)
    capture_legacy_logs(
        monkeypatch, exporter, provider.get_logger("io.beacon.security")
    )
    try:
        exporter.emit(event)
        assert exporter.flush(5)
        monkeypatch.setattr("beacon_security.exporter.time.time_ns", lambda: 1)
        exporter.emit(event)
        assert exporter.flush(5)
        records = [row.log_record for row in logs.get_finished_logs()]
        assert len(records) == 2
        assert (
            records[0].timestamp
            == records[1].timestamp
            == log_binding.event_time(event["observed_at"])
        )
        assert (
            records[0].attributes
            == records[1].attributes
            == log_binding.attributes(event)
        )
        assert records[0].body == records[1].body
        VALIDATOR.validate(json.loads(records[0].body))
    finally:
        exporter.close()
        provider.shutdown()
