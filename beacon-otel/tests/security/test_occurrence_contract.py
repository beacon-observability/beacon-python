# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import json
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from beacon_security.ledger import RuntimeLedger
from beacon_security.state import SecurityState
from export_capture import capture_legacy_logs
from jsonschema import Draft202012Validator, FormatChecker

_SCHEMA = json.loads(
    (
        Path(__file__).resolve().parents[2]
        / "src/beacon_security/log-body-v1.schema.json"
    ).read_text()
)
_VALIDATOR = Draft202012Validator(_SCHEMA, format_checker=FormatChecker())

IDENTITY = {
    "application_id": "occurrence-app",
    "instance_id": "233cf30d-c73b-4365-b052-0e7159ee6268",
}


def configure(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("BEACON_SECURITY_EXPORT_NO_EVIDENCE_ENABLED", "true")
    monkeypatch.setenv("BEACON_SECURITY_ENABLED", "true")
    monkeypatch.setenv("BEACON_SECURITY_PYTHON_INCLUDE", "security_sample")
    monkeypatch.setenv("BEACON_SECURITY_LOCAL_OUTPUT_ENABLED", "false")
    monkeypatch.setenv("BEACON_SECURITY_OUTPUT", str(tmp_path))
    monkeypatch.setenv("OTEL_LOGS_EXPORTER", "none")


def occurrence(
    ledger: RuntimeLedger,
    index: int,
    location: str = "query",
    fragment: str | None = None,
) -> dict:
    state = SecurityState(IDENTITY)
    ledger.begin(state)
    state.trace_id = f"{index:032x}" if index else ""
    state.server_span_id = f"{index:016x}" if index else ""
    value = ("_" + f"input-{index}")[1:]
    if fragment is not None:
        value = "SELECT * FROM users WHERE id=" + fragment
    state.source(value, "http.request.parameter", "q")
    marks = state.marks(value)
    if fragment is not None:
        marks = tuple(
            replace(mark, start=value.index(fragment)) for mark in marks
        )
    try:
        event = state.sink(
            "sql_injection",
            "db.execute",
            "template",
            value,
            location=location,
            marks=marks,
        )
        assert event is not None
        assert (
            state.sink(
                "sql_injection",
                "db.execute",
                "template",
                value,
                location=location,
                marks=marks,
            )
            is None
        )
        event["span_id"] = f"{index:016x}" if index else ""
        assert len(state.pending) == 1
        result = ledger.end(state)
        assert len(result) == 1
        assert event["sources"]  # Sampling must not mutate request accounting.
        return result[0]
    finally:
        state.close()


def test_distinct_requests_keep_occurrence_ids_and_missing_trace(
    monkeypatch, tmp_path
) -> None:
    configure(monkeypatch, tmp_path)
    ledger = RuntimeLedger(IDENTITY, "occurrences", tmp_path)
    events = [occurrence(ledger, index) for index in (1, 2, 0)]
    assert len({event["finding_id"] for event in events}) == 1
    assert len({event["occurrence_id"] for event in events}) == 3
    assert all("occurrences_total" not in event for event in events)
    assert [event["trace_id"] for event in events] == [
        f"{1:032x}",
        f"{2:032x}",
        "",
    ]
    assert [event["evidence_sampled"] for event in events] == [
        True,
        False,
        False,
    ]
    for event in events[1:]:
        assert event["evidence_sample_reason"] == "interval"
        assert not event.get("truncated", False)
        assert all(
            event[field] == []
            for field in ("sources", "propagation", "ranges", "stack")
        )


def test_aggregation_saturation_preserves_occurrence(
    monkeypatch, tmp_path
) -> None:
    configure(monkeypatch, tmp_path)
    ledger = RuntimeLedger(IDENTITY, "capacity", tmp_path)
    ledger._max_findings = 1
    occurrence(ledger, 1)
    event = occurrence(ledger, 2, "another-query")
    assert event["aggregation_status"] == "capacity_exceeded"
    assert event["evidence_sample_reason"] == "finding_capacity"
    assert event["evidence_sampled"] is False
    assert "occurrences_total" not in event
    assert event["trace_id"] == f"{2:032x}"
    assert ledger.health({})["counts"]["finding_capacity_dropped"] == 1


def test_concurrent_requests_are_independent(monkeypatch, tmp_path) -> None:
    configure(monkeypatch, tmp_path)
    ledger = RuntimeLedger(IDENTITY, "concurrency", tmp_path)
    with ThreadPoolExecutor(max_workers=4) as pool:
        events = list(
            pool.map(lambda index: occurrence(ledger, index), range(1, 13))
        )
    assert len({event["occurrence_id"] for event in events}) == 12
    assert all("occurrences_total" not in event for event in events)
    assert [event["trace_id"] for event in events] == [
        f"{index:032x}" for index in range(1, 13)
    ]


@pytest.mark.parametrize("include_no_evidence", [False, True])
@pytest.mark.parametrize("fragments", [None, ("12", "1 OR 1=1", "14")])
def test_lightweight_occurrences_reach_otlp_http(
    monkeypatch, tmp_path, fragments, include_no_evidence
) -> None:
    from beacon_security.exporter import Exporter

    from opentelemetry.exporter.otlp.proto.http._log_exporter import (
        OTLPLogExporter,
    )
    from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import (
        ExportLogsServiceRequest,
    )
    from opentelemetry.sdk._logs import LoggerProvider
    from opentelemetry.sdk._logs.export import SimpleLogRecordProcessor

    configure(monkeypatch, tmp_path)
    monkeypatch.setenv(
        "BEACON_SECURITY_EXPORT_NO_EVIDENCE_ENABLED",
        str(include_no_evidence).lower(),
    )
    received = []

    class Receiver(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            request = ExportLogsServiceRequest()
            request.ParseFromString(
                self.rfile.read(int(self.headers["Content-Length"]))
            )
            received.extend(
                log
                for resource in request.resource_logs
                for scope in resource.scope_logs
                for log in scope.log_records
            )
            self.send_response(200)
            self.end_headers()

        def log_message(self, *_args) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Receiver)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    provider = LoggerProvider(shutdown_on_exit=False)
    provider.add_log_record_processor(
        SimpleLogRecordProcessor(
            OTLPLogExporter(
                endpoint=f"http://127.0.0.1:{server.server_port}/v1/logs",
                timeout=2,
            )
        )
    )
    exporter = Exporter(IDENTITY, "otlp-occurrences", tmp_path)
    capture_legacy_logs(
        monkeypatch, exporter, provider.get_logger("io.beacon.security")
    )
    try:
        if fragments:
            monkeypatch.setenv("BEACON_SECURITY_ANALYSIS_SQL_DIALECT", "ansi")
        for index in (1, 2, 3):
            exporter.emit(
                occurrence(
                    exporter.ledger,
                    index,
                    fragment=fragments[index - 1] if fragments else None,
                ),
                evidence=True,
            )
        assert exporter.flush(timeout=5)
        findings = [
            (log, json.loads(log.body.string_value))
            for log in received
            if json.loads(log.body.string_value).get("event_name")
            == "beacon.security.finding"
        ]
        indices = (1, 2, 3) if include_no_evidence or not fragments else (2,)
        assert len(findings) == len(indices)
        for _, body in findings:
            _VALIDATOR.validate(body)
        # Delivery can prioritize suspected records across requests. Compare
        # each occurrence by its own trace identity, not global FIFO order.
        findings.sort(key=lambda item: item[1]["trace_id"])
        assert len({event["finding_id"] for _, event in findings}) == 1
        assert len(
            {
                next(
                    a.value.string_value
                    for a in log.attributes
                    if a.key == "event_id"
                )
                for log, _ in findings
            }
        ) == len(indices)
        assert [event["evidence_sampled"] for _, event in findings] == [
            [True, bool(fragments), False][index - 1] for index in indices
        ]
        if fragments:
            assert [
                event["attack_evidence"]["status"] for _, event in findings
            ] == [
                ["no_evidence", "suspected", "no_evidence"][index - 1]
                for index in indices
            ]
            assert all(
                set(event["attack_evidence"]) == {"status", "reason"}
                for _, event in findings
            )
        assert [log.trace_id.hex() for log, _ in findings] == [
            f"{index:032x}" for index in indices
        ]
        for _, event in findings:
            assert "trace_availability" not in event
    finally:
        exporter.close()
        provider.shutdown()
        server.shutdown()
        server.server_close()
        thread.join(2)
