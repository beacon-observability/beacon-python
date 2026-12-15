from __future__ import annotations

import json
from pathlib import Path

import pytest
from beacon_security import wire
from beacon_security.telemetry import project_event

FIXTURES = Path(__file__).parent / "fixtures/spec/examples"


def full_event() -> dict:
    return json.loads((FIXTURES / "finding-v2.json").read_text())


def test_full_finding_maps_only_structural_fields() -> None:
    event = full_event()
    event["component"]["artifact_sha256"] = "d" * 64
    event["sources"][0]["raw_value"] = "never export"
    result = wire.finding(event)
    assert result.event_id == event["occurrence_id"]
    assert result.finding_id == event["finding_id"]
    assert result.time_unix_nano == 1790899200000000000
    assert result.fingerprint_version == 1
    assert type(result.fingerprint_version) is int
    assert result.request.status_code == 200
    assert type(result.request.status_code) is int
    assert result.trace.trace_id == event["trace_id"]
    assert result.trace.span_id == event["span_id"]
    assert result.sink.function == event["sink"]["function"]
    assert result.evidence.sources[0].name == event["sources"][0]["name"]
    assert not result.evidence.propagation[0].HasField("parent_id")
    assert result.evidence.ranges[0].unit == "utf16_code_unit"
    assert result.component.artifact_sha256 == "d" * 64
    assert b"never export" not in result.SerializeToString()
    assert {f.name for f, _ in result.ListFields()} == {
        "event_id",
        "time_unix_nano",
        "instance_id",
        "finding_id",
        "fingerprint_version",
        "rule",
        "precision",
        "attack_evidence",
        "request",
        "sink",
        "component",
        "trace",
        "evidence",
        "coverage",
    }


def test_minimal_sampled_out_and_truncated_findings() -> None:
    event = project_event(full_event())
    assert event is not None
    event.update(evidence_sampled=False, evidence_sample_reason="interval")
    result = wire.finding(event)
    assert not result.HasField("evidence")
    assert type(result.coverage.evidence_sampled) is bool
    assert result.coverage.evidence_sample_reason == "interval"
    event.update(
        truncated=True, truncation_reason="budget", collection_complete=False
    )
    result = wire.finding(event)
    assert result.coverage.truncated
    assert not result.coverage.collection_complete
    assert result.coverage.truncation_reason == "budget"
    minimal = {
        key: event[key]
        for key in (
            "occurrence_id",
            "observed_at",
            "instance_id",
            "finding_id",
            "fingerprint_version",
            "rule",
            "attack_evidence",
        )
    }
    result = wire.finding(minimal)
    assert result.HasField("sink") and result.HasField("coverage")
    assert not result.HasField("request") and not result.HasField("trace")
    assert result.HasField("attack_evidence")


@pytest.mark.parametrize("status", ["unknown", "no_evidence", "suspected"])
def test_attack_evidence_is_required_and_preserved(status: str) -> None:
    event = full_event()
    event["attack_evidence"] = {"status": status, "reason": ""}
    result = wire.finding(event)
    decoded = type(result).FromString(result.SerializeToString())
    assert decoded.HasField("attack_evidence")
    assert decoded.attack_evidence.status == status
    assert decoded.attack_evidence.reason == ""
    assert event["attack_evidence"] == {"status": status, "reason": ""}


def test_missing_attack_evidence_is_rejected_before_encoding() -> None:
    event = full_event()
    del event["attack_evidence"]
    with pytest.raises(ValueError, match="missing_attack_evidence"):
        wire.finding(event)


@pytest.mark.parametrize(
    "value",
    [
        None,
        {},
        "unknown",
        {"status": ""},
        {"status": None},
        {"status": "invalid"},
        {"status": 1},
        {"status": []},
        {"status": "unknown", "reason": None},
        {"status": "unknown", "reason": 1},
    ],
)
def test_malformed_attack_evidence_is_rejected(value: object) -> None:
    event = full_event()
    event["attack_evidence"] = value
    with pytest.raises(ValueError, match="attack_evidence"):
        wire.finding(event)


@pytest.mark.parametrize("value", [None, {}])
def test_projection_supplies_unknown_when_analysis_is_unavailable(
    value: object,
) -> None:
    event = full_event()
    event["attack_evidence"] = value
    projected = project_event(event)
    assert projected is not None
    assert projected["attack_evidence"] == {
        "status": "unknown",
        "reason": "analysis_unavailable",
    }
    assert wire.finding(projected).attack_evidence.status == "unknown"


def test_projection_supplies_required_attack_evidence_when_absent() -> None:
    event = full_event()
    del event["attack_evidence"]
    projected = project_event(event)
    assert projected is not None
    assert wire.finding(projected).attack_evidence.status == "unknown"


def test_unicode_escapes_and_optional_zero_values() -> None:
    event = full_event()
    event["sources"][0].update(name='中文 "quoted"\n', value_length=0)
    event["propagation"][0]["parent_id"] = 0
    event["ranges"][0].update(start=0, end=0)
    result = wire.finding(event)
    decoded = type(result).FromString(result.SerializeToString())
    assert decoded.evidence.sources[0].name == '中文 "quoted"\n'
    assert decoded.evidence.sources[0].HasField("value_length")
    assert decoded.evidence.sources[0].value_length == 0
    assert decoded.evidence.propagation[0].HasField("parent_id")
    assert decoded.evidence.ranges[0].HasField("end")


def test_snapshot_parts_and_empty_snapshot() -> None:
    event = dict(
        event_id="part-0",
        collection_id="collection-1",
        observed_at="2026-10-02T00:00:00.123456789Z",
        instance_id="process",
        dependencies=[],
        snapshot_hash=wire.snapshot_hash([]),
    )
    for digest in ("", "invalid", "a" * 64):
        with pytest.raises(ValueError, match="snapshot_hash"):
            wire.snapshot({**event, "snapshot_hash": digest})
    result = wire.snapshot(event)
    assert result.dependencies == []
    assert not result.HasField("uptime_ms")
    assert not result.HasField("started_at_unix_nano")
    assert not result.HasField("part_index")
    event.update(part_index=0, part_count=2, uptime_ms=0)
    result = wire.snapshot(event)
    assert result.HasField("part_index") and result.part_index == 0
    assert result.HasField("uptime_ms") and result.uptime_ms == 0
    assert result.time_unix_nano == 1790899200123456789
    event["part_count"] = 1
    with pytest.raises(ValueError, match="parts"):
        wire.snapshot(event)


def test_sdk_resource_keeps_identity_and_attribute_types(monkeypatch) -> None:
    from opentelemetry import trace
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider

    provider = TracerProvider(
        resource=Resource(
            {
                "service.name": "sdk-service",
                "process.command": "marker",
                "process.command_args": ("--token", "marker"),
                "process.command_line": "tool --token marker",
                "process.owner": "marker",
                "apiKey": "marker",
                "links": ("https://example.invalid/?token=marker",),
                "custom.int": 7,
                "custom.bool": True,
                "custom.double": 1.5,
                "custom.array": ("one", "two"),
            }
        )
    )
    monkeypatch.setattr(trace, "get_tracer_provider", lambda: provider)
    try:
        context = wire.export_context({"service": {"service.name": "stale"}})
        attributes = {a.key: a.value for a in context.resource.attributes}
        assert provider.resource.attributes["process.owner"] == "marker"
        assert b"marker" not in context.SerializeToString()
        assert attributes["service.name"].string_value == "sdk-service"
        assert attributes["custom.int"].WhichOneof("value") == "int_value"
        assert attributes["custom.bool"].WhichOneof("value") == "bool_value"
        assert (
            attributes["custom.double"].WhichOneof("value") == "double_value"
        )
        assert [
            v.string_value
            for v in attributes["custom.array"].array_value.values
        ] == ["one", "two"]
        assert context.producer.language == "python"
        assert context.producer.implementation == "beacon-otel"
        assert context.scope.name == "io.beacon.security"
    finally:
        provider.shutdown()


def test_sdk_resource_preserves_empty_attribute_array_positions(
    monkeypatch,
) -> None:
    from types import SimpleNamespace

    from opentelemetry import trace
    from opentelemetry.sdk.resources import Resource

    resource = Resource({"service.name": "orders", "mixed": (None, 1)})
    monkeypatch.setattr(
        trace,
        "get_tracer_provider",
        lambda: SimpleNamespace(resource=resource),
    )
    context = wire.export_context({})
    attributes = {item.key: item.value for item in context.resource.attributes}
    values = attributes["mixed"].array_value.values
    assert len(values) == 2
    assert values[0].WhichOneof("value") is None
    assert values[1].int_value == 1
