from __future__ import annotations

import json
from pathlib import Path

import pytest
from beacon_security import wire
from beacon_security._sbom_events import (
    component_identity,
    encode_dependency_snapshot,
)
from beacon_security.log_binding import encode
from beacon_security.proto.beacon.security.v1 import export_pb2 as pb
from security_receiver import ReferenceReceiver

VECTORS = Path(__file__).parent / "fixtures/wire-v1"


def request(name: str) -> pb.PublishSbomRequest:
    return pb.PublishSbomRequest.FromString(
        (VECTORS / name / "request.bin").read_bytes()
    )


def test_reference_receiver_finding_validity_and_idempotency() -> None:
    manifest = json.loads((VECTORS / "manifest.json").read_text())
    for entry in manifest["vectors"]:
        if not entry["name"].startswith("finding"):
            continue
        value = pb.ExportFindingsRequest.FromString(
            (VECTORS / entry["name"] / "request.bin").read_bytes()
        )
        receiver = ReferenceReceiver()
        first = receiver.export_findings(value)
        second = receiver.export_findings(value)
        assert bool(first.partial_success.rejected_events) == (
            not entry["valid"]
        )
        assert first == second
    receiver = ReferenceReceiver()
    value = pb.ExportFindingsRequest.FromString(
        (VECTORS / "finding-full/request.bin").read_bytes()
    )
    receiver.export_findings(value)
    value.findings[0].time_unix_nano += 1
    assert receiver.export_findings(value).partial_success.rejected_events == 1


def test_receiver_assembles_missing_duplicate_old_and_empty_collections() -> (
    None
):
    receiver = ReferenceReceiver()
    single = request("sbom-single")
    instance = single.snapshot.instance_id
    assert not receiver.publish_sbom(single).partial_success.rejected_events
    original = receiver.inventories[instance].SerializeToString()
    part0 = request("sbom-missing-part")
    assert not receiver.publish_sbom(part0).partial_success.rejected_events
    assert receiver.inventories[instance].SerializeToString() == original
    assert not receiver.publish_sbom(
        request("sbom-duplicate-part")
    ).partial_success.rejected_events
    assert receiver.inventories[instance].SerializeToString() == original
    assert not receiver.publish_sbom(
        request("sbom-multipart-1")
    ).partial_success.rejected_events
    assert len(receiver.inventories[instance].dependencies) == 2
    assert not receiver.publish_sbom(
        request("sbom-empty")
    ).partial_success.rejected_events
    assert not receiver.inventories[instance].dependencies
    assert not receiver.publish_sbom(
        request("sbom-older-collection")
    ).partial_success.rejected_events
    assert not receiver.inventories[instance].dependencies


@pytest.mark.parametrize(
    "field",
    [
        "snapshot_hash",
        "time_unix_nano",
        "uptime_ms",
        "started_at_unix_nano",
        "part_count",
    ],
)
def test_receiver_rejects_inconsistent_collection_parts(field: str) -> None:
    receiver = ReferenceReceiver()
    receiver.publish_sbom(request("sbom-multipart-0"))
    part1 = request("sbom-multipart-1")
    value = getattr(part1.snapshot, field)
    setattr(
        part1.snapshot,
        field,
        value + 1 if isinstance(value, int) else "different",
    )
    response = receiver.publish_sbom(part1)
    assert response.partial_success.rejected_events == 1
    assert not receiver.inventories


def test_runtime_multipart_metadata_hash_and_local_format(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("BEACON_SECURITY_EVIDENCE_MAX_BYTES", "2000")
    identity = {"instance_id": "process"}
    envelope = {
        "observed_at": "2026-10-02T00:00:00.123456789Z",
        "started_at": "2026-10-02T00:00:00Z",
        "uptime_ms": 123,
    }
    rows = [component_identity(f"package-{i}", "1.0") for i in range(100)]
    events = encode_dependency_snapshot(envelope, rows, identity)
    assert len(events) > 1
    snapshots = [wire.snapshot(event) for event in events]
    for field in (
        "instance_id",
        "collection_id",
        "time_unix_nano",
        "started_at_unix_nano",
        "uptime_ms",
        "snapshot_hash",
    ):
        assert len({getattr(part, field) for part in snapshots}) == 1
    assert len({part.event_id for part in snapshots}) == len(snapshots)
    assert (
        snapshots[0].snapshot_hash
        == wire.snapshot_hash(rows)
        == wire.snapshot_hash(rows[::-1])
    )
    assert all(
        part.part_index == i and part.part_count == len(snapshots)
        for i, part in enumerate(snapshots)
    )
    assert [row for event in events for row in event["dependencies"]] == rows
    assert all(
        not {"event_id", "collection_id", "snapshot_hash"}.intersection(
            json.loads(encode(event))
        )
        for event in events
    )
    receiver = ReferenceReceiver()
    for part in reversed(snapshots):
        assert not receiver.publish_sbom(
            pb.PublishSbomRequest(snapshot=part)
        ).partial_success.rejected_events
    assert len(receiver.inventories["process"].dependencies) == len(rows)
    new = encode_dependency_snapshot(envelope, rows, identity)
    assert new[0]["collection_id"] != events[0]["collection_id"]
    assert new[0]["snapshot_hash"] == events[0]["snapshot_hash"]


def test_runtime_single_empty_snapshot() -> None:
    events = encode_dependency_snapshot(
        {"started_at": "2026-10-02T00:00:00Z", "uptime_ms": 0},
        [],
        {"instance_id": "process"},
    )
    assert len(events) == 1
    result = wire.snapshot(events[0])
    assert not result.dependencies and not result.HasField("part_index")
    assert result.snapshot_hash == wire.snapshot_hash([])


@pytest.mark.parametrize(
    "mode,enabled", [("none", True), ("http", False), ("http", True)]
)
def test_remote_planning_limits_preserve_local_sbom(
    monkeypatch, tmp_path, mode: str, enabled: bool
) -> None:
    from beacon_security._sbom_metadata import _MetadataCache
    from beacon_security.sbom import SbomInventory

    monkeypatch.setenv("BEACON_SECURITY_LOCAL_OUTPUT_ENABLED", "true")
    monkeypatch.setenv("BEACON_SECURITY_EXPORTER_MODE", mode)
    monkeypatch.setenv("BEACON_SECURITY_EXPORTER_ENDPOINT", "http://unused")
    monkeypatch.setenv(
        "BEACON_SECURITY_SBOM_EXPORTER_ENABLED", str(enabled).lower()
    )
    monkeypatch.setenv("BEACON_SECURITY_EXPORTER_SBOM_MAX_BYTES", "1")
    events = []
    inventory = SbomInventory(
        {"instance_id": "process"}, tmp_path, events.append
    )
    monkeypatch.setattr(inventory, "_loaded_modules", list)
    monkeypatch.setattr(
        inventory, "_load_metadata", lambda now: _MetadataCache(now, [], {})
    )
    inventory.refresh()
    assert (tmp_path / "application.cdx.json").exists()
    assert (
        json.loads((tmp_path / "application.cdx.json").read_text())[
            "bomFormat"
        ]
        == "CycloneDX"
    )
    assert inventory.health()["status"] == "current"
    if mode == "http" and enabled:
        assert events == [] and inventory._retry_publication
        monkeypatch.setenv(
            "BEACON_SECURITY_EXPORTER_SBOM_MAX_BYTES", "4194304"
        )
        inventory.refresh()
        assert events and not inventory._retry_publication
    else:
        assert events
