from __future__ import annotations

import json
import time
from pathlib import Path

import pytest
from beacon_security import wire
from beacon_security.proto.beacon.security.v1 import export_pb2
from beacon_security.transport import Reply, RetryingTransport, Settings
from google.protobuf.json_format import MessageToDict, ParseDict
from security_receiver import ReferenceReceiver

VECTORS = Path(__file__).parent / "fixtures/wire-v1"
MANIFEST = json.loads((VECTORS / "manifest.json").read_text())
TYPES = {
    "beacon.security.v1.ExportFindingsRequest": export_pb2.ExportFindingsRequest,
    "beacon.security.v1.PublishSbomRequest": export_pb2.PublishSbomRequest,
}


@pytest.mark.parametrize(
    "vector", MANIFEST["vectors"], ids=lambda v: v["name"]
)
def test_wire_vector_bytes_and_proto_json(vector: dict) -> None:
    path = VECTORS / vector["name"]
    message_type = TYPES[vector["type"]]
    encoded = (path / "request.bin").read_bytes()
    decoded = message_type.FromString(encoded)
    expected = ParseDict(
        json.loads((path / "request.json").read_text()), message_type()
    )
    known = message_type.FromString(encoded)
    known.DiscardUnknownFields()
    assert known == expected
    assert message_type.FromString(decoded.SerializeToString()) == decoded
    receiver = ReferenceReceiver()
    if isinstance(decoded, export_pb2.ExportFindingsRequest):
        response = receiver.export_findings(decoded)
    else:
        response = receiver.publish_sbom(decoded)
    expected_response = ParseDict(
        json.loads((path / "response.json").read_text()), type(response)()
    )
    assert response == expected_response
    assert bool(response.partial_success.rejected_events) != vector["valid"]


def test_all_snapshot_hash_inputs() -> None:
    cases = json.loads((VECTORS / "snapshot-hash-v1.json").read_text())
    assert len(cases["vectors"]) == 11
    assert len(cases["invalid_inputs"]) == 5
    for row in cases["vectors"]:
        assert wire.snapshot_hash(row["dependencies"]) == row["sha256"]
    for row in cases["invalid_inputs"]:
        with pytest.raises(ValueError):
            wire.snapshot_hash(row["dependencies"])


def test_partial_success_vectors() -> None:
    cases = json.loads((VECTORS / "partial-success-v1.json").read_text())
    assert len(cases["vectors"]) == 5
    for case in cases["vectors"]:
        reply = ParseDict(
            case["response"], export_pb2.ExportFindingsResponse()
        )
        request = export_pb2.ExportFindingsRequest()
        for key in case["request_event_ids"]:
            request.findings.add(event_id=key, instance_id="instance")
        calls = []

        class Transport(RetryingTransport):
            def _call(
                self,
                signal: str,
                request: export_pb2.ExportFindingsRequest
                | export_pb2.PublishSbomRequest,
                timeout: float,
            ) -> Reply:
                assert isinstance(request, export_pb2.ExportFindingsRequest)
                calls.append([row.event_id for row in request.findings])
                return Reply(
                    reply.partial_success
                    if len(calls) == 1
                    else export_pb2.PartialSuccess()
                )

        client = Transport(Settings.load(), request.context, lambda: None)
        result = client._deliver(
            "findings", request.findings, time.monotonic() + 2
        )
        if case["valid"]:
            assert list(result.failed) == case["failed_event_ids"]
            assert calls[1:] == (
                [case["retry_event_ids"]] if case["retry_event_ids"] else []
            )
        else:
            assert len(calls) == 1
            assert set(result.failed.values()) == {"invalid_partial_success"}


def test_receiver_scenarios() -> None:
    cases = json.loads((VECTORS / "receiver-scenarios.json").read_text())
    assert len(cases["scenarios"]) == 10
    for scenario in cases["scenarios"]:
        receiver = ReferenceReceiver()
        for step in scenario["steps"]:
            name = step["request"]
            data = (VECTORS / name / "request.bin").read_bytes()
            if name.startswith("finding"):
                response = receiver.export_findings(
                    export_pb2.ExportFindingsRequest.FromString(data)
                )
            else:
                response = receiver.publish_sbom(
                    export_pb2.PublishSbomRequest.FromString(data)
                )
            expect = step["expect"]
            assert [
                row.event_id for row in response.partial_success.rejected
            ] == expect["rejected_event_ids"], name
            assert sorted(receiver.findings) == expect["finding_event_ids"]
            inventory = expect["inventory"]
            if inventory is None:
                assert not receiver.inventories
                continue
            instance = inventory["instance_id"]
            actual = receiver.inventories[instance]
            assert actual.collection_id == inventory["collection_id"]
            assert actual.snapshot_hash == inventory["snapshot_hash"]
            assert [
                MessageToDict(item, preserving_proto_field_name=True)
                for item in actual.dependencies
            ] == inventory["dependencies"]
            parts = receiver.parts[instance, actual.collection_id]
            assert [parts[i].event_id for i in sorted(parts)] == inventory[
                "event_ids"
            ]
