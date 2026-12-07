from __future__ import annotations

import json
from pathlib import Path

import pytest
from beacon_security.proto.beacon.security.v1 import export_pb2
from google.protobuf.json_format import ParseDict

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
    assert decoded == expected
    assert decoded.SerializeToString(deterministic=True) == encoded
    if isinstance(decoded, export_pb2.ExportFindingsRequest):
        assert all(
            f.HasField("sink") and f.HasField("coverage")
            for f in decoded.findings
        )
        if vector["valid"]:
            assert all(
                f.HasField("attack_evidence")
                and f.attack_evidence.status
                in ("unknown", "no_evidence", "suspected")
                for f in decoded.findings
            )
    response_type = (
        export_pb2.ExportFindingsResponse
        if isinstance(decoded, export_pb2.ExportFindingsRequest)
        else export_pb2.PublishSbomResponse
    )
    ParseDict(
        json.loads((path / "response.json").read_text()), response_type()
    )
