from __future__ import annotations

import pickle
from unittest.mock import Mock

from beacon_security.proto.beacon.security.v1 import (
    common_pb2,
    export_pb2,
    export_pb2_grpc,
    finding_pb2,
    sbom_pb2,
)


def test_finding_request_round_trip() -> None:
    finding = finding_pb2.Finding(
        event_id="ev-finding-1",
        time_unix_nano=1796601600000000001,
        instance_id="instance-1",
        finding_id="finding-" + "a" * 64,
        fingerprint_version=1,
        rule="sql_injection",
        precision="exact",
        attack_evidence=finding_pb2.AttackEvidence(status="unknown"),
        coverage=finding_pb2.Coverage(
            evidence_sampled=False, collection_complete=True
        ),
    )
    context = common_pb2.ExportContext(
        producer=common_pb2.ProducerInfo(
            language="python", implementation="beacon-otel"
        ),
        resource=common_pb2.Resource(
            attributes=[
                common_pb2.KeyValue(
                    key="service.name",
                    value=common_pb2.AttributeValue(string_value="orders"),
                )
            ]
        ),
        scope=common_pb2.InstrumentationScope(name="beacon_security"),
    )
    request = export_pb2.ExportFindingsRequest(
        context=context, findings=[finding]
    )
    decoded = export_pb2.ExportFindingsRequest.FromString(
        request.SerializeToString(deterministic=True)
    )
    assert decoded == request
    assert decoded.findings[0].time_unix_nano == 1796601600000000001
    assert not decoded.findings[0].HasField("evidence")
    assert not decoded.findings[0].coverage.evidence_sampled
    assert decoded.context.resource.attributes[0].value.WhichOneof(
        "value"
    ) == ("string_value")
    assert finding.DESCRIPTOR.full_name == "beacon.security.v1.Finding"
    assert pickle.loads(pickle.dumps(finding)) == finding


def test_sbom_request_round_trip_and_optional_zero_presence() -> None:
    snapshot = sbom_pb2.SbomSnapshot(
        event_id="ev-sbom-1",
        collection_id="collection-1",
        time_unix_nano=1796601600000000001,
        instance_id="instance-1",
        started_at_unix_nano=1796601600000000000,
        uptime_ms=0,
        snapshot_hash="b" * 64,
        dependencies=[common_pb2.Component(name="example", version="1.0")],
    )
    request = export_pb2.PublishSbomRequest(snapshot=snapshot)
    decoded = export_pb2.PublishSbomRequest.FromString(
        request.SerializeToString(deterministic=True)
    )
    assert decoded == request
    assert decoded.WhichOneof("update") == "snapshot"
    assert decoded.snapshot.HasField("uptime_ms")
    assert decoded.snapshot.uptime_ms == 0
    assert not decoded.snapshot.HasField("part_index")
    assert not decoded.snapshot.HasField("part_count")
    assert not decoded.snapshot.dependencies[0].HasField("artifact_sha256")
    assert snapshot.DESCRIPTOR.full_name == "beacon.security.v1.SbomSnapshot"
    assert pickle.loads(pickle.dumps(snapshot)) == snapshot


def test_generated_grpc_stubs_preserve_wire_method_names() -> None:
    channel = Mock()
    export_pb2_grpc.SecurityExportServiceStub(channel)
    assert [call.args[0] for call in channel.unary_unary.call_args_list] == [
        "/beacon.security.v1.SecurityExportService/ExportFindings",
        "/beacon.security.v1.SecurityExportService/PublishSbom",
    ]
    server = Mock()
    export_pb2_grpc.add_SecurityExportServiceServicer_to_server(
        export_pb2_grpc.SecurityExportServiceServicer(), server
    )
    assert server.add_registered_method_handlers.call_args.args[0] == (
        "beacon.security.v1.SecurityExportService"
    )
