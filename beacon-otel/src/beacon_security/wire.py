"""Map structural Security observations to the pinned protobuf contract."""

from __future__ import annotations

import hashlib
import json
import platform
import re
from collections.abc import Mapping, Sequence
from typing import Any

from . import config, log_binding
from .proto.beacon.security.v1 import common_pb2 as common
from .proto.beacon.security.v1 import export_pb2 as export
from .proto.beacon.security.v1 import finding_pb2 as findings
from .proto.beacon.security.v1 import sbom_pb2 as sbom
from .schema import PRODUCT, attack_evidence_fields


def _fields(value: Mapping[str, Any], names: str) -> dict[str, Any]:
    return {
        key: value[key]
        for key in names.split()
        if key in value and value[key] is not None
    }


def component(value: Mapping[str, Any]) -> common.Component:
    if not value.get("name") or any(
        not isinstance(value[key], str)
        for key in (
            "name",
            "version",
            "identity_hash",
            "artifact_sha256",
            "hash",
        )
        if key in value
    ):
        raise ValueError("invalid_snapshot_component")
    result = common.Component(**_fields(value, "name version artifact_sha256"))
    identity_hash = value.get("identity_hash", value.get("hash"))
    if identity_hash is not None:
        result.identity_hash = identity_hash
    return result


def finding(event: Mapping[str, Any]) -> findings.Finding:
    result = findings.Finding(
        event_id=event["occurrence_id"],
        time_unix_nano=log_binding.event_time(event["observed_at"]),
        **_fields(
            event,
            "instance_id finding_id fingerprint_version rule precision",
        ),
        sink=findings.SinkContext(
            **_fields(
                event.get("sink", {}),
                "function role location operation path_role input_part",
            )
        ),
        coverage=findings.Coverage(
            **_fields(
                event,
                "evidence_sampled evidence_sample_reason collection_complete "
                "coverage_gaps truncated truncation_reason",
            )
        ),
        attack_evidence=findings.AttackEvidence(
            **attack_evidence_fields(event.get("attack_evidence"))
        ),
    )
    if not result.event_id or not result.instance_id or not result.finding_id:
        raise ValueError("missing_finding_identity")
    if result.fingerprint_version != 1 or not result.rule:
        raise ValueError("invalid_finding_identity")
    if event.get("request"):
        result.request.CopyFrom(
            findings.RequestContext(
                **_fields(
                    event["request"], "method route status_code error_type"
                )
            )
        )
    if event.get("component"):
        result.component.CopyFrom(component(event["component"]))
    if event.get("trace_id"):
        result.trace.CopyFrom(
            findings.TraceContext(
                **_fields(event, "trace_id span_id trace_flags")
            )
        )
    if result.coverage.evidence_sampled:
        evidence = findings.Evidence(
            sources=[
                findings.Source(
                    **_fields(
                        row, "id type name location value_type value_length"
                    )
                )
                for row in event.get("sources", ())
            ],
            propagation=[
                findings.Propagation(
                    **_fields(row, "id parent_id source_id operation location")
                )
                for row in event.get("propagation", ())
            ],
            ranges=[
                findings.EvidenceRange(
                    **_fields(row, "source_id start end exact unit")
                )
                for row in event.get("ranges", ())
            ],
            stack=list(event.get("stack", ())),
        )
        if evidence.ByteSize():
            result.evidence.CopyFrom(evidence)
    return result


def snapshot(event: Mapping[str, Any]) -> sbom.SbomSnapshot:
    result = sbom.SbomSnapshot(
        time_unix_nano=log_binding.event_time(event["observed_at"]),
        **_fields(
            event,
            "event_id collection_id instance_id uptime_ms part_index "
            "part_count snapshot_hash",
        ),
        dependencies=[component(row) for row in event["dependencies"]],
    )
    if event.get("started_at"):
        result.started_at_unix_nano = log_binding.event_time(
            event["started_at"]
        )
    if (
        not result.event_id
        or not result.collection_id
        or not result.instance_id
    ):
        raise ValueError("missing_snapshot_identity")
    if result.HasField("part_index") != result.HasField("part_count") or (
        result.HasField("part_count")
        and (result.part_count < 2 or result.part_index >= result.part_count)
    ):
        raise ValueError("invalid_snapshot_parts")
    if not re.fullmatch(r"[0-9a-f]{64}", result.snapshot_hash) or (
        not result.HasField("part_count")
        and result.snapshot_hash != snapshot_hash(event["dependencies"])
    ):
        raise ValueError("invalid_snapshot_hash")
    return result


def _attribute(value: Any) -> common.AttributeValue:
    if value is None:
        return common.AttributeValue()
    if isinstance(value, bool):
        return common.AttributeValue(bool_value=value)
    if isinstance(value, str):
        if "://" in value and ("@" in value or "?" in value):
            value = "[REDACTED]"
        return common.AttributeValue(string_value=value)
    if isinstance(value, int):
        return common.AttributeValue(int_value=value)
    if isinstance(value, float):
        return common.AttributeValue(double_value=value)
    if isinstance(value, bytes):
        return common.AttributeValue(bytes_value=value)
    if isinstance(value, Mapping):
        return common.AttributeValue(
            kvlist_value=common.KeyValueList(values=_attributes(value))
        )
    if isinstance(value, Sequence):
        return common.AttributeValue(
            array_value=common.ArrayValue(
                values=[_attribute(item) for item in value]
            )
        )
    raise ValueError("unsupported_resource_attribute")


_PRIVATE_KEY = re.compile(
    r"^process\.(?:command|command_line|command_args|owner)$"
    r"|api[._-]?key|authorization|password|token|secret|credential",
    re.IGNORECASE,
)


def _attributes(values: Mapping[str, Any]) -> list[common.KeyValue]:
    return [
        common.KeyValue(key=key, value=_attribute(value))
        for key, value in sorted(values.items())
        if not _PRIVATE_KEY.search(key)
    ]


def export_context(identity: Mapping[str, Any]) -> common.ExportContext:
    from opentelemetry import trace
    from opentelemetry.sdk.resources import Resource

    resource = getattr(trace.get_tracer_provider(), "resource", None)
    if resource is None:
        resource = Resource.create(identity.get("service", {}))
    return common.ExportContext(
        producer=common.ProducerInfo(
            language="python",
            language_version=platform.python_version(),
            implementation="beacon-otel",
            implementation_version=config.VERSION,
        ),
        resource=common.Resource(attributes=_attributes(resource.attributes)),
        scope=common.InstrumentationScope(
            name=PRODUCT, version=config.VERSION
        ),
    )


def finding_request(
    context: common.ExportContext, events: Sequence[findings.Finding]
) -> export.ExportFindingsRequest:
    if not events or len({event.instance_id for event in events}) != 1:
        raise ValueError("finding_batch_requires_one_instance")
    return export.ExportFindingsRequest(context=context, findings=events)


def snapshot_hash(rows: Sequence[Mapping[str, Any]]) -> str:
    """SHA-256 of sorted canonical wire Component objects, encoded as UTF-8 JSON."""
    objects = []
    for row in rows:
        item = component(row)
        value = {"name": item.name, "version": item.version}
        for key in ("identity_hash", "artifact_sha256"):
            if item.HasField(key):
                value[key] = getattr(item, key)
        objects.append(value)

    def canonical(value: Any) -> str:
        return json.dumps(
            value, sort_keys=True, ensure_ascii=False, separators=(",", ":")
        )

    objects.sort(key=canonical)
    return hashlib.sha256(canonical(objects).encode("utf-8")).hexdigest()
