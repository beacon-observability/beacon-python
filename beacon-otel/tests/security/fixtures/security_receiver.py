"""In-memory receiver oracle for producer conformance tests; no backend claims."""

from __future__ import annotations

import re

from beacon_security import wire
from beacon_security.proto.beacon.security.v1 import export_pb2 as pb


class ReferenceReceiver:
    def __init__(self) -> None:
        self.findings: dict[str, bytes] = {}
        self.parts: dict[tuple[str, str], dict[int, object]] = {}
        self.inventories: dict[str, object] = {}

    def export_findings(
        self, request: pb.ExportFindingsRequest
    ) -> pb.ExportFindingsResponse:
        if (
            not request.findings
            or len({f.instance_id for f in request.findings}) != 1
        ):
            raise ValueError("invalid_batch")
        response = pb.ExportFindingsResponse()
        for finding in request.findings:
            raw = finding.SerializeToString(deterministic=True)
            valid = (
                finding.event_id
                and finding.time_unix_nano > 0
                and finding.instance_id
                and finding.finding_id
                and finding.fingerprint_version == 1
                and finding.HasField("sink")
                and finding.HasField("coverage")
                and finding.HasField("attack_evidence")
                and finding.attack_evidence.status
                in ("unknown", "no_evidence", "suspected")
            )
            if (
                finding.event_id in self.findings
                and self.findings[finding.event_id] != raw
            ):
                valid = False
            if valid:
                self.findings[finding.event_id] = raw
            else:
                response.partial_success.rejected_events += 1
                response.partial_success.rejected.add(
                    event_id=finding.event_id, code="invalid_event"
                )
        return response

    def publish_sbom(
        self, request: pb.PublishSbomRequest
    ) -> pb.PublishSbomResponse:
        value = request.snapshot
        response = pb.PublishSbomResponse()

        def reject() -> pb.PublishSbomResponse:
            response.partial_success.rejected_events = 1
            response.partial_success.rejected.add(
                event_id=value.event_id, code="invalid_event"
            )
            return response

        if not (
            value.event_id
            and value.collection_id
            and value.instance_id
            and value.time_unix_nano > 0
            and re.fullmatch(r"[0-9a-f]{64}", value.snapshot_hash)
            and all(row.name for row in value.dependencies)
        ):
            return reject()
        if value.HasField("part_index") != value.HasField("part_count"):
            return reject()
        count = value.part_count if value.HasField("part_count") else 1
        index = value.part_index if value.HasField("part_index") else 0
        if value.HasField("part_count") and (count < 2 or index >= count):
            return reject()
        latest = self.inventories.get(value.instance_id)
        if latest is not None and latest.time_unix_nano > value.time_unix_nano:
            return response
        parts = self.parts.setdefault(
            (value.instance_id, value.collection_id), {}
        )
        if index in parts:
            if parts[index] != value:
                return reject()
            return response
        if parts:
            first = next(iter(parts.values()))
            for field in (
                "time_unix_nano",
                "started_at_unix_nano",
                "uptime_ms",
                "snapshot_hash",
                "part_count",
            ):
                if getattr(first, field) != getattr(value, field):
                    return reject()
            for field in ("started_at_unix_nano", "uptime_ms", "part_count"):
                if first.HasField(field) != value.HasField(field):
                    return reject()
        retained = type(value)()
        retained.CopyFrom(value)
        parts[index] = retained
        if len(parts) != count:
            return response
        dependencies = [
            row for index in range(count) for row in parts[index].dependencies
        ]
        objects = [
            {field.name: data for field, data in row.ListFields()}
            for row in dependencies
        ]
        if len({row.SerializeToString() for row in dependencies}) != len(
            dependencies
        ):
            return reject()
        if wire.snapshot_hash(objects) != value.snapshot_hash:
            del parts[index]
            return reject()
        combined = type(value)()
        combined.CopyFrom(value)
        del combined.dependencies[:]
        combined.dependencies.extend(dependencies)
        self.inventories[value.instance_id] = combined
        return response
