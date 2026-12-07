from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from . import config, log_binding, wire
from .proto.beacon.security.v1 import export_pb2
from .schema import event_record


class WireSnapshotLimitError(ValueError):
    """Remote planning failed without invalidating the local inventory."""


def component_identity(name: str, version: str) -> dict[str, str]:
    pair = json.dumps(
        [name, version], ensure_ascii=False, separators=(",", ":")
    )
    return {
        "name": name,
        "version": version,
        "hash": hashlib.md5(
            pair.encode("utf-8"), usedforsecurity=False
        ).hexdigest(),
    }


def dependency_entries(
    records: Iterable[Mapping[str, Any]],
) -> list[dict[str, str]]:
    unique = {}
    for record in records:
        if record.get("type") != "library" or not any(
            item.get("name") == "beacon:security:sbom:loaded"
            and item.get("value") == "true"
            for item in record.get("properties", ())
        ):
            continue
        dependency = component_identity(
            record["name"], record.get("version", "")
        )
        unique[json.dumps(dependency, sort_keys=True)] = dependency
    return [unique[key] for key in sorted(unique)]


def dependency_snapshot(
    event: Mapping[str, Any],
    records: Iterable[Mapping[str, Any]],
    identity: Mapping[str, Any],
) -> list[dict[str, Any]]:
    return encode_dependency_snapshot(
        event, dependency_entries(records), identity
    )


def encode_dependency_snapshot(
    event: Mapping[str, Any],
    rows: Sequence[Mapping[str, Any]],
    identity: Mapping[str, Any],
) -> list[dict[str, Any]]:
    envelope = event_record(
        {
            **event,
            "event_name": "beacon.security.sbom.inventory",
        },
        identity,
    )

    def encode(value: Any) -> bytes:
        return log_binding.encode(value)

    maximum = min(
        config.limit("beacon.security.evidence.max.bytes", 65536),
        config.limit("beacon.security.export.sbom.bytes-per-second", 262144)
        - log_binding.metadata_size(envelope),
    )
    envelope = {
        key: envelope[key]
        for key in (
            "schema_version",
            "source",
            "event_name",
            "instance_id",
            "observed_at",
            "started_at",
            "uptime_ms",
        )
    }
    envelope.update(
        collection_id="collection-" + str(uuid.uuid4()),
        snapshot_hash=wire.snapshot_hash(rows),
    )
    remote = (
        config.text("beacon.security.exporter.mode", "none")
        in {"http", "grpc"}
        and config.flag("beacon.security.sbom.exporter.enabled")
        and bool(
            config.text("beacon.security.sbom.exporter.endpoint")
            or config.text("beacon.security.exporter.endpoint")
        )
    )
    try:
        context = wire.export_context(identity) if remote else None
    except Exception as error:
        raise WireSnapshotLimitError("remote_context_unavailable") from error
    wire_maximum = min(
        config.limit(
            "beacon.security.exporter.sbom.max_bytes", 4 * 1024 * 1024
        ),
        config.limit("beacon.security.export.sbom.bytes-per-second", 262144),
    )

    def wire_size(value: dict) -> int:
        if context is None:
            return 0
        return export_pb2.PublishSbomRequest(
            context=context, snapshot=wire.snapshot(value)
        ).ByteSize()

    event_id = "inventory-" + str(uuid.uuid4())
    envelope["event_id"] = event_id
    whole = {**envelope, "dependencies": rows}
    if len(encode(whole)) <= maximum and (
        not remote or wire_size(whole) <= wire_maximum
    ):
        return [whole]
    split_envelope = {
        **envelope,
        "dependencies": [],
        "part_index": 2147483646,
        "part_count": 2147483647,
    }
    overhead = len(encode(split_envelope))
    wire_overhead = wire_size(split_envelope) + 16
    if overhead > maximum:
        raise ValueError("dependency_snapshot_envelope_exceeds_budget")
    if remote and wire_overhead > wire_maximum:
        raise WireSnapshotLimitError("remote_snapshot_envelope_exceeds_budget")
    chunks, size, wire_used = [[]], overhead, wire_overhead
    for row in rows:
        candidate = {**split_envelope, "dependencies": [row]}
        length = len(encode(candidate)) - overhead
        # Length-delimited Component plus conservative tag/length overhead.
        wire_length = wire.component(row).ByteSize() + 11
        if overhead + length > maximum:
            raise ValueError("dependency_snapshot_item_exceeds_budget")
        if remote and wire_overhead + wire_length > wire_maximum:
            raise WireSnapshotLimitError("remote_snapshot_item_exceeds_budget")
        chunk = chunks[-1]
        if size + length + bool(chunk) > maximum or (
            remote and wire_used + wire_length > wire_maximum
        ):
            chunk = []
            chunks.append(chunk)
            size = overhead
            wire_used = wire_overhead
        size += length + bool(chunk)
        wire_used += wire_length
        chunk.append(row)
    return [
        {
            **envelope,
            "event_id": "inventory-" + str(uuid.uuid4()),
            "dependencies": chunk,
            "part_index": index,
            "part_count": len(chunks),
        }
        for index, chunk in enumerate(chunks)
    ]
