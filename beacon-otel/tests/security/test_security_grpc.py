from __future__ import annotations

import json
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any

import grpc
import pytest
from beacon_security.proto.beacon.security.v1 import export_pb2 as pb
from beacon_security.proto.beacon.security.v1 import export_pb2_grpc
from beacon_security.transport import Settings
from beacon_security.transport.grpc import GrpcTransport
from google.protobuf.json_format import ParseDict

VECTORS = Path(__file__).parent / "fixtures/wire-v1"
MANIFEST = json.loads((VECTORS / "manifest.json").read_text())


def vector(name: str) -> Any:
    cls = (
        pb.ExportFindingsRequest
        if name.startswith("finding")
        else pb.PublishSbomRequest
    )
    return cls.FromString((VECTORS / name / "request.bin").read_bytes())


@contextmanager
def receiver(
    plans: list | None = None, *, credentials: Any = None
) -> Iterator[tuple[str, list]]:
    received = []
    plans = plans if plans is not None else []

    class Service(export_pb2_grpc.SecurityExportServiceServicer):
        def handle(
            self, request: Any, context: Any, response_type: Any
        ) -> Any:
            received.append(
                (
                    request,
                    dict(context.invocation_metadata()),
                    context.time_remaining(),
                    time.monotonic(),
                )
            )
            plan = plans.pop(0) if plans else response_type()
            if isinstance(plan, grpc.StatusCode):
                context.abort(plan, "test transport status")
            if callable(plan):
                return plan(request, context)
            return plan

        def ExportFindings(
            self, request: Any, context: Any
        ) -> pb.ExportFindingsResponse:
            return self.handle(request, context, pb.ExportFindingsResponse)

        def PublishSbom(
            self, request: Any, context: Any
        ) -> pb.PublishSbomResponse:
            return self.handle(request, context, pb.PublishSbomResponse)

    with ThreadPoolExecutor(max_workers=2) as workers:
        server = grpc.server(
            workers,
            options=(("grpc.max_receive_message_length", 4 * 1024 * 1024),),
        )
        export_pb2_grpc.add_SecurityExportServiceServicer_to_server(
            Service(), server
        )
        port = (
            server.add_secure_port("127.0.0.1:0", credentials)
            if credentials
            else server.add_insecure_port("127.0.0.1:0")
        )
        server.start()
        try:
            yield (
                f"{'https' if credentials else 'http'}://127.0.0.1:{port}",
                received,
            )
        finally:
            server.stop(0).wait(2)


def transport(endpoint: str, context: Any, **settings: Any) -> GrpcTransport:
    configured = replace(
        Settings.load(),
        mode="grpc",
        findings_endpoint=endpoint,
        sbom_endpoint=endpoint,
        initial_backoff=0.001,
        max_backoff=0.002,
        **settings,
    )
    return GrpcTransport(configured, context, lambda: None)


@pytest.mark.parametrize(
    "entry", MANIFEST["vectors"], ids=lambda entry: entry["name"]
)
def test_grpc_shared_wire_vectors(entry: dict) -> None:
    request = vector(entry["name"])
    cls = (
        pb.ExportFindingsResponse
        if isinstance(request, pb.ExportFindingsRequest)
        else pb.PublishSbomResponse
    )
    response = ParseDict(
        json.loads((VECTORS / entry["name"] / "response.json").read_text()),
        cls(),
    )
    with receiver([response]) as (endpoint, received):
        client = transport(
            endpoint,
            request.context,
            headers=(("authorization", "Bearer test"),),
        )
        try:
            result = (
                client.export_findings(request.findings, time.monotonic() + 2)
                if isinstance(request, pb.ExportFindingsRequest)
                else client.publish_sbom(
                    request.snapshot, time.monotonic() + 2
                )
            )
            assert bool(result.failed) == (not entry["valid"])
            assert len(received) == 1
            request.DiscardUnknownFields()
            received[0][0].DiscardUnknownFields()
            assert received[0][0] == request
            assert set(result.failed) == {
                row.event_id for row in response.partial_success.rejected
            }
            assert received[0][1]["authorization"] == "Bearer test"
            assert 0 < received[0][2] <= 2.1
        finally:
            client.close()


@pytest.mark.parametrize(
    "status",
    [
        grpc.StatusCode.UNAVAILABLE,
        grpc.StatusCode.DEADLINE_EXCEEDED,
        grpc.StatusCode.RESOURCE_EXHAUSTED,
    ],
)
def test_retryable_grpc_status(status: grpc.StatusCode) -> None:
    request = vector("finding-minimal")
    with receiver([status]) as (endpoint, received):
        client = transport(endpoint, request.context)
        try:
            result = client.export_findings(
                request.findings, time.monotonic() + 2
            )
            assert not result.failed and result.attempts == 2
            assert received[0][0] == received[1][0]
        finally:
            client.close()


@pytest.mark.parametrize(
    "status",
    [
        grpc.StatusCode.INVALID_ARGUMENT,
        grpc.StatusCode.UNAUTHENTICATED,
        grpc.StatusCode.PERMISSION_DENIED,
        grpc.StatusCode.UNIMPLEMENTED,
    ],
)
def test_nonretryable_grpc_status(status: grpc.StatusCode) -> None:
    request = vector("finding-minimal")
    with receiver([status]) as (endpoint, received):
        client = transport(endpoint, request.context)
        try:
            result = client.export_findings(
                request.findings, time.monotonic() + 2
            )
            assert result.failed == {
                request.findings[0].event_id: "grpc_" + status.name.lower()
            }
            assert len(received) == 1
        finally:
            client.close()


def test_grpc_partial_success_and_resource_exhaustion_splitting() -> None:
    request = vector("finding-multiple")
    partial = pb.ExportFindingsResponse(
        partial_success=pb.PartialSuccess(
            rejected_events=1,
            rejected=[
                pb.RejectedEvent(
                    event_id=request.findings[1].event_id, retryable=True
                )
            ],
            retry_after_ms=20,
        )
    )
    with receiver([partial]) as (endpoint, received):
        client = transport(endpoint, request.context)
        try:
            assert not client.export_findings(
                request.findings, time.monotonic() + 2
            ).failed
            assert [f.event_id for f in received[1][0].findings] == [
                request.findings[1].event_id
            ]
            assert received[1][3] - received[0][3] >= 0.015
        finally:
            client.close()
    with receiver([grpc.StatusCode.RESOURCE_EXHAUSTED]) as (
        endpoint,
        received,
    ):
        client = transport(endpoint, request.context)
        try:
            assert not client.export_findings(
                request.findings, time.monotonic() + 2
            ).failed
            assert [len(row[0].findings) for row in received] == [2, 2]
        finally:
            client.close()

    def size_error(_request: Any, context: Any) -> None:
        context.abort(
            grpc.StatusCode.RESOURCE_EXHAUSTED,
            "Received message larger than max (2048 vs. 1024)",
        )

    with receiver([size_error]) as (
        endpoint,
        received,
    ):
        client = transport(endpoint, request.context)
        try:
            assert not client.export_findings(
                request.findings, time.monotonic() + 2
            ).failed
            assert [len(row[0].findings) for row in received] == [2, 1, 1]
        finally:
            client.close()


def test_grpc_attempts_and_deadline_are_bounded() -> None:
    request = vector("finding-minimal")
    with receiver([grpc.StatusCode.UNAVAILABLE] * 10) as (endpoint, received):
        client = transport(endpoint, request.context, max_attempts=2)
        try:
            result = client.export_findings(
                request.findings, time.monotonic() + 2
            )
            assert (
                result.failed and result.attempts == 2 and len(received) == 2
            )
        finally:
            client.close()

    def blocked(request: Any, context: Any) -> Any:
        time.sleep(0.15)
        return pb.ExportFindingsResponse()

    with receiver([blocked]) as (endpoint, received):
        client = transport(endpoint, request.context, max_attempts=1)
        try:
            start = time.monotonic()
            result = client.export_findings(request.findings, start + 0.03)
            assert result.failed and time.monotonic() - start < 0.15
        finally:
            client.close()
