"""Unary gRPC binding for the same pinned Security request/response messages."""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path
from urllib.parse import urlsplit

import grpc

from ..proto.beacon.security.v1 import common_pb2, export_pb2, export_pb2_grpc
from . import (
    Reply,
    RetryingTransport,
    Settings,
    TransportError,
    validate_endpoint,
)


class GrpcTransport(RetryingTransport):
    mode: str = "grpc"
    _channels: dict[str, grpc.Channel]
    _stubs: dict[str, export_pb2_grpc.SecurityExportServiceStub]

    def __init__(
        self,
        settings: Settings,
        context: common_pb2.ExportContext,
        close_deadline: Callable[[], float | None],
    ) -> None:
        super().__init__(settings, context, close_deadline)
        self._channels, self._stubs = {}, {}
        if bool(settings.cert_file) != bool(settings.key_file):
            raise ValueError("security_tls_cert_key_required")
        for signal, endpoint in (
            ("findings", settings.findings_endpoint),
            ("sbom", settings.sbom_endpoint),
        ):
            if not endpoint:
                continue
            validate_endpoint(endpoint, grpc=True)
            url = urlsplit(endpoint)
            target = url.netloc
            if url.port is None:
                target += ":443" if url.scheme == "https" else ":80"
            options = (
                ("grpc.max_receive_message_length", 1048576),
                (
                    "grpc.max_send_message_length",
                    max(settings.max_bytes, settings.sbom_max_bytes),
                ),
            )
            if url.scheme == "https":
                credentials = grpc.ssl_channel_credentials(
                    root_certificates=Path(settings.ca_file).read_bytes()
                    if settings.ca_file
                    else None,
                    private_key=Path(settings.key_file).read_bytes()
                    if settings.key_file
                    else None,
                    certificate_chain=Path(settings.cert_file).read_bytes()
                    if settings.cert_file
                    else None,
                )
                channel = grpc.secure_channel(
                    target, credentials, options=options
                )
            else:
                channel = grpc.insecure_channel(target, options=options)
            self._channels[signal] = channel
            self._stubs[signal] = export_pb2_grpc.SecurityExportServiceStub(
                channel
            )

    def _call(
        self,
        signal: str,
        request: export_pb2.ExportFindingsRequest
        | export_pb2.PublishSbomRequest,
        timeout: float,
    ) -> Reply:
        stub = self._stubs[signal]
        method = (
            stub.ExportFindings if signal == "findings" else stub.PublishSbom
        )
        try:
            response = method(
                request,
                timeout=timeout,
                metadata=self.settings.headers,
                compression=grpc.Compression.Gzip
                if self.settings.compression == "gzip"
                else grpc.Compression.NoCompression,
            )
            return Reply(response.partial_success)
        except grpc.RpcError as error:
            code = error.code()
            retryable = code in {
                grpc.StatusCode.UNAVAILABLE,
                grpc.StatusCode.RESOURCE_EXHAUSTED,
                grpc.StatusCode.DEADLINE_EXCEEDED,
            }
            detail = (error.details() or "").lower()
            size_failure = (
                code == grpc.StatusCode.RESOURCE_EXHAUSTED
                and not re.search(
                    r"quota|rate[ -]?limit|throttl|per[ -]?second", detail
                )
                and re.search(
                    r"too_large|(?:message|payload) (?:larger than max|size exceeds|too large)",
                    detail,
                )
                is not None
            )
            raise TransportError(
                "grpc_" + code.name.lower(),
                retryable=retryable and not size_failure,
                too_large=size_failure,
            ) from None

    def close(self) -> None:
        super().close()
        for channel in self._channels.values():
            channel.close()
