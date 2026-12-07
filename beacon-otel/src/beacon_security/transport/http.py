"""HTTP/protobuf binding with separate persistent connections for each signal."""

from __future__ import annotations

import gzip
import http.client
import socket
import ssl
import time
from collections.abc import Callable
from datetime import timezone
from email.utils import parsedate_to_datetime
from urllib.parse import SplitResult, urlsplit

from google.protobuf.message import DecodeError

from .. import config
from ..proto.beacon.security.v1 import common_pb2, export_pb2
from . import (
    Reply,
    RetryingTransport,
    Settings,
    TransportError,
    validate_endpoint,
)


def retry_after(value: str | None) -> float:
    if not value:
        return 0
    try:
        return max(0, float(value))
    except ValueError:
        try:
            stamp = parsedate_to_datetime(value)
            if stamp.tzinfo is None:
                stamp = stamp.replace(tzinfo=timezone.utc)
            return max(0, stamp.timestamp() - time.time())
        except (ValueError, TypeError, OverflowError):
            return 0


class HttpProtobufTransport(RetryingTransport):
    mode: str = "http"
    _connections: dict[str, http.client.HTTPConnection]

    _urls: dict[str, SplitResult]

    def __init__(
        self,
        settings: Settings,
        context: common_pb2.ExportContext,
        close_deadline: Callable[[], float | None],
    ) -> None:
        super().__init__(settings, context, close_deadline)
        self._connections = {}
        self._urls = {}
        if bool(self.settings.cert_file) != bool(self.settings.key_file):
            raise ValueError("security_tls_cert_key_required")
        self._tls = ssl.create_default_context(
            cafile=self.settings.ca_file or None
        )
        if self.settings.cert_file:
            self._tls.load_cert_chain(
                self.settings.cert_file, self.settings.key_file
            )
        for signal, endpoint in (
            ("findings", self.settings.findings_endpoint),
            ("sbom", self.settings.sbom_endpoint),
        ):
            if endpoint:
                validate_endpoint(endpoint)
                self._urls[signal] = urlsplit(endpoint)

    def _connection(
        self, signal: str, timeout: float
    ) -> http.client.HTTPConnection:
        connection = self._connections.get(signal)
        if connection is None:
            url = self._urls[signal]
            if url.scheme == "https":
                connection = http.client.HTTPSConnection(
                    url.hostname, url.port, timeout=timeout, context=self._tls
                )
            else:
                connection = http.client.HTTPConnection(
                    url.hostname, url.port, timeout=timeout
                )
            self._connections[signal] = connection
        connection.timeout = timeout
        if connection.sock is not None:
            connection.sock.settimeout(timeout)
        return connection

    def _call(
        self,
        signal: str,
        request: export_pb2.ExportFindingsRequest
        | export_pb2.PublishSbomRequest,
        timeout: float,
    ) -> Reply:
        data = request.SerializeToString(deterministic=True)
        headers = {
            **dict(self.settings.headers),
            "Content-Type": "application/x-protobuf",
            "Accept": "application/x-protobuf",
            "User-Agent": f"beacon-python/{config.VERSION}",
        }
        if self.settings.compression == "gzip":
            data = gzip.compress(data, mtime=0)
            headers["Content-Encoding"] = "gzip"
        headers["Content-Length"] = str(len(data))
        connection = self._connection(signal, timeout)
        try:
            connection.request(
                "POST",
                self._urls[signal].path or "/",
                body=data,
                headers=headers,
            )
            response = connection.getresponse()
            data = response.read(1048577)
            if len(data) > 1048576:
                raise TransportError("response_too_large")
            delay = retry_after(response.getheader("Retry-After"))
            if response.status != 200:
                raise TransportError(
                    f"http_{response.status}",
                    retryable=response.status in {429, 503},
                    too_large=response.status == 413,
                    retry_after=delay,
                )
            if (
                response.getheader("Content-Type", "")
                .partition(";")[0]
                .strip()
                .lower()
                != "application/x-protobuf"
            ):
                raise TransportError("invalid_response_content_type")
            message = (
                export_pb2.ExportFindingsResponse()
                if signal == "findings"
                else export_pb2.PublishSbomResponse()
            )
            try:
                message.ParseFromString(data)
            except DecodeError as error:
                raise TransportError("invalid_response_protobuf") from error
            return Reply(message.partial_success, delay)
        except (OSError, http.client.HTTPException):
            connection.close()
            self._connections.pop(signal, None)
            raise TransportError("connection_error", retryable=True) from None
        except TransportError:
            connection.close()
            self._connections.pop(signal, None)
            raise

    def close(self) -> None:
        super().close()
        for connection in list(self._connections.values()):
            sock = connection.sock
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            connection.close()
