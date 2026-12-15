"""HTTP/protobuf binding with separate persistent connections for each signal."""

from __future__ import annotations

import gzip
import http.client
import io
import socket
import ssl
import time
from collections.abc import Callable
from datetime import timezone
from email.utils import parsedate_to_datetime
from typing import Any, cast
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


def _send_before_deadline(
    connection: http.client.HTTPConnection,
    data: Any,
    remaining: Callable[[], float],
) -> None:
    if remaining() <= 0:
        connection.close()
        raise TimeoutError("security_http_deadline")
    if connection.sock is None:
        connection.connect()
    budget = remaining()
    if budget <= 0:
        connection.close()
        raise TimeoutError("security_http_deadline")
    connection.sock.settimeout(budget)
    http.client.HTTPConnection.send(connection, data)


class _DeadlineHTTPConnection(http.client.HTTPConnection):
    remaining: Callable[[], float]

    def send(self, data: Any) -> None:
        _send_before_deadline(self, data, self.remaining)


class _DeadlineHTTPSConnection(http.client.HTTPSConnection):
    remaining: Callable[[], float]

    def send(self, data: Any) -> None:
        _send_before_deadline(self, data, self.remaining)


class _DeadlineReader(io.RawIOBase):
    """Reapply remaining wall time on every raw read, including header lines."""

    _raw: io.RawIOBase
    _socket: socket.socket
    _remaining: Callable[[], float]

    def __init__(
        self, sock: socket.socket, remaining: Callable[[], float]
    ) -> None:
        super().__init__()
        self._socket = sock
        self._remaining = remaining
        self._raw = cast(io.RawIOBase, sock.makefile("rb", buffering=0))

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int | None:
        remaining = self._remaining()
        if remaining <= 0:
            raise TimeoutError("security_http_deadline")
        self._socket.settimeout(remaining)
        return self._raw.readinto(buffer)

    def close(self) -> None:
        raw = getattr(self, "_raw", None)
        if raw is not None:
            raw.close()
        super().close()


class _DeadlineResponse(http.client.HTTPResponse):
    def __init__(
        self,
        sock: socket.socket,
        *,
        remaining: Callable[[], float],
        **kwargs: Any,
    ) -> None:
        super().__init__(sock, **kwargs)
        # HTTPResponse has not read anything yet. Replace its default buffered
        # reader so even a peer dripping header/body bytes cannot extend time.
        self.fp.close()
        self.fp = io.BufferedReader(_DeadlineReader(sock, remaining))


class HttpProtobufTransport(RetryingTransport):
    mode: str = "http"
    _connections: dict[str, _DeadlineHTTPConnection | _DeadlineHTTPSConnection]

    _urls: dict[str, SplitResult]
    _sockets: dict[str, socket.socket]

    def __init__(
        self,
        settings: Settings,
        context: common_pb2.ExportContext,
        close_deadline: Callable[[], float | None],
    ) -> None:
        super().__init__(settings, context, close_deadline)
        self._connections = {}
        self._sockets = {}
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
    ) -> _DeadlineHTTPConnection | _DeadlineHTTPSConnection:
        connection = self._connections.get(signal)
        if connection is None:
            url = self._urls[signal]
            if url.scheme == "https":
                connection = _DeadlineHTTPSConnection(
                    url.hostname, url.port, timeout=timeout, context=self._tls
                )
            else:
                connection = _DeadlineHTTPConnection(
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
        deadline = time.monotonic() + timeout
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

        def remaining() -> float:
            return 0.0 if self._stop.is_set() else self._remaining(deadline)

        owner = self

        class Response(_DeadlineResponse):
            def __init__(self, sock: socket.socket, **kwargs: Any) -> None:
                owner._sockets[signal] = sock
                super().__init__(sock, remaining=remaining, **kwargs)

        connection = self._connection(signal, timeout)
        connection.remaining = remaining
        connection.response_class = Response
        try:
            connection.request(
                "POST",
                self._urls[signal].path or "/",
                body=data,
                headers=headers,
            )
            if remaining() <= 0:
                raise TimeoutError("security_http_deadline")
            response = connection.getresponse()
            data = response.read(1048577)
            if len(data) > 1048576:
                raise TransportError("response_too_large")
            # A bounded read can return a short body at EOF without IncompleteRead.
            if response.length:
                raise TransportError("incomplete_response")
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
            if remaining() <= 0:
                raise TimeoutError("security_http_deadline")
            return Reply(message.partial_success, delay)
        except ssl.SSLError:
            connection.close()
            self._connections.pop(signal, None)
            raise TransportError("tls_error") from None
        except (OSError, http.client.HTTPException):
            connection.close()
            self._connections.pop(signal, None)
            raise TransportError("connection_error", retryable=True) from None
        except TransportError:
            connection.close()
            self._connections.pop(signal, None)
            raise
        finally:
            self._sockets.pop(signal, None)

    def close(self) -> None:
        super().close()
        sockets = list(self._sockets.values()) + [
            connection.sock
            for connection in list(self._connections.values())
            if connection.sock is not None
        ]
        for sock in sockets:
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        for connection in list(self._connections.values()):
            connection.close()
