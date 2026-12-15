"""Dedicated bounded Security transport, independent of OTel Logs."""

from __future__ import annotations

import random
import re
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Protocol
from urllib.parse import unquote, urlsplit

from .. import config
from ..proto.beacon.security.v1 import (
    common_pb2,
    export_pb2,
    finding_pb2,
    sbom_pb2,
)


@dataclass(frozen=True)
class Settings:
    mode: str
    findings_endpoint: str
    sbom_endpoint: str
    headers: tuple[tuple[str, str], ...]
    compression: str
    timeout: float
    max_attempts: int
    max_elapsed: float
    initial_backoff: float
    max_backoff: float
    max_events: int
    max_bytes: int
    flush_interval: float
    sbom_max_bytes: int
    ca_file: str
    cert_file: str
    key_file: str

    @classmethod
    def load(cls) -> Settings:
        prefix = "beacon.security.exporter."
        mode = config.text(prefix + "mode", "none").lower()
        if mode not in {"none", "http", "grpc"}:
            raise ValueError("invalid_security_transport_mode")
        compression = config.text(prefix + "compression", "gzip").lower()
        if compression not in {"gzip", "none"}:
            raise ValueError("invalid_security_compression")
        base = config.text(prefix + "endpoint").rstrip("/")

        def endpoint(signal: str, path: str) -> str:
            if not config.flag(f"beacon.security.{signal}.exporter.enabled"):
                return ""
            override = config.text(
                f"beacon.security.{signal}.exporter.endpoint"
            )
            return override or (base + path if base else "")

        headers = []
        raw_headers = config.text(prefix + "headers")
        for item in raw_headers.split(",") if raw_headers else ():
            if any(ord(c) < 32 or ord(c) > 126 for c in item) or re.search(
                r"%(?![0-9a-fA-F]{2})", item.partition("=")[2]
            ):
                raise ValueError("invalid_security_headers")
            key, sep, value = item.partition("=")
            key, value = key.strip().lower(), unquote(value.strip())
            if (
                not sep
                or re.fullmatch(r"[a-z0-9_.-]+", key) is None
                or key.endswith("-bin")
                or any(ord(c) < 32 or ord(c) > 126 for c in value)
            ):
                raise ValueError("invalid_security_headers")
            if key in {
                "host",
                "content-length",
                "content-type",
                "content-encoding",
                "accept",
                "user-agent",
            }:
                raise ValueError("reserved_security_header")
            headers.append((key, value))
        timeout = config.text(prefix + "timeout_ms", "10000")
        if not re.fullmatch("[0-9]{1,10}", timeout) or int(timeout) <= 0:
            raise ValueError("invalid_security_timeout")
        return cls(
            mode=mode,
            findings_endpoint=endpoint(
                "findings", "/v1/security/findings" if mode == "http" else ""
            ),
            sbom_endpoint=endpoint(
                "sbom", "/v1/security/sbom/snapshots" if mode == "http" else ""
            ),
            headers=tuple(headers),
            compression=compression,
            timeout=int(timeout) / 1000,
            max_attempts=min(
                100, config.limit(prefix + "retry.max_attempts", 5)
            ),
            max_elapsed=config.limit(prefix + "retry.max_elapsed_ms", 30000)
            / 1000,
            initial_backoff=config.limit(
                prefix + "retry.initial_backoff_ms", 200
            )
            / 1000,
            max_backoff=config.limit(prefix + "retry.max_backoff_ms", 10000)
            / 1000,
            max_events=min(
                10000, config.limit(prefix + "batch.max_events", 1000)
            ),
            max_bytes=config.limit(prefix + "batch.max_bytes", 1048576),
            flush_interval=config.limit(
                prefix + "batch.flush_interval_ms", 5000
            )
            / 1000,
            sbom_max_bytes=config.limit(
                prefix + "sbom.max_bytes", 4 * 1024 * 1024
            ),
            ca_file=config.text(prefix + "tls.ca_file"),
            cert_file=config.text(prefix + "tls.cert_file"),
            key_file=config.text(prefix + "tls.key_file"),
        )


def validate_endpoint(endpoint: str, *, grpc: bool = False) -> None:
    url = urlsplit(endpoint)
    if (
        url.scheme not in {"http", "https"}
        or not url.hostname
        or url.username is not None
        or url.password is not None
        or url.query
        or url.fragment
    ):
        raise ValueError("invalid_security_endpoint")
    if grpc and url.path not in {"", "/"}:
        raise ValueError("invalid_security_grpc_path")
    if url.port is not None and not 0 < url.port < 65536:
        raise ValueError("invalid_security_port")


@dataclass
class ExportResult:
    failed: dict[str, str] = field(default_factory=dict)
    attempts: int = 0
    disabled: bool = False


class SecurityTransport(Protocol):
    mode: str
    status: str

    def export_findings(
        self, events: Sequence[finding_pb2.Finding], deadline: float
    ) -> ExportResult: ...
    def publish_sbom(
        self, snapshot: sbom_pb2.SbomSnapshot, deadline: float
    ) -> ExportResult: ...
    def flush(self, deadline: float) -> bool: ...
    def close(self) -> None: ...


class DisabledTransport:
    mode: str = "none"
    status: str = "disabled"

    def __init__(
        self, settings: Settings | None = None, *, status: str = "disabled"
    ) -> None:
        self.settings = settings
        self.status = status
        self.mode = settings.mode if settings else "none"

    def export_findings(
        self, events: Sequence[finding_pb2.Finding], deadline: float
    ) -> ExportResult:
        return ExportResult(disabled=True)

    def publish_sbom(
        self, snapshot: sbom_pb2.SbomSnapshot, deadline: float
    ) -> ExportResult:
        return ExportResult(disabled=True)

    def flush(self, deadline: float) -> bool:
        return True

    def close(self) -> None:
        pass


class TransportError(Exception):
    retryable: bool
    too_large: bool
    retry_after: float
    code: str

    def __init__(
        self,
        code: str,
        *,
        retryable: bool = False,
        too_large: bool = False,
        retry_after: float = 0,
    ) -> None:
        super().__init__(code)
        self.code = code
        self.retryable = retryable
        self.too_large = too_large
        self.retry_after = retry_after


@dataclass(frozen=True)
class Reply:
    partial: export_pb2.PartialSuccess
    retry_after: float = 0


class RetryingTransport:
    """Synchronous delivery on the two existing workers; no retry queue/replay."""

    mode: str = ""
    status: str = "ready"
    settings: Settings
    context: common_pb2.ExportContext
    close_deadline: Callable[[], float | None]
    _stop: threading.Event

    def __init__(
        self,
        settings: Settings,
        context: common_pb2.ExportContext,
        close_deadline: Callable[[], float | None],
    ) -> None:
        self.settings, self.context, self.close_deadline = (
            settings,
            context,
            close_deadline,
        )
        self._stop = threading.Event()

    def _call(
        self,
        signal: str,
        request: export_pb2.ExportFindingsRequest
        | export_pb2.PublishSbomRequest,
        timeout: float,
    ) -> Reply:
        raise NotImplementedError

    def _remaining(self, deadline: float) -> float:
        closing = self.close_deadline()
        if closing is not None:
            deadline = min(deadline, closing)
        return max(0.0, deadline - time.monotonic())

    def _wait(self, delay: float, deadline: float) -> bool:
        due = time.monotonic() + delay
        while not self._stop.is_set():
            remaining = self._remaining(deadline)
            if not remaining:
                return False
            wait = due - time.monotonic()
            if wait <= 0:
                return True
            self._stop.wait(min(wait, remaining, 0.05))
        return False

    def _request(
        self, signal: str, events: Sequence
    ) -> export_pb2.ExportFindingsRequest | export_pb2.PublishSbomRequest:
        if signal == "findings":
            return export_pb2.ExportFindingsRequest(
                context=self.context, findings=events
            )
        return export_pb2.PublishSbomRequest(
            context=self.context, snapshot=events[0]
        )

    def _deliver(
        self, signal: str, events: Sequence, deadline: float, attempt: int = 1
    ) -> ExportResult:
        pending = list(events)
        result = ExportResult()
        reason = "retry_exhausted"
        while (
            pending
            and attempt <= self.settings.max_attempts
            and not self._stop.is_set()
        ):
            remaining = self._remaining(deadline)
            if not remaining:
                break
            delay = 0.0
            split = False
            result.attempts += 1
            try:
                self.status = "exporting"
                reply = self._call(
                    signal,
                    self._request(signal, pending),
                    min(remaining, self.settings.timeout),
                )
                if self._remaining(deadline) <= 0:
                    raise TransportError("deadline_exceeded")
                partial = reply.partial
                rejected = {row.event_id: row for row in partial.rejected}
                if (
                    partial.rejected_events != len(partial.rejected)
                    or len(rejected) != len(partial.rejected)
                    or not set(rejected).issubset(
                        {e.event_id for e in pending}
                    )
                ):
                    raise TransportError("invalid_partial_success")
                retry = []
                for event in pending:
                    row = rejected.get(event.event_id)
                    if row is None:
                        continue
                    if row.retryable:
                        retry.append(event)
                    else:
                        result.failed[event.event_id] = "receiver_rejected"
                pending = retry
                delay = max(
                    reply.retry_after, partial.retry_after_ms / 1000, 0
                )
            except TransportError as error:
                reason = error.code
                split = (
                    error.too_large
                    and signal == "findings"
                    and len(pending) > 1
                )
                if not split and not error.retryable:
                    break
                delay = error.retry_after
            except OSError:
                reason = "connection_error"
            if not pending:
                break
            attempt += 1
            if attempt > self.settings.max_attempts:
                break
            backoff = min(
                self.settings.max_backoff,
                self.settings.initial_backoff * 2 ** (attempt - 2),
            )
            delay = max(delay, random.uniform(0, backoff))
            if delay >= self._remaining(deadline) or not self._wait(
                delay, deadline
            ):
                break
            if split:
                middle = len(pending) // 2
                for chunk in (pending[:middle], pending[middle:]):
                    child = self._deliver(signal, chunk, deadline, attempt)
                    result.failed.update(child.failed)
                    result.attempts += child.attempts
                pending = []
                break
        result.failed.update({event.event_id: reason for event in pending})
        self.status = "error" if result.failed else "ready"
        return result

    def export_findings(
        self, events: Sequence[finding_pb2.Finding], deadline: float
    ) -> ExportResult:
        if not self.settings.findings_endpoint:
            return ExportResult(disabled=True)
        deadline = min(deadline, time.monotonic() + self.settings.max_elapsed)
        result = ExportResult()
        batch: list[finding_pb2.Finding] = []
        envelope_size = self._request("findings", []).ByteSize()
        batch_size = envelope_size
        for event in events:
            size = event.ByteSize()
            encoded_size = 1 + max(1, (size.bit_length() + 6) // 7) + size
            if batch and (
                len(batch) >= self.settings.max_events
                or batch[0].instance_id != event.instance_id
                or batch_size + encoded_size > self.settings.max_bytes
            ):
                child = self._deliver("findings", batch, deadline)
                result.failed.update(child.failed)
                result.attempts += child.attempts
                batch = []
                batch_size = envelope_size
            if envelope_size + encoded_size > self.settings.max_bytes:
                result.failed[event.event_id] = "too_large"
            else:
                batch.append(event)
                batch_size += encoded_size
        if batch:
            child = self._deliver("findings", batch, deadline)
            result.failed.update(child.failed)
            result.attempts += child.attempts
        return result

    def publish_sbom(
        self, snapshot: sbom_pb2.SbomSnapshot, deadline: float
    ) -> ExportResult:
        if not self.settings.sbom_endpoint:
            return ExportResult(disabled=True)
        deadline = min(deadline, time.monotonic() + self.settings.max_elapsed)
        if (
            self._request("sbom", [snapshot]).ByteSize()
            > self.settings.sbom_max_bytes
        ):
            return ExportResult(failed={snapshot.event_id: "too_large"})
        return self._deliver("sbom", [snapshot], deadline)

    def flush(self, deadline: float) -> bool:
        return not self._stop.is_set() and self._remaining(deadline) > 0

    def close(self) -> None:
        self._stop.set()


def create_transport(
    context: common_pb2.ExportContext,
    close_deadline: Callable[[], float | None],
) -> SecurityTransport:
    settings = Settings.load()
    if settings.mode == "none" or not (
        settings.findings_endpoint or settings.sbom_endpoint
    ):
        return DisabledTransport(settings)
    if settings.mode == "http":
        from .http import HttpProtobufTransport

        return HttpProtobufTransport(settings, context, close_deadline)
    from .grpc import GrpcTransport

    return GrpcTransport(settings, context, close_deadline)
