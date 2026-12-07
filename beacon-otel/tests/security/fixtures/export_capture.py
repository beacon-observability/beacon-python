"""Capture the local diagnostic envelope without selecting a runtime transport."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from beacon_security import log_binding


def capture_delivery(
    monkeypatch: Any, exporter: Any, callback: Callable
) -> None:
    def capture(entries: list, _channel: str) -> None:
        for entry in entries:
            callback(
                exporter._encode_record(entry.event).decode(),
                entry.event,
                entry.span_context,
            )

    monkeypatch.setattr(exporter, "_send_batch", capture)


def capture_legacy_logs(monkeypatch: Any, exporter: Any, logger: Any) -> None:
    """Exercise the retained diagnostic log binding only in tests."""
    from opentelemetry._logs import SeverityNumber

    def emit(body: str, event: dict, context: Any) -> None:
        logger.emit(
            timestamp=log_binding.event_time(event["observed_at"]),
            body=body,
            severity_text="INFO",
            severity_number=SeverityNumber.INFO,
            attributes=log_binding.attributes(event),
            context=context,
            event_name=event["event_name"],
        )

    capture_delivery(monkeypatch, exporter, emit)
