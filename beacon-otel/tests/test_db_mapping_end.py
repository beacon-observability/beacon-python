"""Coordinate overlapping SDK end calls without relying on scheduling delays."""

from __future__ import annotations

import weakref
from concurrent.futures import ThreadPoolExecutor
from threading import Event, Thread, current_thread, main_thread

import pytest
from beacon_otel import _db_mapping as mapping

from opentelemetry.sdk.trace import Span, TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import (
    InMemorySpanExporter,
)
from opentelemetry.trace import SpanKind


def start() -> tuple[Span, InMemorySpanExporter]:
    provider = TracerProvider(shutdown_on_exit=False)
    exporter = InMemorySpanExporter()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    provider.add_span_processor(mapping.AliasProcessor({"redis": "Cache"}))
    span = provider.get_tracer(
        "opentelemetry.instrumentation.redis"
    ).start_span("ping", kind=SpanKind.CLIENT, start_time=1)
    span.set_attribute("db.system", "redis")
    return span, exporter


@pytest.mark.parametrize("pause", ["resolve", "restore"])
def test_concurrent_end(monkeypatch: pytest.MonkeyPatch, pause: str) -> None:
    span, exporter = start()
    entered, resume = Event(), Event()
    resolve = mapping.resolve
    delete = type(span).__delattr__

    def block() -> None:
        if current_thread() is not main_thread():
            entered.set()
            assert resume.wait(5)

    def lookup(rules: dict[str, str], attrs: mapping.Attributes) -> str | None:
        block()
        return resolve(rules, attrs)

    def remove(instance: Span, key: str) -> None:
        if instance is span and key == "end":
            block()
        delete(instance, key)

    if pause == "resolve":
        monkeypatch.setattr(mapping, "resolve", lookup)
    else:
        monkeypatch.setattr(type(span), "__delattr__", remove)

    captured = span.end
    with ThreadPoolExecutor(max_workers=1) as pool:
        first = pool.submit(captured, end_time=10)
        try:
            assert entered.wait(5)
            if pause == "resolve":
                span.end(20)
                assert not exporter.get_finished_spans()
            else:
                captured(20)
        finally:
            resume.set()
        first.result(timeout=5)
    (result,) = exporter.get_finished_spans()
    assert result.end_time == 10
    assert result.attributes[mapping.ALIAS] == "Cache"


def test_reentrant_end_and_release(monkeypatch: pytest.MonkeyPatch) -> None:
    span, exporter = start()
    reference = weakref.ref(span)
    captured = span.end
    calls = []

    def lookup(rules: dict[str, str], attrs: mapping.Attributes) -> str:
        calls.append(attrs["db.system"])
        captured(20)
        return "Cache"

    monkeypatch.setattr(mapping, "resolve", lookup)
    worker = Thread(target=captured, args=(10,), daemon=True)
    worker.start()
    worker.join(timeout=5)
    assert not worker.is_alive()
    (result,) = exporter.get_finished_spans()
    assert result.end_time == 10
    assert result.attributes[mapping.ALIAS] == "Cache"
    assert calls == ["redis"]
    assert "end" not in vars(span)
    del span
    assert reference() is None
    captured(30)
    assert len(exporter.get_finished_spans()) == 1
