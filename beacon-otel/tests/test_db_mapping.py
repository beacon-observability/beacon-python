"""Unmodified beacon-spec vectors at 60a7141df8b00731bedee493f7daf7fb2c29b5e1."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from beacon_otel import _db_mapping as mapping
from beacon_otel import distro

from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import (
    InMemorySpanExporter,
)
from opentelemetry.trace import SpanKind

VECTORS = json.loads(
    Path(__file__)
    .with_name("trace-db-service-mapping.json")
    .read_text(encoding="utf-8")
)
SCOPE = "opentelemetry.instrumentation.psycopg"


def export(
    config: str,
    attrs: dict[str, Any],
    scope: str = SCOPE,
    kind: SpanKind = SpanKind.CLIENT,
) -> dict[str, Any]:
    provider = TracerProvider(shutdown_on_exit=False)
    exporter = InMemorySpanExporter()
    # The SDK configurator installs exporters before Beacon's processor.
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    provider.add_span_processor(
        mapping.AliasProcessor(mapping.aliases(config))
    )
    span = provider.get_tracer(scope, "0.66b2").start_span("query", kind=kind)
    span.set_attributes(attrs)
    span.end(end_time=span.start_time + 10)
    (result,) = exporter.get_finished_spans()
    assert result.end_time == span.start_time + 10
    assert result.context == span.get_span_context()
    assert result.resource is provider.resource
    assert result.name == "query"
    return dict(result.attributes)


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda c: c["name"])
def test_vectors(case: dict[str, Any]) -> None:
    attrs = case["attributes"]
    assert export(
        case["config"] or "",
        attrs,
        SCOPE if case["supported"] else SCOPE + ".custom",
        SpanKind[case["span_kind"]],
    ) == {**attrs, **case["expected"]["attributes"]}


def test_system_aliases() -> None:
    assert len(VECTORS["cases"]) == 22
    assert len(VECTORS["system_aliases"]) == 17
    assert mapping._SYSTEMS == VECTORS["system_aliases"]
    for legacy, stable in VECTORS["system_aliases"].items():
        assert mapping.aliases(f"\v{legacy.upper()}\f= DB ") == {stable: "DB"}
        assert (
            mapping.resolve({stable: "DB"}, {"db.system": legacy.upper()})
            == "DB"
        )


def test_non_ascii_and_conflicts(caplog: pytest.LogCaptureFixture) -> None:
    assert mapping.aliases(
        "Key=secret,1bad=value,x=a\x7f,postgres=a,postgresql=b,postgres=a,redis=\u00a0Cache DB\u00a0"
    ) == {"redis": "\u00a0Cache DB\u00a0"}
    assert [r.message for r in caplog.records] == [
        "Ignoring invalid or conflicting Beacon database mappings"
    ]


@pytest.mark.parametrize("scope", sorted(mapping._SCOPES))
def test_precedence(scope: str) -> None:
    attrs = {
        "db.system.name": "redis",
        "db.system": "postgres",
        mapping.ALIAS: "manual",
    }
    assert export("postgres=wrong", attrs, scope) == attrs
    assert export("redis=Cache", attrs, scope) == {
        **attrs,
        mapping.ALIAS: "Cache",
    }


@pytest.mark.parametrize("mode", [None, "disabled", "service", "full"])
@pytest.mark.parametrize(
    "config", [None, " \t", "secret,postgres=a,postgresql=b,redis=Cache"]
)
def test_startup(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    mode: str | None,
    config: str | None,
) -> None:
    for key, value in (
        ("BEACON_DBM_PROPAGATION_MODE", mode),
        ("BEACON_SERVICE_MAPPING", config),
    ):
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    provider = TracerProvider(shutdown_on_exit=False)
    exporter = InMemorySpanExporter()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    monkeypatch.setattr(distro.trace, "get_tracer_provider", lambda: provider)
    monkeypatch.setattr(
        distro._dbapi, "register_post_import_hook", lambda *args: None
    )
    distro._configure_databases.cache_clear()
    try:
        distro._configure_databases()
        distro._configure_databases()
    finally:
        distro._configure_databases.cache_clear()
    enabled = bool(config and config.strip())
    assert len(caplog.records) == int(enabled)
    assert "secret" not in caplog.text
    with provider.get_tracer(SCOPE).start_as_current_span(
        "query", kind=SpanKind.CLIENT
    ) as span:
        assert ("end" in vars(span)) is enabled
        span.set_attribute("db.system", "redis")
    (result,) = exporter.get_finished_spans()
    assert result.attributes.get(mapping.ALIAS) == (
        "Cache" if enabled else None
    )


def test_enrichment_failure_still_exports(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail(*args: object) -> None:
        raise ValueError("injected failure")

    monkeypatch.setattr(mapping, "resolve", fail)
    attrs = {"db.system": "postgresql"}
    assert export("postgres=Orders", attrs) == attrs


@pytest.mark.parametrize(
    "scope, service",
    [
        ("botocore", "DynamoDB"),
        ("botocore.dynamodb", "S3"),
        ("botocore.dynamodb.extra", "DynamoDB"),
    ],
)
def test_unrelated_aws_spans(scope: str, service: str) -> None:
    attrs = {"rpc.service": service, "db.system": "dynamodb"}
    assert (
        export(
            "dynamodb=Orders", attrs, "opentelemetry.instrumentation." + scope
        )
        == attrs
    )
