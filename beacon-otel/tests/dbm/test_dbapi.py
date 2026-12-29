"""Run the real OpenTelemetry DB-API tracer against a recording cursor."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from beacon_otel import _db_mapping, _dbapi, dbm

from opentelemetry import trace
from opentelemetry.instrumentation import dbapi
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import (
    InMemorySpanExporter,
)
from opentelemetry.sdk.trace.sampling import ALWAYS_OFF, ALWAYS_ON
from opentelemetry.semconv.attributes.service_attributes import SERVICE_NAME


class Cursor:
    context: trace.SpanContext
    connection: SimpleNamespace = SimpleNamespace(
        server_version="8.4", prepare_threshold=5
    )

    def execute(
        self, query: str, params: object = None, **kwargs: Any
    ) -> tuple[str, object]:
        self.context = trace.get_current_span().get_span_context()
        return query, params

    def executemany(self, query: str, params: object) -> tuple[str, object]:
        return query, params


def instrument(
    monkeypatch: pytest.MonkeyPatch,
    provider: trace.TracerProvider,
    mode: str = "full",
    driver: str = "pymysql",
    service: str = "orders",
) -> Any:
    class Tracer(dbapi.CursorTracer[dbapi.CursorT]):
        pass

    mapping = {"mysql": "orders-db"}
    if isinstance(provider, TracerProvider):
        provider.add_span_processor(_db_mapping.AliasProcessor(mapping))
    _dbapi._install(
        SimpleNamespace(CursorTracer=Tracer),
        dbm.Config(mode),
        {SERVICE_NAME: service},
        mapping,
    )
    monkeypatch.setattr(dbapi, "CursorTracer", Tracer)
    integration = dbapi.DatabaseApiIntegration(
        "opentelemetry.instrumentation." + driver,
        "postgresql" if driver == "psycopg" else "mysql",
        tracer_provider=provider,
    )
    integration.enable_commenter = True
    integration.enable_attribute_commenter = True
    return dbapi.TracedCursorProxy(Cursor(), integration)


@pytest.mark.parametrize("sampled", [True, False])
def test_client(monkeypatch: pytest.MonkeyPatch, sampled: bool) -> None:
    provider = TracerProvider(sampler=ALWAYS_ON if sampled else ALWAYS_OFF)
    exporter = InMemorySpanExporter()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    cursor = instrument(monkeypatch, provider)
    sql = "SELECT %s"
    params = ("secret",)
    wire, binds = cursor.execute(sql, params)
    context = cursor.context
    assert context.is_valid and context.trace_flags.sampled == sampled
    assert (
        wire
        == f"/*db.system.alias='orders-db',db.system.name='mysql',service.name='orders',traceparent='00-{context.trace_id:032x}-{context.span_id:016x}-{context.trace_flags:02x}'*/ SELECT %s"
    )
    assert binds is params
    spans = exporter.get_finished_spans()
    if sampled:
        (span,) = spans
        assert span.kind is trace.SpanKind.CLIENT and span.parent is None
        assert span.context == context
        assert span.attributes["db.system.alias"] == "orders-db"
        assert span.attributes["db.statement"] == sql
        assert "secret" not in str(span.attributes)
    else:
        assert not spans


@pytest.mark.parametrize("mode", ["disabled", "service", "full"])
def test_noop_parent(monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    cursor = instrument(monkeypatch, trace.NoOpTracerProvider(), mode)
    with TracerProvider().get_tracer("test").start_as_current_span("request"):
        wire, _ = cursor.execute("SELECT 1")
    assert ("service.name" in wire) == (mode != "disabled")
    assert "traceparent" not in wire


def test_prepare(monkeypatch: pytest.MonkeyPatch) -> None:
    provider = TracerProvider()
    cursor = instrument(monkeypatch, provider, driver="psycopg")
    for options in ({}, {"prepare": True}):
        wire, _ = cursor.execute("SELECT %s", (1,), **options)
        assert "service.name" in wire and "traceparent" not in wire
    wire, _ = cursor.execute("SELECT %s", (1,), prepare=False)
    assert "traceparent" in wire
    wire, _ = cursor.execute(
        "/* hello */ PREPARE stmt AS SELECT 1", prepare=False
    )
    assert "traceparent" not in wire


def test_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    error = ValueError("driver")
    calls = []

    def execute(query: str) -> None:
        calls.append(query)
        raise error

    cursor = instrument(monkeypatch, TracerProvider())
    monkeypatch.setattr(cursor.__wrapped__, "execute", execute)
    with pytest.raises(ValueError) as exc:
        cursor.execute("broken")
    assert exc.value is error and len(calls) == 1
    assert "traceparent" in calls[0]


def test_aliases_and_warnings(caplog: pytest.LogCaptureFixture) -> None:
    assert dbm.aliases(
        "POSTGRES=one,postgresql=two,broken, mysql = My DB ,mysql=My DB"
    ) == {"mysql": "My DB"}
    assert (
        dbm.parse(
            {
                "BEACON_DBM_PROPAGATION_MODE": "secret",
                "BEACON_DBM_ALWAYS_APPEND_SQL_COMMENT": "secret",
            }
        )
        == dbm.Config()
    )
    assert (
        len(caplog.records) == 2
        and "secret" not in caplog.text
        and "broken" not in caplog.text
    )


@pytest.mark.parametrize(
    "driver,prepared", [("psycopg", True), ("pymysql", False)]
)
def test_batch(
    monkeypatch: pytest.MonkeyPatch, driver: str, prepared: bool
) -> None:
    cursor = instrument(monkeypatch, TracerProvider(), driver=driver)
    params = [("private",)]
    wire, values = cursor.executemany("INSERT INTO t VALUES (%s)", params)
    assert ("service.name" in wire) == prepared
    assert "traceparent" not in wire and "private" not in wire
    assert values is params


@pytest.mark.parametrize("mode", ["disabled", "service", "full"])
@pytest.mark.parametrize(
    "style", ["positional", "keyword_params", "all_keywords"]
)
def test_psycopg_batch_encoding(
    monkeypatch: pytest.MonkeyPatch, mode: str, style: str
) -> None:
    provider = TracerProvider()
    exporter = InMemorySpanExporter()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    cursor = instrument(monkeypatch, provider, mode, "psycopg", "Test café")
    sql = "SELECT %(v)s, current_query()"
    params = iter([{"v": 42}])

    def executemany(*args: Any, **kwargs: Any) -> str:
        assert kwargs.pop("returning") is True
        assert (
            len(args)
            == {"positional": 2, "keyword_params": 1, "all_keywords": 0}[style]
        )
        assert (args[1] if len(args) == 2 else kwargs["params_seq"]) is params
        return args[0] if args else kwargs["query"]

    monkeypatch.setattr(cursor.__wrapped__, "executemany", executemany)
    if style == "positional":
        wire = cursor.executemany(sql, params, returning=True)
    elif style == "keyword_params":
        wire = cursor.executemany(sql, params_seq=params, returning=True)
    else:
        wire = cursor.executemany(query=sql, params_seq=params, returning=True)
    assert list(params) == [{"v": 42}]
    prefix = (
        ""
        if mode == "disabled"
        else "/*db.system.name='postgresql',service.name='Test%%20caf%%C3%%A9'*/ "
    )
    assert wire == prefix + sql
    (span,) = exporter.get_finished_spans()
    # OTel 0.66b2 only reads positional SQL, even with DBM disabled.
    if style != "all_keywords":
        assert span.attributes["db.statement"] == sql
    assert "service.name=" not in str(span.attributes)


def test_service_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    cursor = instrument(monkeypatch, TracerProvider(), "service")
    wire, _ = cursor.execute("SELECT 1")
    assert (
        wire.count("/*") == 1
        and "service.name=" in wire
        and "traceparent" not in wire
    )
    assert cursor.execute(wire)[0] == wire
    assert cursor.execute(b"SELECT 2")[0] == b"SELECT 2"


def test_fail_open(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(*args: Any, **kwargs: Any) -> str:
        raise ValueError("encoding")

    cursor = instrument(monkeypatch, TracerProvider())
    monkeypatch.setattr(dbm, "inject", broken)
    assert cursor.execute("SELECT %s", (1,)) == ("SELECT %s", (1,))


def test_append_ambiguous_mysql() -> None:
    for sql in (
        "SELECT 'a\\b'",
        "SELECT '",
        "SELECT /*",
        'SELECT "',
        "SELECT `",
        "SELECT 1 # end;",
    ):
        assert (
            dbm.inject(
                dbm.Config("full", True),
                sql,
                supported=True,
                statement_type="direct",
                attributes={"db.system.name": "mariadb"},
            )
            == sql
        )


@pytest.mark.parametrize("system", ["oracle", "mssql", "unverified"])
def test_plan_guard(system: str) -> None:
    wire = dbm.inject(
        dbm.Config("full"),
        "SELECT 1",
        supported=True,
        statement_type="direct",
        attributes={"db.system": system},
        span_kind="CLIENT",
        traceparent="00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    )
    assert "db.system.name=" in wire and "traceparent" not in wire


def test_mariadb_banner_keeps_span_alias(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = TracerProvider()
    exporter = InMemorySpanExporter()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    cursor = instrument(monkeypatch, provider, mode="service")
    monkeypatch.setattr(cursor.connection, "server_version", "11-MariaDB")
    wire, _ = cursor.execute("SELECT 1")
    (span,) = exporter.get_finished_spans()
    assert span.attributes["db.system"] == "mysql"
    assert span.attributes["db.system.alias"] == "orders-db"
    assert "db.system.name='mariadb'" in wire
    assert "db.system.alias='orders-db'" in wire
