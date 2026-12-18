"""Run with beacon under the environment described in the package README."""

from __future__ import annotations

import json
import os
from contextlib import closing
from importlib import import_module

from psycopg_pool import ConnectionPool

from opentelemetry import trace
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import (
    InMemorySpanExporter,
)


def direct(driver: str, engine: str, env: str) -> None:
    postgres = engine == "postgresql"
    sql = (
        "SELECT %s, current_query()"
        if postgres
        else "SELECT %s, info FROM information_schema.processlist WHERE id=connection_id()"
    )
    connect = import_module(driver).connect
    with closing(connect(**json.loads(os.environ[env]))) as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                sql,
                (3419,),
                **({"prepare": False} if driver == "psycopg" else {}),
            )
            value, wire = cursor.fetchone()
            assert value == 3419
            span = exporter.get_finished_spans()[-1]
            assert span.kind == trace.SpanKind.CLIENT
            assert (
                span.attributes["db.statement"]
                == span.attributes["db.query.text"]
                == sql
            )
            assert wire.startswith("/*") and wire.count("traceparent=") == 1
            assert f"db.system.name='{engine}'" in wire
            assert "service.name='Test%20caf%C3%A9'" in wire
            assert "3419" not in wire.split("*/")[0].split("traceparent")[0]
            ctx = span.context
            assert (
                f"traceparent='00-{ctx.trace_id:032x}-{ctx.span_id:016x}-{ctx.trace_flags:02x}'"
                in wire
            )
            print(engine, driver, "direct passed")


def mysql_prepared() -> None:
    connect = import_module("mysql.connector").connect
    comments = set()
    with closing(
        connect(**json.loads(os.environ["DBM_TEST_MYSQL"]))
    ) as connection:
        with connection.cursor(prepared=True) as cursor:
            for value in (1, 2):
                with tracer.start_as_current_span("request"):
                    cursor.execute(
                        "SELECT %s, info FROM information_schema.processlist WHERE id=connection_id()",
                        (value,),
                    )
                    result, wire = cursor.fetchone()
                    assert result == value
                    comments.add(wire.split("*/", 1)[0])
    assert len(comments) == 1
    comment = comments.pop()
    assert "service.name=" in comment and "traceparent" not in comment
    print("mysql prepared cursor passed")


def pooled() -> None:
    traces = set()
    templates = set()
    with ConnectionPool(
        kwargs=json.loads(os.environ["DBM_TEST_POSTGRES"]),
        min_size=1,
        max_size=1,
    ) as pool:
        for value in (1, 2):
            with (
                tracer.start_as_current_span("request") as request,
                pool.connection() as conn,
            ):
                traces.add(request.get_span_context().trace_id)
                row = conn.execute(
                    "SELECT %s, current_query()", (value,), prepare=True
                ).fetchone()
                assert row[0] == value
                templates.add(row[1])
        with pool.connection() as conn:
            rows = conn.execute(
                "SELECT statement FROM pg_prepared_statements", prepare=False
            ).fetchall()
            assert len(rows) == 1 and rows[0][0] in templates
    assert len(traces) == 2 and len(templates) == 1
    template = templates.pop()
    assert "traceparent" not in template and "service.name=" in template
    print("postgresql pooled prepare passed")


if __name__ == "__main__":
    exporter = InMemorySpanExporter()
    trace.get_tracer_provider().add_span_processor(
        SimpleSpanProcessor(exporter)
    )
    tracer = trace.get_tracer("dbm-test")
    direct("psycopg", "postgresql", "DBM_TEST_POSTGRES")
    direct("psycopg2", "postgresql", "DBM_TEST_POSTGRES")
    direct("pymysql", "mysql", "DBM_TEST_MYSQL")
    direct("mysql.connector", "mysql", "DBM_TEST_MYSQL")
    direct("MySQLdb", "mysql", "DBM_TEST_MYSQL")
    direct("pymysql", "mariadb", "DBM_TEST_MARIADB")
    mysql_prepared()
    pooled()
