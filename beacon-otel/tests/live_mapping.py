"""Run with two private PostgreSQL ports followed by two private Redis ports."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import psycopg
import redis

from opentelemetry import trace
from opentelemetry.context import Context
from opentelemetry.sdk.trace import Span, SpanProcessor
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import (
    InMemorySpanExporter,
)

PORTS = tuple(map(int, sys.argv[1:]))
SQL = "SELECT current_query()"
CONFIG = "postgres=Orders DB,redis=Cache,bad-secret,x=a,x=b"


class PeerRule(SpanProcessor):
    """Test-only endpoint rule for the current synchronous client call."""

    port: int
    context: trace.SpanContext

    def on_start(
        self, span: Span, parent_context: Context | None = None
    ) -> None:
        self.context = span.get_span_context()
        if self.port in PORTS[::2]:
            span.set_attribute("peer.service", "billing-db")


def collect() -> None:
    provider = trace.get_tracer_provider()
    exporter = InMemorySpanExporter()
    rule = PeerRule()
    provider.add_span_processor(rule)
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    results = []
    enabled = bool(os.environ.get("BEACON_SERVICE_MAPPING"))
    full = os.environ.get("BEACON_DBM_PROPAGATION_MODE") == "full"
    for i, port in enumerate(PORTS):
        rule.port = port
        if i < 2:
            with psycopg.connect(
                host="127.0.0.1",
                port=port,
                dbname="postgres",
                user="postgres",
                prepare_threshold=None,
            ) as conn:
                (wire,) = conn.execute(SQL).fetchone()
        else:
            with redis.Redis(host="127.0.0.1", port=port) as client:
                assert client.ping()
        (span,) = exporter.get_finished_spans()
        exporter.clear()
        assert span.context == rule.context and span.parent is None
        assert span.resource is provider.resource
        assert span.kind is trace.SpanKind.CLIENT
        attrs = dict(span.attributes)
        assert attrs["net.peer.port"] == attrs["server.port"] == port
        assert attrs["net.peer.name"] == attrs["server.address"] == "127.0.0.1"
        assert (
            attrs["db.system"]
            == attrs["db.system.name"]
            == ("postgresql" if i < 2 else "redis")
        )
        assert attrs.get("peer.service") == (
            "billing-db" if i % 2 == 0 else None
        )
        alias = attrs.pop("db.system.alias", None)
        assert alias == (
            ("Orders DB" if i < 2 else "Cache") if enabled else None
        )
        if i < 2:
            if full:
                assert ("db.system.alias='Orders%20DB'" in wire) == enabled
                assert (
                    f"traceparent='00-{span.context.trace_id:032x}-{span.context.span_id:016x}-{span.context.trace_flags:02x}'"
                    in wire
                )
            else:
                assert wire == SQL
        results.append([span.name, attrs, dict(span.resource.attributes)])
    print(json.dumps(results))


def run(mode: str, config: str) -> list[Any]:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("OTEL_", "BEACON_"))
    }
    env.update(
        OTEL_TRACES_EXPORTER="none",
        OTEL_METRICS_EXPORTER="none",
        OTEL_LOGS_EXPORTER="none",
        OTEL_RESOURCE_ATTRIBUTES="service.instance.id=fixture",
        OTEL_SEMCONV_STABILITY_OPT_IN="database/dup,http/dup",
    )
    if mode:
        env["BEACON_DBM_PROPAGATION_MODE"] = mode
    if config:
        env["BEACON_SERVICE_MAPPING"] = config
    result = subprocess.run(
        [
            str(Path(sys.executable).with_name("beacon")),
            sys.executable,
            __file__,
            *sys.argv[1:],
        ],
        env={**env, "MAPPING_CHILD": "1"},
        text=True,
        capture_output=True,
        check=False,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert result.stderr.count(
        "Ignoring invalid or conflicting Beacon database mappings"
    ) == int(bool(config)), result.stderr
    assert "bad-secret" not in result.stderr
    return json.loads(result.stdout)


if __name__ == "__main__":
    assert len(PORTS) == len(set(PORTS)) == 4
    if os.getenv("MAPPING_CHILD"):
        collect()
    else:
        for mode in ("", "disabled", "full"):
            assert run(mode, "") == run(mode, CONFIG)
            print(mode or "unset", "passed")
