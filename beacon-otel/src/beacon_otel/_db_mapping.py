"""Database component aliases shared by tracing and SQL comments."""

from __future__ import annotations

import logging
import re
import weakref
from collections.abc import Callable, Mapping
from threading import Lock

from beacon_otel._sql import WS

from opentelemetry.context import Context
from opentelemetry.sdk.trace import Span, SpanProcessor
from opentelemetry.semconv._incubating.attributes.db_attributes import (
    DB_SYSTEM,
)
from opentelemetry.semconv._incubating.attributes.rpc_attributes import (
    RPC_SERVICE,
)
from opentelemetry.semconv.attributes.db_attributes import DB_SYSTEM_NAME
from opentelemetry.trace import SpanKind

LOG = logging.getLogger(__name__)
ALIAS = "db.system.alias"
Attributes = Mapping[str, object]
_DYNAMODB_SCOPE = "opentelemetry.instrumentation.botocore.dynamodb"
_SCOPES = frozenset(
    f"opentelemetry.instrumentation.{name}"
    for name in (
        "aiopg",
        "aiopg.wrappers",
        "asyncpg",
        "cassandra",
        "dbapi",
        "mysql",
        "mysqlclient",
        "psycopg",
        "psycopg2",
        "pymemcache",
        "pymongo",
        "pymssql",
        "pymysql",
        "redis",
        "sqlalchemy",
        "sqlite3",
        "tortoiseorm",
    )
)
ASCII_LOWER = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz"
)
# beacon-spec trace-db-service-mapping.json at 60a7141.
_SYSTEMS = {
    "adabas": "softwareag.adabas",
    "cosmosdb": "azure.cosmosdb",
    "db2": "ibm.db2",
    "dynamodb": "aws.dynamodb",
    "firebird": "firebirdsql",
    "h2": "h2database",
    "hanadb": "sap.hana",
    "informix": "ibm.informix",
    "ingres": "actian.ingres",
    "intersystems_cache": "intersystems.cache",
    "maxdb": "sap.maxdb",
    "mssql": "microsoft.sql_server",
    "netezza": "ibm.netezza",
    "oracle": "oracle.db",
    "postgres": "postgresql",
    "redshift": "aws.redshift",
    "spanner": "gcp.spanner",
}


def first(attrs: Attributes, *keys: str) -> str:
    for key in keys:
        value = attrs.get(key)
        if isinstance(value, str) and value.strip(WS):
            return value
    return ""


def normalize(raw: str) -> str:
    value = raw.strip(WS).translate(ASCII_LOWER)
    return _SYSTEMS.get(value, value)


def aliases(raw: str) -> dict[str, str]:
    result = {}
    conflicts = set()
    invalid = False
    for entry in raw.split(","):
        if not entry.strip(WS):
            continue
        key, _, value = entry.partition("=")
        key = normalize(key)
        value = value.strip(WS)
        if (
            not re.fullmatch("[a-z][a-z0-9._-]*", key)
            or not value
            or re.search(r"[=\x00-\x1f\x7f]", value)
        ):
            invalid = True
        elif result.setdefault(key, value) != value:
            conflicts.add(key)
    if invalid or conflicts:
        LOG.warning("Ignoring invalid or conflicting Beacon database mappings")
    return {k: v for k, v in result.items() if k not in conflicts}


def resolve(mapping: Mapping[str, str], attrs: Attributes) -> str | None:
    return mapping.get(normalize(first(attrs, DB_SYSTEM_NAME, DB_SYSTEM)))


class AliasProcessor(SpanProcessor):
    """Resolve late DB attributes immediately before the SDK freezes them."""

    _mapping: Mapping[str, str]

    def __init__(self, mapping: Mapping[str, str]) -> None:
        self._mapping = mapping

    def on_start(
        self, span: Span, parent_context: Context | None = None
    ) -> None:
        scope = span.instrumentation_scope
        if span.kind is not SpanKind.CLIENT or not scope:
            return
        dynamodb = scope.name == _DYNAMODB_SCOPE
        if not dynamodb and scope.name not in _SCOPES:
            return

        # SDK 1.45.2 sets _end_time and freezes attributes before _on_ending.
        # Wrap just this recording span, leaving the SDK class and exporters alone.
        inherited = "end" not in vars(span)
        pending: tuple[Span, Callable[..., None]] | None = (span, span.end)
        lock = Lock()

        def end(end_time: int | None = None) -> None:
            # Only the first caller owns the span and its timestamp. Do not
            # hold the lock across enrichment or reentrant SDK callbacks.
            nonlocal pending
            with lock:
                if pending is None:
                    return
                target, original = pending
                pending = None
            try:
                attrs = target.attributes or {}
                if target.is_recording() and (
                    not dynamodb or attrs.get(RPC_SERVICE) == "DynamoDB"
                ):
                    alias = resolve(self._mapping, attrs)
                    if alias:
                        target.set_attribute(ALIAS, alias)
            except Exception:
                # An enrichment failure must never suppress the SDK's end.
                LOG.debug("Could not set database component alias")
            try:
                original(end_time=end_time)
            finally:
                if target.end is wrapper():
                    if inherited:
                        del target.end
                    else:
                        target.end = original

        # Avoid retaining the finished span through a self-referencing closure.
        wrapper = weakref.ref(end)
        span.end = end
