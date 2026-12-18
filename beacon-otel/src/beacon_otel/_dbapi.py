"""Bind DBM to the synchronous OpenTelemetry DB-API execution boundary."""

from __future__ import annotations

import os
from collections.abc import Callable
from functools import lru_cache
from typing import Any

from beacon_otel import dbm
from wrapt import register_post_import_hook

from opentelemetry import trace
from opentelemetry.instrumentation.utils import is_instrumentation_enabled
from opentelemetry.sdk.resources import Resource
from opentelemetry.semconv.attributes.db_attributes import (
    DB_NAMESPACE,
    DB_SYSTEM_NAME,
)
from opentelemetry.semconv.attributes.server_attributes import SERVER_ADDRESS

_DRIVERS = {
    f"opentelemetry.instrumentation.{name}"
    for name in ("psycopg", "psycopg2", "pymysql", "mysql", "mysqlclient")
}


def _prepared(driver: str, cursor: Any, kwargs: dict[str, Any]) -> bool:
    if driver == "psycopg":
        # A varying query would prevent psycopg from reaching its threshold.
        prepare = kwargs.get("prepare")
        return (
            bool(prepare)
            if prepare is not None
            else cursor.connection.prepare_threshold is not None
        )
    return driver == "mysql" and any(
        "Prepared" in cls.__name__ for cls in type(cursor).__mro__
    )


def _rewrite(
    config: dbm.Config,
    resource: dict[str, str],
    mapping: dict[str, str],
    integration: Any,
    cursor: Any,
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
    parent: trace.Span,
    batch: bool,
) -> str:
    driver = integration._name.rsplit(".", 1)[-1]
    span = trace.get_current_span()
    context = span.get_span_context()
    # A no-op tracer can return the parent unchanged. Never propagate its ID.
    client = context.is_valid and context != parent.get_span_context()
    # Read only the target fields. Never copy SQL, bind values or user tags.
    attrs = (
        getattr(span, "attributes", None)
        if client and span.is_recording()
        else None
    )
    attrs = attrs or integration.span_attributes
    attributes = {
        **resource,
        DB_SYSTEM_NAME: dbm.first(attrs, DB_SYSTEM_NAME, dbm.DB_SYSTEM)
        or integration.database_system,
        DB_NAMESPACE: dbm.first(attrs, DB_NAMESPACE, dbm.DB_NAME)
        or integration.database,
        SERVER_ADDRESS: dbm.first(attrs, SERVER_ADDRESS)
        or integration.connection_props.get("host"),
        dbm.ALIAS: dbm.first(attrs, dbm.ALIAS),
    }
    if (
        driver == "pymysql"
        and "mariadb"
        in getattr(cursor.connection, "server_version", "").lower()
    ):
        attributes[DB_SYSTEM_NAME] = "mariadb"
    system = dbm.normalize(dbm.first(attributes, DB_SYSTEM_NAME))
    alias = dbm.first(attributes, dbm.ALIAS) or mapping.get(system)
    if alias:
        attributes[dbm.ALIAS] = alias
        if client and span.is_recording():
            span.set_attribute(dbm.ALIAS, alias)

    prepared = batch or _prepared(driver, cursor, kwargs)
    # Psycopg parses percent placeholders for each prepared batch. Check
    # the keyword without consuming the caller's parameter iterable.
    if len(args) > 1:
        params = args[1]
    elif batch:
        params = kwargs.get(
            "params_seq" if driver == "psycopg" else "seq_params"
        )
    else:
        params = kwargs.get("params", kwargs.get("vars", kwargs.get("args")))
    statement = dbm.inject(
        config,
        args[0],
        supported=True,
        attributes=attributes,
        statement_type="prepared" if prepared else "direct",
        span_kind="CLIENT" if client else None,
        traceparent=f"00-{context.trace_id:032x}-{context.span_id:016x}-{context.trace_flags:02x}"
        if client and not prepared and config.propagation_mode == "full"
        else None,
        escape_percent=driver != "mysql" and params is not None,
    )
    if prepared and driver == "mysql" and statement is not args[0]:
        # Connector/Python compares templates by identity before re-preparing.
        previous = getattr(cursor, "_executed", None)
        if previous == statement:
            return previous
    return statement


def _install(
    module: Any,
    config: dbm.Config,
    resource: dict[str, str],
    mapping: dict[str, str],
) -> None:
    tracer = module.CursorTracer
    init = tracer.__init__

    def initialize(self: Any, db_api_integration: Any) -> None:
        init(self, db_api_integration)
        if (
            db_api_integration._name in _DRIVERS
            and type(db_api_integration).__name__
            != "DatabaseApiAsyncIntegration"
        ):
            self._commenter_enabled = False

    tracer.__init__ = initialize
    if config.propagation_mode == "disabled":
        return

    original = tracer.traced_execution

    def traced(
        self: Any,
        cursor: Any,
        query_method: Callable[..., Any],
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        integration = self._db_api_integration
        method = getattr(query_method, "__name__", None)
        # Only prepared batches inherit the static prepare-time comment.
        batch = method == "executemany" and (
            integration._name == "opentelemetry.instrumentation.psycopg"
            or (
                integration._name == "opentelemetry.instrumentation.mysql"
                and _prepared("mysql", cursor, kwargs)
            )
        )
        if (
            integration._name not in _DRIVERS
            or (method != "execute" and not batch)
            or not is_instrumentation_enabled()
        ):
            return original(self, cursor, query_method, *args, **kwargs)
        parent = trace.get_current_span()

        # Upstream creates the CLIENT span and captures the original template
        # when recording. The driver callback also runs for unsampled spans.
        def send(*values: Any, **options: Any) -> Any:
            try:
                key = "operation" if "operation" in options else "query"
                sql = values[0] if values else options.get(key)
                if isinstance(sql, str):
                    statement = _rewrite(
                        config,
                        resource,
                        mapping,
                        integration,
                        cursor,
                        values or (sql,),
                        options,
                        parent,
                        batch,
                    )
                    if values:
                        values = (statement, *values[1:])
                    else:
                        options[key] = statement
            except Exception:
                # Telemetry failures must never retry or interrupt execution.
                pass
            return query_method(*values, **options)

        return original(self, cursor, send, *args, **kwargs)

    tracer.traced_execution = traced


def _disable_orm_commenter(module: Any) -> None:
    init = module.EngineTracer.__init__

    def initialize(self: Any, *args: Any, **kwargs: Any) -> None:
        init(self, *args, **kwargs)
        engine = args[1] if len(args) > 1 else kwargs["engine"]
        if (
            engine.dialect.name in dbm.DIRECT_SYSTEMS
            and engine.dialect.driver
            in {"psycopg", "psycopg2", "pymysql", "mysqldb", "mysqlconnector"}
            and not engine.dialect.is_async
        ):
            self.enable_commenter = False

    module.EngineTracer.__init__ = initialize


@lru_cache(maxsize=1)
def configure() -> None:
    config = dbm.parse(os.environ)
    if not dbm.first(os.environ, "BEACON_DBM_PROPAGATION_MODE"):
        return
    resource = {}
    mapping = {}
    if config.propagation_mode != "disabled":
        identity = (
            getattr(trace.get_tracer_provider(), "resource", None)
            or Resource.create()
        )
        resource = dbm.resource_fields(identity.attributes)
        mapping = dbm.aliases(os.environ.get("BEACON_SERVICE_MAPPING", ""))
    register_post_import_hook(
        lambda module: _install(module, config, resource, mapping),
        "opentelemetry.instrumentation.dbapi",
    )
    register_post_import_hook(
        _disable_orm_commenter,
        "opentelemetry.instrumentation.sqlalchemy.engine",
    )
