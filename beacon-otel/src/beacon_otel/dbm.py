"""Beacon DBM configuration and SQL wire format."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from urllib.parse import quote

from beacon_otel import _db_mapping
from beacon_otel._db_mapping import (
    ALIAS,
    ASCII_LOWER,
    Attributes,
    first,
    normalize,
)
from beacon_otel._sql import MYSQL, SQL_SERVER, WS, Boundaries, scan

from opentelemetry.semconv._incubating.attributes.db_attributes import (
    DB_NAME,
    DB_SYSTEM,
)
from opentelemetry.semconv._incubating.attributes.deployment_attributes import (
    DEPLOYMENT_ENVIRONMENT,
    DEPLOYMENT_ENVIRONMENT_NAME,
)
from opentelemetry.semconv.attributes.db_attributes import (
    DB_NAMESPACE,
    DB_SYSTEM_NAME,
)
from opentelemetry.semconv.attributes.server_attributes import SERVER_ADDRESS
from opentelemetry.semconv.attributes.service_attributes import (
    SERVICE_NAME,
    SERVICE_VERSION,
)

LOG = logging.getLogger(__name__)
aliases = _db_mapping.aliases
DIRECT_SYSTEMS = {"postgresql", *MYSQL}
_KEYS = (
    DB_NAMESPACE,
    ALIAS,
    DB_SYSTEM_NAME,
    DEPLOYMENT_ENVIRONMENT_NAME,
    SERVER_ADDRESS,
    SERVICE_NAME,
    SERVICE_VERSION,
    "traceparent",
)
_TRACEPARENT = re.compile(
    r"00-(?!0{32}-)[0-9a-f]{32}-(?!0{16}-)[0-9a-f]{16}-[0-9a-f]{2}"
)


@dataclass(frozen=True)
class Config:
    propagation_mode: str = "disabled"
    always_append_sql_comment: bool = False


def parse(env: Attributes, properties: Attributes | None = None) -> Config:
    def setting(prop: str, key: str) -> str:
        return (
            (first(properties or {}, prop) or first(env, key))
            .strip(WS)
            .translate(ASCII_LOWER)
        )

    mode = (
        setting("beacon.dbm.propagation.mode", "BEACON_DBM_PROPAGATION_MODE")
        or "disabled"
    )
    append = (
        setting(
            "beacon.dbm.always-append-sql-comment",
            "BEACON_DBM_ALWAYS_APPEND_SQL_COMMENT",
        )
        or "false"
    )
    if mode not in ("disabled", "service", "full") or append not in (
        "true",
        "false",
    ):
        LOG.warning(
            "Invalid Beacon DBM configuration; using defaults for invalid settings"
        )
    return Config(
        mode if mode in ("service", "full") else "disabled", append == "true"
    )


def resource_fields(attrs: Attributes) -> dict[str, str]:
    return {
        SERVICE_NAME: first(attrs, SERVICE_NAME),
        SERVICE_VERSION: first(attrs, SERVICE_VERSION),
        DEPLOYMENT_ENVIRONMENT_NAME: first(
            attrs, DEPLOYMENT_ENVIRONMENT_NAME, DEPLOYMENT_ENVIRONMENT
        ),
    }


def format_comment(
    attributes: Attributes, traceparent: str | None = None
) -> str:
    values = {
        DB_NAMESPACE: first(attributes, DB_NAMESPACE, DB_NAME),
        ALIAS: first(attributes, ALIAS),
        DB_SYSTEM_NAME: normalize(
            first(attributes, DB_SYSTEM_NAME, DB_SYSTEM)
        ),
        SERVER_ADDRESS: first(attributes, SERVER_ADDRESS),
        **resource_fields(attributes),
    }
    if isinstance(traceparent, str) and _TRACEPARENT.fullmatch(
        traceparent.strip(WS)
    ):
        values["traceparent"] = traceparent.strip(WS)
    pairs = ",".join(
        f"{key}='{quote(values[key], safe='')}'"
        for key in _KEYS
        if values.get(key)
    )
    return f"/*{pairs}*/" if pairs else ""


def inject(
    config: Config,
    sql: str,
    *,
    supported: bool,
    attributes: Attributes,
    statement_type: str,
    span_kind: str | None = None,
    traceparent: str | None = None,
    escape_percent: bool = False,
) -> str:
    if (
        config.propagation_mode == "disabled"
        or not supported
        or span_kind not in (None, "CLIENT")
    ):
        return sql
    system = normalize(first(attributes, DB_SYSTEM_NAME, DB_SYSTEM))
    if not system or not isinstance(sql, str) or not sql.strip(WS + ";"):
        return sql
    body = sql.lstrip(WS)
    if system == "postgresql" and body.startswith("{"):
        return sql

    # Ordinary prepends need no quote scan when there are no block markers.
    call = re.match(r"call(?=[\s(])", body, re.IGNORECASE | re.ASCII)
    if (
        not config.always_append_sql_comment
        and not call
        and system != SQL_SERVER
        and not body.startswith(("{", "--", "#", ";"))
        and "/*" not in body
    ):
        bounds = Boundaries(first_word=body[:7].lower())
    else:
        bounds = scan(sql, system)
    if any(
        f"{key}='" in block
        for block in (bounds.leading, bounds.trailing)
        for key in _KEYS
    ):
        return sql
    prepared = statement_type != "direct" or bounds.first_word == "prepare"
    append = (
        config.always_append_sql_comment
        or call
        or (system in MYSQL and body.startswith("{"))
        or (system == "postgresql" and bounds.hint)
        or (system == SQL_SERVER and (prepared or body.startswith("{")))
    )
    if append and bounds.unsafe:
        return sql
    dynamic = (
        config.propagation_mode == "full"
        and not prepared
        and system in DIRECT_SYSTEMS
        and span_kind == "CLIENT"
    )
    comment = format_comment(attributes, traceparent if dynamic else None)
    if escape_percent:
        comment = comment.replace("%", "%%")
    if not append:
        return sql[: len(sql) - len(body)] + comment + " " + body
    pos = bounds.semicolon if bounds.semicolon >= 0 else len(sql)
    sep = "" if pos and sql[pos - 1] in WS else " "
    return sql[:pos] + sep + comment + sql[pos:]
