"""Beacon DBM configuration and SQL wire format."""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import quote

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
ALIAS = "db.system.alias"
DIRECT_SYSTEMS = {"postgresql", *MYSQL}
Attributes = Mapping[str, object]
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
_LOWER = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz"
)
# beacon-spec trace-db-service-mapping.json at 96826568.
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
    value = raw.strip(WS).translate(_LOWER)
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


@dataclass(frozen=True)
class Config:
    propagation_mode: str = "disabled"
    always_append_sql_comment: bool = False


def parse(env: Attributes, properties: Attributes | None = None) -> Config:
    def setting(prop: str, key: str) -> str:
        return (
            (first(properties or {}, prop) or first(env, key))
            .strip(WS)
            .translate(_LOWER)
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
