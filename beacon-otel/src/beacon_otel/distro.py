"""Beacon defaults for OpenTelemetry Python auto-instrumentation."""

from __future__ import annotations

import os
from functools import lru_cache

from beacon_otel import _db_mapping, _dbapi

from opentelemetry import trace
from opentelemetry.environment_variables import (
    OTEL_LOGS_EXPORTER,
    OTEL_METRICS_EXPORTER,
    OTEL_TRACES_EXPORTER,
)
from opentelemetry.instrumentation.distro import BaseDistro
from opentelemetry.sdk._configuration import _OTelSDKConfigurator
from opentelemetry.sdk.environment_variables import OTEL_EXPORTER_OTLP_PROTOCOL
from opentelemetry.sdk.trace import TracerProvider


@lru_cache(maxsize=1)
def _configure_databases() -> None:
    mapping = _db_mapping.aliases(os.environ.get("BEACON_SERVICE_MAPPING", ""))
    if mapping:
        provider = trace.get_tracer_provider()
        if isinstance(provider, TracerProvider):
            provider.add_span_processor(_db_mapping.AliasProcessor(mapping))
    _dbapi.configure(mapping)


class BeaconConfigurator(_OTelSDKConfigurator):
    """Configure the OTel SDK using its standard environment variables."""

    def _configure(self, **kwargs: object) -> None:
        super()._configure(**kwargs)
        _configure_databases()


class BeaconDistro(BaseDistro):
    """Select OTLP defaults without overriding explicit user settings."""

    def _configure(self, **kwargs: object) -> None:
        os.environ.setdefault(OTEL_TRACES_EXPORTER, "otlp")
        os.environ.setdefault(OTEL_METRICS_EXPORTER, "otlp")
        os.environ.setdefault(OTEL_LOGS_EXPORTER, "otlp")
        os.environ.setdefault(OTEL_EXPORTER_OTLP_PROTOCOL, "grpc")
