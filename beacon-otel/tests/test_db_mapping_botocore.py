"""Exercise the real botocore extension without credentials or AWS traffic."""

from __future__ import annotations

import os
from contextlib import closing

import pytest
from beacon_otel import _db_mapping as mapping

from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import (
    InMemorySpanExporter,
)
from opentelemetry.trace import Span, SpanKind


def test_dynamodb_and_s3(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setenv("AWS_CONFIG_FILE", os.devnull)
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", os.devnull)
    session = pytest.importorskip("botocore.session").Session()
    stubber = pytest.importorskip("botocore.stub").Stubber
    instrumentor = pytest.importorskip(
        "opentelemetry.instrumentation.botocore"
    ).BotocoreInstrumentor()
    provider = TracerProvider(shutdown_on_exit=False)
    exporter = InMemorySpanExporter()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    provider.add_span_processor(
        mapping.AliasProcessor(mapping.aliases("aws.dynamodb=Orders"))
    )

    def request(
        span: Span, service: str, operation: str, params: object
    ) -> None:
        if service == "s3":
            span.set_attribute("db.system", "dynamodb")

    instrumentor.instrument(tracer_provider=provider, request_hook=request)
    try:
        for service, method in (
            ("dynamodb", "list_tables"),
            ("s3", "list_buckets"),
        ):
            with (
                closing(
                    session.create_client(
                        service,
                        region_name="us-east-1",
                        aws_access_key_id="stub",
                        aws_secret_access_key="stub",
                        endpoint_url="https://127.0.0.1",
                    )
                ) as client,
                stubber(client) as stub,
            ):
                stub.add_response(method, {}, {})
                assert getattr(client, method)() == {}
                stub.assert_no_pending_responses()
    finally:
        instrumentor.uninstrument()

    dynamo, s3 = exporter.get_finished_spans()
    for span in (dynamo, s3):
        assert span.kind is SpanKind.CLIENT
        assert span.instrumentation_scope.version == "0.66b2"
        assert span.attributes["db.system"] == "dynamodb"
    assert (
        dynamo.instrumentation_scope.name
        == "opentelemetry.instrumentation.botocore.dynamodb"
    )
    assert dynamo.attributes["rpc.service"] == "DynamoDB"
    assert dynamo.attributes[mapping.ALIAS] == "Orders"
    assert (
        s3.instrumentation_scope.name
        == "opentelemetry.instrumentation.botocore"
    )
    assert s3.attributes["rpc.service"] == "S3"
    assert mapping.ALIAS not in s3.attributes
