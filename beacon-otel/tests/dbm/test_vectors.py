"""Unmodified beacon-spec vectors from 96826568a93065c906321b1726124d141a2bcf5f."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

import pytest
from beacon_otel import dbm

VECTORS = json.loads(
    Path(__file__)
    .with_name("trace-dbm-context-propagation.json")
    .read_text(encoding="utf-8")
)


@pytest.mark.parametrize(
    "case", VECTORS["config_cases"], ids=lambda c: c["name"]
)
def test_config(
    case: dict[str, Any], caplog: pytest.LogCaptureFixture
) -> None:
    config = dbm.parse(case["env"], case["properties"])
    assert {**asdict(config), "warn_once": len(caplog.records) == 1} == case[
        "expected"
    ]
    assert len(caplog.records) <= 1


@pytest.mark.parametrize(
    "case", VECTORS["format_cases"], ids=lambda c: c["name"]
)
def test_format(case: dict[str, Any]) -> None:
    assert (
        dbm.format_comment(case["attributes"], case.get("traceparent"))
        == case["expected_comment"]
    )


@pytest.mark.parametrize("case", VECTORS["sql_cases"], ids=lambda c: c["name"])
def test_sql(case: dict[str, Any]) -> None:
    assert (
        dbm.inject(
            dbm.Config(**case["config"]), case["sql"], **case["context"]
        )
        == case["expected_sql"]
    )
