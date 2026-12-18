"""AWS Lambda entry point.

EventBridge invokes ``handler`` once per matched CloudTrail event. The function
also accepts a CloudTrail log object with a Records array, which is how the
local replay script runs a file through the same code.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from typing import Any

from iam_detect.catalog import default_geo_path, default_rules_path, load_catalog
from iam_detect.engine import Engine
from iam_detect.geo import FixtureGeoResolver, MaxMindResolver
from iam_detect.models import Finding
from iam_detect.publish import publisher_from_env
from iam_detect.state import DynamoStateStore, MemoryStateStore

_ENGINE: Engine | None = None


def handler(
    event: dict[str, Any],
    _context: Any,
    engine: Engine | None = None,
    publisher: Callable[[list[Finding]], None] | None = None,
) -> dict[str, Any]:
    active = engine or get_engine()
    sender = publisher or publisher_from_env()
    findings = active.analyze(event)
    sender(findings)
    active.acknowledge()
    return {
        "referenceDemo": True,
        "findingCount": len(findings),
        "ruleIds": [item.rule_id for item in findings],
    }


def get_engine() -> Engine:
    global _ENGINE
    if _ENGINE is None:
        _ENGINE = build_engine()
    return _ENGINE


def build_engine() -> Engine:
    catalog = load_catalog(default_rules_path())
    mmdb = os.environ.get("GEOIP_MMDB_PATH")
    geo = MaxMindResolver(mmdb) if mmdb else FixtureGeoResolver.from_file(default_geo_path())
    table = os.environ.get("STATE_TABLE_NAME")
    if table:
        import boto3

        state = DynamoStateStore(table, boto3.client("dynamodb"))
    else:
        state = MemoryStateStore()
    return Engine(catalog=catalog, geo=geo, state=state)


def reset_engine_cache() -> None:
    """Test helper. Lambda reuses the module global across warm invocations."""
    global _ENGINE
    _ENGINE = None
