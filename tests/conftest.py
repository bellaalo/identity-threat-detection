"""Shared engine fixture for the reference detector tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from iam_detect.catalog import load_catalog
from iam_detect.engine import Engine
from iam_detect.geo import FixtureGeoResolver
from iam_detect.state import MemoryStateStore

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def rules_path() -> Path:
    return ROOT / "rules" / "detections.yaml"


@pytest.fixture
def geo_path() -> Path:
    return ROOT / "rules" / "sample_geo.yaml"


@pytest.fixture
def engine(rules_path: Path, geo_path: Path) -> Engine:
    return Engine(
        catalog=load_catalog(rules_path),
        geo=FixtureGeoResolver.from_file(geo_path),
        state=MemoryStateStore(),
    )


def rule_ids(findings) -> set[str]:
    return {finding.rule_id for finding in findings}
