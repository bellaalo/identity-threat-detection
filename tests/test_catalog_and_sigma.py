import json
from pathlib import Path

import yaml

from iam_detect.catalog import load_catalog, mitre_url
from iam_detect.rules import REGISTRY

ROOT = Path(__file__).resolve().parents[1]
NIST_CONTROLS = {
    "AU-2",
    "AU-3",
    "AU-6",
    "AU-6(1)",
    "AU-7",
    "AU-12",
    "SI-4",
    "SI-4(2)",
    "SI-4(5)",
    "SI-4(12)",
    "SI-4(13)",
    "SI-4(16)",
    "SI-4(20)",
}
VERIFIED_TECHNIQUES = {
    "T1078.004",
    "T1098",
    "T1098.001",
    "T1098.003",
    "T1110.001",
    "T1110.003",
    "T1136.003",
    "T1556.006",
}


def test_catalog_matches_the_engine_registry():
    catalog = load_catalog(ROOT / "rules" / "detections.yaml")
    assert {rule.id for rule in catalog.rules} == set(REGISTRY)
    for rule in catalog.rules:
        assert rule.mitre_technique in VERIFIED_TECHNIQUES
        assert rule.mitre_url == mitre_url(rule.mitre_technique)
        assert set(rule.nist_controls) <= NIST_CONTROLS
        assert rule.nist_controls


def test_compiled_json_matches_yaml():
    yaml_rules = yaml.safe_load((ROOT / "rules" / "detections.yaml").read_text(encoding="utf-8"))
    json_rules = json.loads((ROOT / "rules" / "detections.json").read_text(encoding="utf-8"))
    yaml_geo = yaml.safe_load((ROOT / "rules" / "sample_geo.yaml").read_text(encoding="utf-8"))
    json_geo = json.loads((ROOT / "rules" / "sample_geo.json").read_text(encoding="utf-8"))
    assert json_rules == yaml_rules
    assert json_geo == yaml_geo
    load_catalog(ROOT / "rules" / "detections.json")


def test_each_rule_has_a_unit_test_and_a_sigma_file():
    test_text = "\n".join(
        path.read_text(encoding="utf-8") for path in (ROOT / "tests" / "rules").glob("test_*.py")
    )
    sigma_ids = set()
    for path in (ROOT / "sigma").glob("*.yml"):
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert document["title"]
        assert document["id"]
        assert document["description"]
        assert document["status"] == "experimental"
        assert document["level"]
        assert "detection" in document or "correlation" in document
        if "detection" in document:
            assert document["logsource"]["product"] == "aws"
            assert document["logsource"]["service"] == "cloudtrail"
            assert "condition" in document["detection"]
        else:
            correlation = document["correlation"]
            assert correlation["type"] in {"event_count", "value_count"}
            assert correlation["rules"]
            assert correlation["timespan"]
            assert correlation["condition"]["gte"]
        sigma_ids.add(document["id"])
        if path.stem in REGISTRY:
            assert path.stem in test_text
    assert len(sigma_ids) == len(list((ROOT / "sigma").glob("*.yml")))
    missing = [rule_id for rule_id in REGISTRY if not (ROOT / "sigma" / f"{rule_id}.yml").is_file()]
    assert missing == []
    referenced = []
    for path in (ROOT / "sigma").glob("*.yml"):
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        if "correlation" in document:
            referenced.extend(document["correlation"]["rules"])
    assert set(referenced) <= sigma_ids
