import json
from pathlib import Path

from tests.sample_data import EXPECTED_RULES, identity_scenario, records, root_login_envelope

ROOT = Path(__file__).resolve().parents[1]


def test_scenario_fires_each_reference_rule_and_nothing_else(engine):
    findings = engine.analyze(identity_scenario())
    assert sorted({item.rule_id for item in findings}) == EXPECTED_RULES
    for finding in findings:
        assert finding.to_dict()["referenceDemo"] is True


def test_committed_samples_match_the_builder():
    scenario_path = ROOT / "samples" / "cloudtrail" / "identity_scenario.json"
    envelope_path = ROOT / "samples" / "eventbridge" / "root_console_login.json"
    jsonl_path = ROOT / "samples" / "cloudtrail" / "identity_scenario.jsonl"
    expected_path = ROOT / "samples" / "replay" / "expected_rules.txt"
    assert json.loads(scenario_path.read_text(encoding="utf-8")) == identity_scenario()
    assert json.loads(envelope_path.read_text(encoding="utf-8")) == root_login_envelope()
    lines = [json.loads(line) for line in jsonl_path.read_text(encoding="utf-8").splitlines() if line]
    assert lines == records()
    on_disk = [line.strip() for line in expected_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert on_disk == EXPECTED_RULES


def test_eventbridge_envelope_detects_root_login(engine):
    findings = engine.analyze(root_login_envelope())
    assert [item.rule_id for item in findings] == ["aws_root_console_login"]
