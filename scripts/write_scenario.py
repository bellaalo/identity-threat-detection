#!/usr/bin/env python3
"""Regenerate the fictional CloudTrail samples from tests/sample_data.py."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tests.sample_data import EXPECTED_RULES, identity_scenario, records, root_login_envelope  # noqa: E402


def main() -> None:
    scenario = ROOT / "samples" / "cloudtrail" / "identity_scenario.json"
    jsonl = ROOT / "samples" / "cloudtrail" / "identity_scenario.jsonl"
    envelope = ROOT / "samples" / "eventbridge" / "root_console_login.json"
    expected = ROOT / "samples" / "replay" / "expected_rules.txt"
    for path in (scenario, jsonl, envelope, expected):
        path.parent.mkdir(parents=True, exist_ok=True)
    scenario.write_text(json.dumps(identity_scenario(), indent=2) + "\n", encoding="utf-8")
    jsonl.write_text(
        "".join(json.dumps(record, separators=(",", ":")) + "\n" for record in records()),
        encoding="utf-8",
    )
    envelope.write_text(json.dumps(root_login_envelope(), indent=2) + "\n", encoding="utf-8")
    expected.write_text("\n".join(EXPECTED_RULES) + "\n", encoding="utf-8")
    print(f"wrote {len(records())} fictional records")


if __name__ == "__main__":
    main()
