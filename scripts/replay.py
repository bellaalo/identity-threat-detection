#!/usr/bin/env python3
"""Replay fictional CloudTrail records through the reference detector.

Examples:
  python scripts/replay.py samples/cloudtrail/identity_scenario.json --strict \\
      --expect samples/replay/expected_rules.txt
  python scripts/replay.py samples/eventbridge/root_console_login.json
"""

from __future__ import annotations

import argparse
import gzip
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from iam_detect.catalog import load_catalog  # noqa: E402
from iam_detect.engine import Engine  # noqa: E402
from iam_detect.geo import FixtureGeoResolver  # noqa: E402
from iam_detect.state import MemoryStateStore  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Replay fictional identity events. This is a reference demo.")
    parser.add_argument("paths", nargs="+", help="JSON, JSONL, or .gz files, or a directory of JSON files")
    parser.add_argument("--rules", type=Path, default=ROOT / "rules" / "detections.yaml")
    parser.add_argument("--geo", type=Path, default=ROOT / "rules" / "sample_geo.yaml")
    parser.add_argument("--expect", type=Path, help="Rule ids that must each fire at least once")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Fail when a rule fires that is not listed in --expect",
    )
    args = parser.parse_args(argv)
    engine = Engine(
        catalog=load_catalog(args.rules),
        geo=FixtureGeoResolver.from_file(args.geo),
        state=MemoryStateStore(),
    )
    findings = []
    files = _expand(args.paths)
    if not files:
        print("no input files", file=sys.stderr)
        return 2
    for path in files:
        for payload in _payloads(path):
            findings.extend(engine.analyze(payload))
    for finding in findings:
        print(json.dumps(finding.to_dict(), sort_keys=True))
    fired = sorted({finding.rule_id for finding in findings})
    print(f"# reference demo findings: {len(findings)} across rules: {', '.join(fired) or '(none)'}", file=sys.stderr)
    if args.expect:
        expected = [
            line.strip()
            for line in args.expect.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        missing = [rule_id for rule_id in expected if rule_id not in fired]
        unexpected = [rule_id for rule_id in fired if rule_id not in expected] if args.strict else []
        if missing or unexpected:
            if missing:
                print(f"missing rules: {', '.join(missing)}", file=sys.stderr)
            if unexpected:
                print(f"unexpected rules: {', '.join(unexpected)}", file=sys.stderr)
            return 1
    return 0


def _expand(raw_paths: list[str]) -> list[Path]:
    files: list[Path] = []
    for raw in raw_paths:
        path = Path(raw)
        if path.is_dir():
            files.extend(sorted(path.glob("*.json")))
        else:
            files.append(path)
    return files


def _payloads(path: Path) -> list[dict]:
    raw = path.read_bytes()
    name = path.name
    if name.endswith(".gz"):
        raw = gzip.decompress(raw)
        name = name[:-3]
    text = raw.decode("utf-8")
    if name.endswith(".jsonl"):
        payloads = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                payloads.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise SystemExit(f"{path}:{line_number}: {exc}") from exc
        return payloads
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise SystemExit(f"{path}: {exc}") from exc
    if not isinstance(payload, dict):
        raise SystemExit(f"{path}: expected a JSON object")
    return [payload]


if __name__ == "__main__":
    sys.exit(main())
