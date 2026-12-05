#!/usr/bin/env python3
"""Write the JSON copies of the YAML catalog that the Lambda package loads."""

from __future__ import annotations

import json
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    for name in ("detections", "sample_geo"):
        source = ROOT / "rules" / f"{name}.yaml"
        destination = ROOT / "rules" / f"{name}.json"
        data = yaml.safe_load(source.read_text(encoding="utf-8"))
        destination.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        print(destination.relative_to(ROOT))


if __name__ == "__main__":
    main()
