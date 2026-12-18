"""Load the detection catalog from YAML or the JSON copy packaged with Lambda."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from iam_detect.rules import REGISTRY

SEVERITIES = {"low", "medium", "high", "critical"}


@dataclass(frozen=True)
class RuleConfig:
    id: str
    enabled: bool
    severity: str
    title: str
    description: str
    mitre_technique: str
    mitre_name: str
    mitre_tactics: tuple[str, ...]
    mitre_url: str
    nist_controls: tuple[str, ...]
    parameters: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Catalog:
    catalog_version: int
    suppress_principals: frozenset[str]
    suppress_source_ips: frozenset[str]
    failure_observation: dict[str, Any]
    rules: tuple[RuleConfig, ...]

    def enabled_rules(self) -> tuple[RuleConfig, ...]:
        return tuple(rule for rule in self.rules if rule.enabled)


def load_catalog(path: Path) -> Catalog:
    data = load_structured(path)
    if not isinstance(data, dict):
        raise ValueError(f"{path} must contain a mapping")
    suppress = data.get("suppress") or {}
    if not isinstance(suppress, dict):
        raise ValueError("suppress must be a mapping")
    rules_raw = data.get("rules")
    if not isinstance(rules_raw, list) or not rules_raw:
        raise ValueError("rules must be a non-empty list")
    seen: set[str] = set()
    rules: list[RuleConfig] = []
    for raw in rules_raw:
        if not isinstance(raw, dict):
            raise ValueError("each rule must be a mapping")
        rule_id = str(raw.get("id") or "")
        if not rule_id:
            raise ValueError("rule is missing id")
        if rule_id in seen:
            raise ValueError(f"duplicate rule id {rule_id}")
        seen.add(rule_id)
        if rule_id not in REGISTRY:
            known = ", ".join(sorted(REGISTRY))
            raise ValueError(f"unknown rule id {rule_id}. Known rules: {known}")
        severity = str(raw.get("severity") or "")
        if severity not in SEVERITIES:
            raise ValueError(f"{rule_id} has unsupported severity {severity!r}")
        mitre = raw.get("mitre") or {}
        if not isinstance(mitre, dict):
            raise ValueError(f"{rule_id} mitre must be a mapping")
        technique = str(mitre.get("technique") or "")
        url = str(mitre.get("url") or "")
        if not technique or not url:
            raise ValueError(f"{rule_id} mitre.technique and mitre.url are required")
        expected_url = mitre_url(technique)
        if url != expected_url:
            raise ValueError(f"{rule_id} mitre.url must be {expected_url}")
        tactics = mitre.get("tactics") or []
        nist = raw.get("nist") or []
        parameters = raw.get("parameters") or {}
        if not isinstance(tactics, list) or not isinstance(nist, list):
            raise ValueError(f"{rule_id} tactics and nist must be lists")
        if not isinstance(parameters, dict):
            raise ValueError(f"{rule_id} parameters must be a mapping")
        rules.append(
            RuleConfig(
                id=rule_id,
                enabled=bool(raw.get("enabled", True)),
                severity=severity,
                title=str(raw.get("title") or rule_id),
                description=str(raw.get("description") or "").strip(),
                mitre_technique=technique,
                mitre_name=str(mitre.get("name") or technique),
                mitre_tactics=tuple(str(item) for item in tactics),
                mitre_url=url,
                nist_controls=tuple(str(item) for item in nist),
                parameters=dict(parameters),
            )
        )
    principals = suppress.get("principals") or []
    source_ips = suppress.get("source_ips") or []
    observation = data.get("failure_observation") or {}
    if not isinstance(observation, dict):
        raise ValueError("failure_observation must be a mapping")
    return Catalog(
        catalog_version=int(data.get("catalog_version") or 1),
        suppress_principals=frozenset(str(item) for item in principals),
        suppress_source_ips=frozenset(str(item) for item in source_ips),
        failure_observation=dict(observation),
        rules=tuple(rules),
    )


def load_structured(path: Path) -> Any:
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".json":
        return json.loads(text)
    import yaml

    return yaml.safe_load(text)


def mitre_url(technique: str) -> str:
    """Build the canonical ATT&CK technique URL for a T-code."""
    if "." in technique:
        parent, sub = technique.split(".", 1)
        return f"https://attack.mitre.org/techniques/{parent}/{sub}/"
    return f"https://attack.mitre.org/techniques/{technique}/"


def default_rules_path() -> Path:
    return _first_existing(
        "RULES_PATH",
        "detections.yaml",
        "detections.json",
    )


def default_geo_path() -> Path:
    return _first_existing(
        "GEO_FIXTURE_PATH",
        "sample_geo.yaml",
        "sample_geo.json",
    )


def _first_existing(env_name: str, *names: str) -> Path:
    import os

    override = os.environ.get(env_name)
    if override:
        return Path(override)
    here = Path(__file__).resolve()
    for parent in (here.parents[1], here.parents[2]):
        for name in names:
            candidate = parent / "rules" / name
            if candidate.is_file():
                return candidate
    return here.parents[2] / "rules" / names[0]
