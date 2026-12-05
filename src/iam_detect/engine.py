"""Apply the catalog to one event payload and update the sign-in baseline afterward."""

from __future__ import annotations

from typing import Any

from iam_detect.catalog import Catalog, RuleConfig
from iam_detect.models import Event, Finding
from iam_detect.normalize import iter_records
from iam_detect.rules import REGISTRY
from iam_detect.rules.failures import observe_failure
from iam_detect.rules.signin import _current_location, _out_of_order, sighting_from
from iam_detect.state import StateStore


class Engine:
    def __init__(self, catalog: Catalog, geo: Any, state: StateStore) -> None:
        self.catalog = catalog
        self.geo = geo
        self.state = state
        self.pending_event_ids: list[str] = []

    def analyze(self, payload: dict[str, Any]) -> list[Finding]:
        self.pending_event_ids = []
        findings: list[Finding] = []
        for record in iter_records(payload):
            event = Event.from_record(record)
            if event.event_id and self.state.seen(event.event_id):
                continue
            findings.extend(self._evaluate(event))
            self._commit_location(event)
            if event.event_id:
                self.pending_event_ids.append(event.event_id)
        return findings

    def acknowledge(self) -> None:
        """Remember event IDs after alerts are published, so a retry can still alert."""
        for event_id in self.pending_event_ids:
            self.state.mark_seen(event_id)
        self.pending_event_ids = []

    def _evaluate(self, event: Event) -> list[Finding]:
        observe_failure(event, self.state, self.catalog.failure_observation)
        findings: list[Finding] = []
        for config in self.catalog.enabled_rules():
            matches = REGISTRY[config.id](event, self.state, self.geo, config.parameters)
            for match in matches:
                if self._suppressed(event):
                    continue
                findings.append(_finding(config, event, match.summary, match.evidence))
        return findings

    def _commit_location(self, event: Event) -> None:
        location = _current_location(event, self.geo)
        if location is None or event.principal is None:
            return
        if _out_of_order(self.state, event):
            return
        self.state.save_location(event.principal, sighting_from(event, location))
        self.state.add_country(event.principal, location.country)

    def _suppressed(self, event: Event) -> bool:
        if event.principal and event.principal in self.catalog.suppress_principals:
            return True
        if event.source_ip and event.source_ip in self.catalog.suppress_source_ips:
            return True
        return False


def _finding(config: RuleConfig, event: Event, summary: str, evidence: dict[str, Any]) -> Finding:
    description = config.description
    if summary:
        description = f"{description} {summary}".strip()
    return Finding(
        rule_id=config.id,
        title=config.title,
        description=description,
        severity=config.severity,
        mitre_technique=config.mitre_technique,
        mitre_technique_name=config.mitre_name,
        mitre_tactics=config.mitre_tactics,
        mitre_url=config.mitre_url,
        nist_controls=config.nist_controls,
        event_time=event.raw.get("eventTime") if isinstance(event.raw.get("eventTime"), str) else "",
        event_id=event.event_id,
        event_name=event.event_name,
        event_source=event.event_source,
        principal=event.principal,
        source_ip=event.source_ip,
        account_id=event.account_id,
        region=event.region,
        evidence=evidence,
    )
