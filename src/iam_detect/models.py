"""Normalized CloudTrail records and findings emitted by the reference engine."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

HIDDEN = "HIDDEN_DUE_TO_SECURITY_REASONS"
FINDING_SCHEMA = "iam-threat-detect.finding.v1"


def parse_event_time(value: str) -> datetime:
    """Parse a CloudTrail eventTime value, which AWS documents as UTC."""
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def format_event_time(value: datetime) -> str:
    moment = value.astimezone(UTC).replace(microsecond=0)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def as_dict(value: Any) -> dict[str, Any]:
    """Return a mapping from a CloudTrail object field.

    EventBridge delivers objects. Some exports store requestParameters,
    responseElements, and additionalEventData as JSON strings.
    """
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        text = value.strip()
        if text.startswith("{"):
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                return {}
            if isinstance(parsed, dict):
                return parsed
    return {}


def as_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"true", "yes"}:
            return True
        if lowered in {"false", "no"}:
            return False
    return None


def scrub(value: Any) -> Any:
    """Drop credential-like keys before a finding is published."""
    blocked = {
        "password",
        "secret",
        "secretaccesskey",
        "authorization",
        "token",
        "accesstoken",
        "refreshtoken",
        "sessiontoken",
        "temporarypassword",
    }
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            if str(key).replace("_", "").lower() in blocked:
                continue
            cleaned[str(key)] = scrub(item)
        return cleaned
    if isinstance(value, list):
        return [scrub(item) for item in value]
    return value


@dataclass(frozen=True)
class RuleMatch:
    summary: str
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    description: str
    severity: str
    mitre_technique: str
    mitre_technique_name: str
    mitre_tactics: tuple[str, ...]
    mitre_url: str
    nist_controls: tuple[str, ...]
    event_time: str
    event_id: str
    event_name: str
    event_source: str
    principal: str | None
    source_ip: str | None
    account_id: str | None
    region: str | None
    evidence: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": FINDING_SCHEMA,
            "referenceDemo": True,
            "ruleId": self.rule_id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "mitre": {
                "technique": self.mitre_technique,
                "name": self.mitre_technique_name,
                "tactics": list(self.mitre_tactics),
                "url": self.mitre_url,
            },
            "nist": list(self.nist_controls),
            "event": {
                "time": self.event_time,
                "id": self.event_id,
                "name": self.event_name,
                "source": self.event_source,
                "accountId": self.account_id,
                "region": self.region,
            },
            "principal": self.principal,
            "sourceIp": self.source_ip,
            "evidence": scrub(self.evidence),
        }


@dataclass(frozen=True)
class Event:
    """Fields this engine reads from one CloudTrail record.

    The raw record is kept for evidence, but findings only copy selected fields.
    """

    raw: dict[str, Any]
    event_name: str
    event_source: str
    event_time: datetime
    event_id: str
    source_ip: str | None
    user_identity: dict[str, Any]
    request_parameters: dict[str, Any]
    response_elements: dict[str, Any]
    additional_event_data: dict[str, Any]
    error_code: str | None
    error_message: str | None
    read_only: bool | None
    event_type: str | None
    region: str | None
    account_id: str | None
    user_agent: str | None

    @classmethod
    def from_record(cls, record: dict[str, Any]) -> Event:
        identity = as_dict(record.get("userIdentity"))
        additional = as_dict(record.get("additionalEventData"))
        account = identity.get("accountId") or record.get("recipientAccountId")
        error = record.get("errorCode")
        if not isinstance(error, str) or not error.strip():
            error = None
        message = record.get("errorMessage")
        if not isinstance(message, str) or not message.strip():
            message = None
        event_time_raw = record.get("eventTime")
        if not isinstance(event_time_raw, str) or not event_time_raw.strip():
            raise ValueError("CloudTrail record is missing eventTime")
        source_ip = record.get("sourceIPAddress")
        if not isinstance(source_ip, str) or not source_ip.strip():
            source_ip = None
        return cls(
            raw=record,
            event_name=str(record.get("eventName") or ""),
            event_source=str(record.get("eventSource") or ""),
            event_time=parse_event_time(event_time_raw),
            event_id=str(record.get("eventID") or ""),
            source_ip=source_ip,
            user_identity=identity,
            request_parameters=as_dict(record.get("requestParameters")),
            response_elements=as_dict(record.get("responseElements")),
            additional_event_data=additional,
            error_code=error,
            error_message=message,
            read_only=as_bool(record.get("readOnly")),
            event_type=record.get("eventType") if isinstance(record.get("eventType"), str) else None,
            region=record.get("awsRegion") if isinstance(record.get("awsRegion"), str) else None,
            account_id=str(account) if account else None,
            user_agent=record.get("userAgent") if isinstance(record.get("userAgent"), str) else None,
        )

    @property
    def identity_type(self) -> str | None:
        value = self.user_identity.get("type")
        return value if isinstance(value, str) else None

    @property
    def user_name(self) -> str | None:
        value = self.user_identity.get("userName")
        if isinstance(value, str) and value.strip() and value != HIDDEN:
            return value
        return None

    @property
    def principal(self) -> str | None:
        arn = self.user_identity.get("arn")
        if isinstance(arn, str) and arn.strip():
            return arn
        if self.account_id and self.user_name:
            return f"{self.account_id}:{self.user_name}"
        sub = self.subject()
        if sub:
            pool = self.request_parameters.get("userPoolId") or self.additional_event_data.get(
                "userPoolId"
            )
            pool_text = pool if isinstance(pool, str) and pool else "pool"
            return f"cognito:{pool_text}:{sub}"
        return None

    @property
    def console_login_result(self) -> str | None:
        value = self.response_elements.get("ConsoleLogin")
        return value if isinstance(value, str) else None

    @property
    def mfa_used(self) -> str | None:
        value = self.additional_event_data.get("MFAUsed")
        return value if isinstance(value, str) else None

    def subject(self) -> str | None:
        """Cognito user sub when CloudTrail recorded one and did not redact it."""
        sub = self.additional_event_data.get("sub")
        if isinstance(sub, str) and sub.strip() and sub != HIDDEN:
            return sub
        return None

    def param(self, *names: str) -> Any:
        for name in names:
            if name in self.request_parameters:
                return self.request_parameters[name]
        lowered = {str(key).lower(): value for key, value in self.request_parameters.items()}
        for name in names:
            if name.lower() in lowered:
                return lowered[name.lower()]
        return None
