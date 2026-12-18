"""Sign-in baseline and failure windows.

MemoryStateStore is what local replay and unit tests use. DynamoStateStore is
what the Lambda uses when STATE_TABLE_NAME is set. Neither store is a full
identity graph. Overlapping Lambda invocations can under-count a window.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

from iam_detect.models import format_event_time, parse_event_time


@dataclass(frozen=True)
class FailureSummary:
    total: int
    identities: frozenset[str]


class StateStore(Protocol):
    def seen(self, event_id: str) -> bool: ...

    def mark_seen(self, event_id: str) -> None: ...

    def last_location(self, principal: str) -> dict[str, Any] | None: ...

    def save_location(self, principal: str, sighting: dict[str, Any]) -> None: ...

    def countries(self, principal: str) -> set[str]: ...

    def add_country(self, principal: str, country: str) -> None: ...

    def add_failure(
        self,
        bucket: str,
        event_time: datetime,
        event_id: str,
        identity: str,
    ) -> None: ...

    def failure_summary(
        self,
        bucket: str,
        now: datetime,
        window_seconds: int,
    ) -> FailureSummary: ...


class MemoryStateStore:
    def __init__(self) -> None:
        self._seen: set[str] = set()
        self._locations: dict[str, dict[str, Any]] = {}
        self._countries: dict[str, set[str]] = {}
        self._failures: dict[str, list[tuple[datetime, str, str]]] = {}

    def seen(self, event_id: str) -> bool:
        return event_id in self._seen

    def mark_seen(self, event_id: str) -> None:
        if event_id:
            self._seen.add(event_id)

    def last_location(self, principal: str) -> dict[str, Any] | None:
        current = self._locations.get(principal)
        return dict(current) if current else None

    def save_location(self, principal: str, sighting: dict[str, Any]) -> None:
        current = self._locations.get(principal)
        if current and _seen_at(current) > _seen_at(sighting):
            return
        self._locations[principal] = dict(sighting)

    def countries(self, principal: str) -> set[str]:
        return set(self._countries.get(principal, set()))

    def add_country(self, principal: str, country: str) -> None:
        self._countries.setdefault(principal, set()).add(country)

    def add_failure(
        self,
        bucket: str,
        event_time: datetime,
        event_id: str,
        identity: str,
    ) -> None:
        rows = self._failures.setdefault(bucket, [])
        if any(existing_id == event_id for _, _, existing_id in rows if event_id):
            return
        rows.append((event_time, identity, event_id))
        horizon = event_time - timedelta(hours=24)
        self._failures[bucket] = [row for row in rows if row[0] >= horizon]

    def failure_summary(
        self,
        bucket: str,
        now: datetime,
        window_seconds: int,
    ) -> FailureSummary:
        cutoff = now - timedelta(seconds=window_seconds)
        identities: set[str] = set()
        total = 0
        for event_time, identity, _event_id in self._failures.get(bucket, []):
            if cutoff <= event_time <= now:
                total += 1
                identities.add(identity)
        return FailureSummary(total=total, identities=frozenset(identities))


class DynamoStateStore:
    """DynamoDB-backed store using the low-level client so tests can fake it.

    Table keys are pk (string) and sk (string). Failure rows expire after a day
    via the expires_at TTL attribute. Seen markers expire after seven days.
    """

    def __init__(self, table_name: str, client: Any) -> None:
        self._table = table_name
        self._client = client

    def seen(self, event_id: str) -> bool:
        if not event_id:
            return False
        response = self._client.get_item(TableName=self._table, Key=_key(f"seen#{event_id}", "seen"))
        return "Item" in response

    def mark_seen(self, event_id: str) -> None:
        if not event_id:
            return
        expires = int((datetime.now(UTC) + timedelta(days=7)).timestamp())
        self._client.put_item(
            TableName=self._table,
            Item={
                "pk": {"S": f"seen#{event_id}"},
                "sk": {"S": "seen"},
                "expires_at": {"N": str(expires)},
            },
        )

    def last_location(self, principal: str) -> dict[str, Any] | None:
        response = self._client.get_item(
            TableName=self._table,
            Key=_key(f"principal#{principal}", "location"),
        )
        item = response.get("Item")
        if not item:
            return None
        payload = json.loads(item["payload"]["S"])
        if isinstance(payload, dict):
            return payload
        return None

    def save_location(self, principal: str, sighting: dict[str, Any]) -> None:
        current = self.last_location(principal)
        if current and _seen_at(current) > _seen_at(sighting):
            return
        self._client.put_item(
            TableName=self._table,
            Item={
                "pk": {"S": f"principal#{principal}"},
                "sk": {"S": "location"},
                "payload": {"S": json.dumps(sighting, sort_keys=True)},
            },
        )

    def countries(self, principal: str) -> set[str]:
        response = self._client.get_item(
            TableName=self._table,
            Key=_key(f"principal#{principal}", "countries"),
        )
        item = response.get("Item")
        if not item:
            return set()
        payload = json.loads(item["payload"]["S"])
        if isinstance(payload, list):
            return {str(country) for country in payload}
        return set()

    def add_country(self, principal: str, country: str) -> None:
        countries = self.countries(principal)
        countries.add(country)
        self._client.put_item(
            TableName=self._table,
            Item={
                "pk": {"S": f"principal#{principal}"},
                "sk": {"S": "countries"},
                "payload": {"S": json.dumps(sorted(countries))},
            },
        )

    def add_failure(
        self,
        bucket: str,
        event_time: datetime,
        event_id: str,
        identity: str,
    ) -> None:
        sk = f"{format_event_time(event_time)}#{event_id}"
        expires = int((event_time + timedelta(hours=24)).timestamp())
        self._client.put_item(
            TableName=self._table,
            Item={
                "pk": {"S": f"fail#{bucket}"},
                "sk": {"S": sk},
                "identity": {"S": identity},
                "expires_at": {"N": str(expires)},
            },
        )

    def failure_summary(
        self,
        bucket: str,
        now: datetime,
        window_seconds: int,
    ) -> FailureSummary:
        start = format_event_time(now - timedelta(seconds=window_seconds))
        end = f"{format_event_time(now)}#\uffff"
        response = self._client.query(
            TableName=self._table,
            KeyConditionExpression="pk = :pk AND sk BETWEEN :lo AND :hi",
            ExpressionAttributeValues={
                ":pk": {"S": f"fail#{bucket}"},
                ":lo": {"S": start},
                ":hi": {"S": end},
            },
        )
        identities: set[str] = set()
        items = response.get("Items", [])
        for item in items:
            identities.add(item.get("identity", {}).get("S", "redacted"))
        return FailureSummary(total=len(items), identities=frozenset(identities))


def _key(pk: str, sk: str) -> dict[str, dict[str, str]]:
    return {"pk": {"S": pk}, "sk": {"S": sk}}


def _seen_at(sighting: dict[str, Any]) -> datetime:
    value = sighting.get("seen_at")
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, str):
        return parse_event_time(value)
    return datetime.min.replace(tzinfo=UTC)
