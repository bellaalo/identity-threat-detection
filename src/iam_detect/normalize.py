"""Unwrap EventBridge envelopes and CloudTrail log files into records."""

from __future__ import annotations

from typing import Any


def iter_records(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Yield CloudTrail records from the payload shapes this project accepts.

    Accepted shapes:
    - A CloudTrail log object with a top-level Records array.
    - An EventBridge event whose detail object is the CloudTrail record.
    - One bare CloudTrail record, as returned by lookup-events.
    """
    if not isinstance(payload, dict):
        raise TypeError("event payload must be a JSON object")
    records = payload.get("Records")
    if isinstance(records, list):
        collected: list[dict[str, Any]] = []
        for item in records:
            if isinstance(item, dict):
                coerced = coerce_record(item)
                if coerced.get("eventName"):
                    collected.append(coerced)
        return collected
    coerced = coerce_record(payload)
    if coerced.get("eventName"):
        return [coerced]
    return []


def coerce_record(payload: dict[str, Any]) -> dict[str, Any]:
    """Return the CloudTrail record inside an EventBridge envelope, if present."""
    cleaned = _strip_private(payload)
    if "eventName" in cleaned:
        return cleaned
    detail = cleaned.get("detail")
    if isinstance(detail, dict) and "eventName" in detail:
        return _strip_private(detail)
    return cleaned


def _strip_private(record: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in record.items() if not str(key).startswith("_")}
