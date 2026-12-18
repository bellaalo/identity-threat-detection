"""Console sign-in rules: root login, missing MFA, impossible travel, new country."""

from __future__ import annotations

from typing import Any

from iam_detect.geo import Location, haversine_km
from iam_detect.models import Event, RuleMatch, format_event_time
from iam_detect.state import StateStore


def evaluate_root_console_login(
    event: Event,
    _state: StateStore,
    _geo: Any,
    _params: dict[str, Any],
) -> list[RuleMatch]:
    if not _successful_console_login(event):
        return []
    if event.identity_type != "Root":
        return []
    return [
        RuleMatch(
            summary="The account root user completed a console sign-in.",
            evidence={
                "identityType": event.identity_type,
                "mfaUsed": event.mfa_used,
                "sourceIp": event.source_ip,
            },
        )
    ]


def evaluate_console_login_without_mfa(
    event: Event,
    _state: StateStore,
    _geo: Any,
    params: dict[str, Any],
) -> list[RuleMatch]:
    """Alert only for IAM users and root.

    AWS documents that additionalEventData.MFAUsed is Yes only when an IAM user
    or the root user actually used MFA. Federated console sign-ins record
    MFAUsed No even when the identity provider required MFA, so AssumedRole
    events are not a signal for this rule.
    """
    if not _successful_console_login(event):
        return []
    allowed = set(params.get("identity_types") or ["IAMUser", "Root"])
    if event.identity_type not in allowed:
        return []
    if event.mfa_used != "No":
        return []
    return [
        RuleMatch(
            summary="Console sign-in succeeded with additionalEventData.MFAUsed set to No.",
            evidence={
                "identityType": event.identity_type,
                "userName": event.user_name,
                "mfaUsed": event.mfa_used,
                "sourceIp": event.source_ip,
            },
        )
    ]


def evaluate_impossible_travel(
    event: Event,
    state: StateStore,
    geo: Any,
    params: dict[str, Any],
) -> list[RuleMatch]:
    current = _current_location(event, geo)
    if current is None or event.principal is None:
        return []
    if _out_of_order(state, event):
        return []
    previous = state.last_location(event.principal)
    if not previous:
        return []
    distance = haversine_km(
        float(previous["latitude"]),
        float(previous["longitude"]),
        current.latitude,
        current.longitude,
    )
    min_distance = float(params.get("min_distance_km", 500))
    if distance < min_distance:
        return []
    elapsed = (event.event_time - _parse_seen_at(previous["seen_at"])).total_seconds()
    if elapsed < 0:
        return []
    speed = float("inf") if elapsed == 0 else distance / (elapsed / 3600)
    max_speed = float(params.get("max_speed_kmh", 1000))
    if speed <= max_speed:
        return []
    return [
        RuleMatch(
            summary=(
                f"Successive console sign-ins are {distance:.0f} km apart "
                f"at about {speed:.0f} km/h, above the {max_speed:.0f} km/h threshold."
            ),
            evidence={
                "fromCountry": previous.get("country"),
                "toCountry": current.country,
                "fromCity": previous.get("city"),
                "toCity": current.city,
                "fromIp": previous.get("source_ip"),
                "toIp": event.source_ip,
                "distanceKm": round(distance, 1),
                "elapsedSeconds": int(elapsed),
                "speedKmh": None if speed == float("inf") else round(speed, 1),
                "priorEventId": previous.get("event_id"),
                "geoSource": current.source,
            },
        )
    ]


def evaluate_new_country(
    event: Event,
    state: StateStore,
    geo: Any,
    params: dict[str, Any],
) -> list[RuleMatch]:
    current = _current_location(event, geo)
    if current is None or event.principal is None:
        return []
    if _out_of_order(state, event):
        return []
    seen = state.countries(event.principal)
    minimum = int(params.get("min_prior_countries", 1))
    if len(seen) < minimum or current.country in seen:
        return []
    return [
        RuleMatch(
            summary=(
                f"Console sign-in from {current.country}, which is not in the "
                f"prior countries for this principal ({', '.join(sorted(seen))})."
            ),
            evidence={
                "country": current.country,
                "city": current.city,
                "priorCountries": sorted(seen),
                "sourceIp": event.source_ip,
                "geoSource": current.source,
            },
        )
    ]


def _successful_console_login(event: Event) -> bool:
    return (
        event.event_source == "signin.amazonaws.com"
        and event.event_name == "ConsoleLogin"
        and event.console_login_result == "Success"
        and event.error_code is None
    )


def _current_location(event: Event, geo: Any) -> Location | None:
    if not _successful_console_login(event) or not event.source_ip:
        return None
    return geo.lookup(event.source_ip)


def _out_of_order(state: StateStore, event: Event) -> bool:
    if event.principal is None:
        return False
    previous = state.last_location(event.principal)
    if not previous:
        return False
    return _parse_seen_at(previous["seen_at"]) > event.event_time


def _parse_seen_at(value: Any):
    from iam_detect.models import parse_event_time

    if hasattr(value, "tzinfo"):
        return value
    return parse_event_time(str(value))


def sighting_from(event: Event, location: Location) -> dict[str, Any]:
    return {
        "country": location.country,
        "city": location.city,
        "latitude": location.latitude,
        "longitude": location.longitude,
        "seen_at": format_event_time(event.event_time),
        "source_ip": event.source_ip,
        "event_id": event.event_id,
        "geo_source": location.source,
    }
