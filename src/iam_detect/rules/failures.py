"""Password spraying and repeated authentication failures.

ConsoleLogin failures include userIdentity.userName, as in the AWS-documented
unsuccessful sign-in record. Cognito InitiateAuth failures usually redact the
username, so a same-IP burst of redacted failures is reported as a volume
signal rather than a confirmed multi-account spray.
"""

from __future__ import annotations

from typing import Any

from iam_detect.models import HIDDEN, Event, RuleMatch

CONSOLE_FAILURE = "console"
COGNITO_EVENTS = {"InitiateAuth", "AdminInitiateAuth", "RespondToAuthChallenge"}
DEFAULT_COGNITO_ERRORS = {"NotAuthorizedException", "UserNotFoundException"}
REDACTED = "redacted"


def evaluate_password_spray(
    event: Event,
    state: Any,
    _geo: Any,
    params: dict[str, Any],
) -> list[RuleMatch]:
    if not is_auth_failure(event, params) or not event.source_ip:
        return []
    identity = failure_identity(event)
    if identity == REDACTED:
        return []
    window = int(params.get("window_seconds", 600))
    threshold = int(params.get("distinct_principals", 8))
    summary = state.failure_summary(f"src:{event.source_ip}", event.event_time, window)
    distinct = {item for item in summary.identities if item != REDACTED}
    if len(distinct) < threshold:
        return []
    if identity not in distinct:
        return []
    return [
        RuleMatch(
            summary=(
                f"{len(distinct)} principals failed authentication from {event.source_ip} "
                f"within {window} seconds."
            ),
            evidence={
                "sourceIp": event.source_ip,
                "distinctPrincipals": len(distinct),
                "threshold": threshold,
                "windowSeconds": window,
                "channel": _channel(event),
            },
        )
    ]


def evaluate_repeated_failures(
    event: Event,
    state: Any,
    _geo: Any,
    params: dict[str, Any],
) -> list[RuleMatch]:
    if not is_auth_failure(event, params):
        return []
    window = int(params.get("window_seconds", 600))
    threshold = int(params.get("failure_count", 6))
    identity = failure_identity(event)
    if identity == REDACTED:
        if not event.source_ip:
            return []
        bucket = f"redacted:{event.source_ip}"
        note = (
            "Usernames are redacted on this channel, so this is a failure-volume signal "
            "from one source address, not a confirmed single-account guessing run."
        )
    else:
        bucket = f"actor:{identity}"
        note = f"{threshold} or more failures for one principal inside the window."
    summary = state.failure_summary(bucket, event.event_time, window)
    if summary.total < threshold:
        return []
    return [
        RuleMatch(
            summary=f"{summary.total} authentication failures within {window} seconds. {note}",
            evidence={
                "sourceIp": event.source_ip,
                "failureCount": summary.total,
                "threshold": threshold,
                "windowSeconds": window,
                "identityRedacted": identity == REDACTED,
                "channel": _channel(event),
                "principal": None if identity == REDACTED else identity,
            },
        )
    ]


def is_auth_failure(event: Event, params: dict[str, Any]) -> bool:
    if (
        event.event_source == "signin.amazonaws.com"
        and event.event_name == "ConsoleLogin"
        and event.console_login_result == "Failure"
    ):
        return True
    errors = set(params.get("cognito_error_codes") or DEFAULT_COGNITO_ERRORS)
    return (
        event.event_source == "cognito-idp.amazonaws.com"
        and event.event_name in COGNITO_EVENTS
        and event.error_code in errors
    )


def failure_identity(event: Event) -> str:
    if event.user_name:
        return f"{event.account_id or 'unknown'}:{event.user_name}"
    # The documented root failure record has an ARN and no userName.
    if event.identity_type == "Root" and event.principal:
        return event.principal
    sub = event.subject()
    if sub:
        pool = event.param("userPoolId", "UserPoolId") or "pool"
        return f"cognito:{pool}:{sub}"
    username = event.param("username", "Username")
    if isinstance(username, str) and username.strip() and username != HIDDEN:
        pool = event.param("userPoolId", "UserPoolId") or "pool"
        return f"cognito:{pool}:{username}"
    return REDACTED


def observe_failure(event: Event, state: Any, params: dict[str, Any]) -> None:
    """Record a failure before rules read the window. Safe to call for every event."""
    if not is_auth_failure(event, params):
        return
    identity = failure_identity(event)
    if event.source_ip:
        state.add_failure(f"src:{event.source_ip}", event.event_time, event.event_id, identity)
    if identity == REDACTED:
        if event.source_ip:
            state.add_failure(
                f"redacted:{event.source_ip}",
                event.event_time,
                event.event_id,
                identity,
            )
        return
    state.add_failure(f"actor:{identity}", event.event_time, event.event_id, identity)


def _channel(event: Event) -> str:
    if event.event_source == "signin.amazonaws.com":
        return CONSOLE_FAILURE
    return "cognito"
