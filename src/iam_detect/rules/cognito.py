"""Cognito admin API rules.

Amazon Cognito writes UserSub and redacts UserName on user-specific requests.
Detections therefore key off userPoolId, additionalEventData.sub, messageAction,
and the permanent flag rather than the username.
"""

from __future__ import annotations

from typing import Any

from iam_detect.models import Event, RuleMatch, as_bool


def evaluate_admin_set_user_password(
    event: Event,
    _state: Any,
    _geo: Any,
    params: dict[str, Any],
) -> list[RuleMatch]:
    if (
        event.event_source != "cognito-idp.amazonaws.com"
        or event.event_name != "AdminSetUserPassword"
    ):
        return []
    if event.error_code and not bool(params.get("include_errors", False)):
        return []
    permanent = as_bool(event.param("permanent", "Permanent"))
    alert_on_temporary = bool(params.get("alert_on_temporary", False))
    if permanent is True or (permanent is False and alert_on_temporary):
        kind = "permanent" if permanent else "temporary"
        return [
            RuleMatch(
                summary=(
                    f"AdminSetUserPassword set a {kind} password. "
                    "The username and password are redacted in CloudTrail."
                ),
                evidence={
                    "userPoolId": event.param("userPoolId", "UserPoolId"),
                    "permanent": permanent,
                    "sub": event.subject(),
                    "actor": event.principal,
                },
            )
        ]
    return []


def evaluate_admin_create_user(
    event: Event,
    _state: Any,
    _geo: Any,
    params: dict[str, Any],
) -> list[RuleMatch]:
    if event.event_source != "cognito-idp.amazonaws.com" or event.event_name != "AdminCreateUser":
        return []
    if event.error_code and not bool(params.get("include_errors", False)):
        return []
    action = event.param("messageAction", "MessageAction")
    required = str(params.get("message_action", "SUPPRESS")).upper()
    if not isinstance(action, str) or action.upper() != required:
        return []
    return [
        RuleMatch(
            summary=(
                "AdminCreateUser used messageAction SUPPRESS, so Cognito does not send "
                "the invitation. The username is redacted."
            ),
            evidence={
                "userPoolId": event.param("userPoolId", "UserPoolId"),
                "messageAction": action,
                "sub": event.subject(),
                "actor": event.principal,
            },
        )
    ]
