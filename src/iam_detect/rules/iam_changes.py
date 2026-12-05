"""IAM change rules: root API use, MFA removal, policy attachment, access keys."""

from __future__ import annotations

from typing import Any

from iam_detect.models import Event, RuleMatch, as_bool
from iam_detect.policy import is_risky_policy_document, policy_name_from_arn

ATTACH_EVENTS = {"AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy"}
INLINE_EVENTS = {"PutUserPolicy", "PutRolePolicy", "PutGroupPolicy", "CreatePolicyVersion"}
MFA_DEVICE_EVENTS = {"DeactivateMFADevice", "DeleteVirtualMFADevice"}
DEFAULT_RISKY_POLICY_NAMES = {"AdministratorAccess", "IAMFullAccess", "PowerUserAccess"}
DEFAULT_RISKY_ACTIONS = {"*", "iam:*"}


def evaluate_root_api_activity(
    event: Event,
    _state: Any,
    _geo: Any,
    params: dict[str, Any],
) -> list[RuleMatch]:
    if event.identity_type != "Root":
        return []
    if event.event_name == "ConsoleLogin":
        return []
    if event.event_type not in (None, "AwsApiCall"):
        return []
    if event.read_only is True:
        return []
    include_errors = bool(params.get("include_errors", True))
    if event.error_code and not include_errors:
        return []
    return [
        RuleMatch(
            summary="The root user called an IAM or other recorded API.",
            evidence={
                "eventName": event.event_name,
                "eventSource": event.event_source,
                "errorCode": event.error_code,
                "sourceIp": event.source_ip,
            },
        )
    ]


def evaluate_mfa_disabled(
    event: Event,
    _state: Any,
    _geo: Any,
    params: dict[str, Any],
) -> list[RuleMatch]:
    if _suppressed_error(event, params):
        return []
    if event.event_source == "iam.amazonaws.com" and event.event_name in MFA_DEVICE_EVENTS:
        return [
            RuleMatch(
                summary=f"{event.event_name} removes an MFA device from an IAM user or root.",
                evidence={
                    "eventName": event.event_name,
                    "userName": event.param("userName", "UserName"),
                    "serialNumber": event.param("serialNumber", "SerialNumber"),
                    "actor": event.principal,
                },
            )
        ]
    if (
        event.event_source == "cognito-idp.amazonaws.com"
        and event.event_name == "UpdateUserPool"
    ):
        configuration = event.param("mfaConfiguration", "MfaConfiguration")
        if isinstance(configuration, str) and configuration.upper() == "OFF":
            return [
                RuleMatch(
                    summary="UpdateUserPool set the user pool MFA configuration to OFF.",
                    evidence={
                        "userPoolId": event.param("userPoolId", "UserPoolId"),
                        "mfaConfiguration": configuration,
                        "actor": event.principal,
                    },
                )
            ]
    if event.event_source == "cognito-idp.amazonaws.com" and event.event_name in {
        "AdminSetUserMFAPreference",
        "SetUserMFAPreference",
    }:
        flags = _factor_flags(event)
        if flags and not any(flags):
            return [
                RuleMatch(
                    summary=(
                        f"{event.event_name} set every supplied MFA factor to disabled. "
                        "Cognito redacts the username. additionalEventData.sub identifies the user."
                    ),
                    evidence={
                        "eventName": event.event_name,
                        "userPoolId": event.param("userPoolId", "UserPoolId"),
                        "sub": event.subject(),
                        "actor": event.principal,
                    },
                )
            ]
    return []


def evaluate_privilege_escalation(
    event: Event,
    _state: Any,
    _geo: Any,
    params: dict[str, Any],
) -> list[RuleMatch]:
    if event.event_source != "iam.amazonaws.com":
        return []
    if event.event_name not in ATTACH_EVENTS | INLINE_EVENTS:
        return []
    if _suppressed_error(event, params):
        return []
    allowlist = set(params.get("actor_allowlist") or [])
    if event.principal and event.principal in allowlist:
        return []
    risky_names = set(params.get("risky_policy_names") or DEFAULT_RISKY_POLICY_NAMES)
    if event.event_name in ATTACH_EVENTS:
        policy_arn = event.param("policyArn", "PolicyArn")
        if not isinstance(policy_arn, str):
            return []
        name = policy_name_from_arn(policy_arn)
        if name not in risky_names:
            return []
        return [
            RuleMatch(
                summary=f"{event.event_name} attached the managed policy {name}.",
                evidence={
                    "eventName": event.event_name,
                    "policyArn": policy_arn,
                    "policyName": name,
                    "targetUser": event.param("userName", "UserName"),
                    "targetRole": event.param("roleName", "RoleName"),
                    "targetGroup": event.param("groupName", "GroupName"),
                    "actor": event.principal,
                    "reason": "managed policy name is in the configured risky set",
                },
            )
        ]
    risky_actions = set(params.get("risky_actions") or DEFAULT_RISKY_ACTIONS)
    document = event.param("policyDocument", "PolicyDocument")
    if not is_risky_policy_document(document, risky_actions):
        return []
    return [
        RuleMatch(
            summary=(
                f"{event.event_name} wrote a policy that allows {sorted(risky_actions)} on Resource *."
            ),
            evidence={
                "eventName": event.event_name,
                "policyName": event.param("policyName", "PolicyName"),
                "policyArn": event.param("policyArn", "PolicyArn"),
                "targetUser": event.param("userName", "UserName"),
                "targetRole": event.param("roleName", "RoleName"),
                "targetGroup": event.param("groupName", "GroupName"),
                "actor": event.principal,
                "reason": "inline or versioned policy allows a configured admin action on *",
            },
        )
    ]


def evaluate_create_access_key(
    event: Event,
    _state: Any,
    _geo: Any,
    params: dict[str, Any],
) -> list[RuleMatch]:
    if event.event_source != "iam.amazonaws.com" or event.event_name != "CreateAccessKey":
        return []
    if _suppressed_error(event, params):
        return []
    access_key = event.response_elements.get("accessKey")
    access_key_id = None
    if isinstance(access_key, dict):
        access_key_id = access_key.get("accessKeyId")
    return [
        RuleMatch(
            summary="CreateAccessKey added a long-lived access key. CloudTrail does not log the secret.",
            evidence={
                "targetUser": event.param("userName", "UserName"),
                "accessKeyId": access_key_id,
                "actor": event.principal,
            },
        )
    ]


def _suppressed_error(event: Event, params: dict[str, Any]) -> bool:
    include_errors = bool(params.get("include_errors", False))
    return bool(event.error_code) and not include_errors


def _factor_flags(event: Event) -> list[bool]:
    flags: list[bool] = []
    for name in (
        "softwareTokenMfaSettings",
        "smsMfaSettings",
        "SoftwareTokenMfaSettings",
        "SMSMfaSettings",
    ):
        block = event.param(name)
        if not isinstance(block, dict):
            continue
        enabled = None
        for key in ("enabled", "Enabled"):
            if key in block:
                enabled = as_bool(block[key])
                break
        if enabled is not None:
            flags.append(enabled)
    return flags
