"""Decide whether an inline IAM policy document is admin-equivalent.

CloudTrail stores policyDocument as a URL-encoded JSON string on PutUserPolicy,
PutRolePolicy, PutGroupPolicy, and CreatePolicyVersion. EventBridge sometimes
delivers the same field already decoded. Both forms are accepted.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import unquote


def is_risky_policy_document(document: Any, risky_actions: set[str]) -> bool:
    parsed = coerce_policy_document(document)
    if not isinstance(parsed, dict):
        return False
    statements = parsed.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list):
        return False
    for statement in statements:
        if not isinstance(statement, dict):
            continue
        if str(statement.get("Effect", "")).lower() != "allow":
            continue
        if not _resource_is_unrestricted(statement.get("Resource")):
            continue
        if any(_action_is_risky(action, risky_actions) for action in _as_list(statement.get("Action"))):
            return True
    return False


def policy_name_from_arn(policy_arn: str) -> str:
    return policy_arn.rstrip("/").rsplit("/", 1)[-1]


def coerce_policy_document(document: Any) -> Any:
    if isinstance(document, dict):
        return document
    if not isinstance(document, str) or not document.strip():
        return None
    text = document.strip()
    if "%" in text:
        text = unquote(text)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _action_is_risky(action: Any, risky_actions: set[str]) -> bool:
    return isinstance(action, str) and action in risky_actions


def _resource_is_unrestricted(resource: Any) -> bool:
    if resource is None:
        return False
    return any(item == "*" for item in _as_list(resource))
