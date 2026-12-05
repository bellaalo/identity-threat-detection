"""Rule evaluators. The YAML catalog chooses which of these run, and with what thresholds."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from iam_detect.geo import FixtureGeoResolver, MaxMindResolver
from iam_detect.models import Event, RuleMatch
from iam_detect.rules.cognito import (
    evaluate_admin_create_user,
    evaluate_admin_set_user_password,
)
from iam_detect.rules.failures import evaluate_password_spray, evaluate_repeated_failures
from iam_detect.rules.iam_changes import (
    evaluate_create_access_key,
    evaluate_mfa_disabled,
    evaluate_privilege_escalation,
    evaluate_root_api_activity,
)
from iam_detect.rules.signin import (
    evaluate_console_login_without_mfa,
    evaluate_impossible_travel,
    evaluate_new_country,
    evaluate_root_console_login,
)
from iam_detect.state import StateStore

GeoResolver = FixtureGeoResolver | MaxMindResolver
Evaluator = Callable[[Event, StateStore, GeoResolver, dict[str, Any]], list[RuleMatch]]

REGISTRY: dict[str, Evaluator] = {
    "aws_root_console_login": evaluate_root_console_login,
    "aws_root_api_activity": evaluate_root_api_activity,
    "aws_console_login_without_mfa": evaluate_console_login_without_mfa,
    "aws_mfa_disabled": evaluate_mfa_disabled,
    "aws_impossible_travel": evaluate_impossible_travel,
    "aws_new_country": evaluate_new_country,
    "aws_password_spray": evaluate_password_spray,
    "aws_repeated_auth_failures": evaluate_repeated_failures,
    "aws_privilege_escalation_policy": evaluate_privilege_escalation,
    "aws_create_access_key": evaluate_create_access_key,
    "aws_cognito_admin_set_user_password": evaluate_admin_set_user_password,
    "aws_cognito_admin_create_user": evaluate_admin_create_user,
}
