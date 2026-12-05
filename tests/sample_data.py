"""Fictional scenario that exercises every reference rule once.

The committed files under samples/ are generated from this module.
"""

from __future__ import annotations

from urllib.parse import quote

from tests.events import (
    ACCOUNT,
    assumed_role_identity,
    cognito_api,
    console_login,
    eventbridge,
    iam_api,
    iam_user,
    root_identity,
)

POOL = "us-east-1_Example"
SUB = "704b1e47-34fe-40e9-8c41-504997494531"
ADMIN_POLICY = "arn:aws:iam::aws:policy/AdministratorAccess"

EXPECTED_RULES = [
    "aws_cognito_admin_create_user",
    "aws_cognito_admin_set_user_password",
    "aws_console_login_without_mfa",
    "aws_create_access_key",
    "aws_impossible_travel",
    "aws_mfa_disabled",
    "aws_new_country",
    "aws_password_spray",
    "aws_privilege_escalation_policy",
    "aws_repeated_auth_failures",
    "aws_root_api_activity",
    "aws_root_console_login",
]


def identity_scenario() -> dict:
    return {"Records": records()}


def root_login_envelope() -> dict:
    detail = console_login(
        event_id="evt-root-envelope",
        event_time="2026-04-02T16:00:00Z",
        identity=root_identity(),
        source_ip="192.0.2.10",
        result="Success",
        mfa="Yes",
    )
    return eventbridge(
        detail,
        detail_type="AWS Console Sign In via CloudTrail",
        source="aws.signin",
    )


def records() -> list[dict]:
    anaya = iam_user("anaya")
    operator = iam_user("operator")
    root = root_identity()
    rows: list[dict] = [
        console_login(
            event_id="evt-01-baseline",
            event_time="2026-04-02T15:00:00Z",
            identity=anaya,
            source_ip="192.0.2.10",
            result="Success",
            mfa="Yes",
        ),
        console_login(
            event_id="evt-02-federated",
            event_time="2026-04-02T15:10:00Z",
            identity=assumed_role_identity(),
            source_ip="192.0.2.11",
            result="Success",
            mfa="No",
        ),
        console_login(
            event_id="evt-03-no-mfa",
            event_time="2026-04-02T15:20:00Z",
            identity=anaya,
            source_ip="192.0.2.20",
            result="Success",
            mfa="No",
        ),
        console_login(
            event_id="evt-04-tokyo",
            event_time="2026-04-02T15:40:00Z",
            identity=anaya,
            source_ip="203.0.113.10",
            result="Success",
            mfa="Yes",
        ),
        console_login(
            event_id="evt-05-root",
            event_time="2026-04-02T16:00:00Z",
            identity=root,
            source_ip="192.0.2.10",
            result="Success",
            mfa="Yes",
        ),
        iam_api(
            event_id="evt-06-deactivate-mfa",
            event_time="2026-04-02T16:05:00Z",
            event_name="DeactivateMFADevice",
            identity=root,
            source_ip="192.0.2.30",
            request_parameters={
                "userName": "AWS ROOT USER",
                "serialNumber": f"arn:aws:iam::{ACCOUNT}:mfa/root-account-mfa-device",
            },
        ),
        iam_api(
            event_id="evt-07-attach-admin",
            event_time="2026-04-02T16:06:00Z",
            event_name="AttachUserPolicy",
            identity=operator,
            source_ip="192.0.2.40",
            request_parameters={"userName": "anaya", "policyArn": ADMIN_POLICY},
        ),
        iam_api(
            event_id="evt-08-access-key",
            event_time="2026-04-02T16:07:00Z",
            event_name="CreateAccessKey",
            identity=operator,
            source_ip="192.0.2.40",
            request_parameters={"userName": "anaya"},
            response_elements={
                "accessKey": {
                    "userName": "anaya",
                    "accessKeyId": "AKIAIOSFODNN7EXAMPLE",
                    "status": "Active",
                    "createDate": "2026-04-02T16:07:00Z",
                }
            },
        ),
        cognito_api(
            event_id="evt-09-set-password",
            event_time="2026-04-02T16:08:00Z",
            event_name="AdminSetUserPassword",
            identity=operator,
            source_ip="192.0.2.40",
            request_parameters={
                "userPoolId": POOL,
                "username": "HIDDEN_DUE_TO_SECURITY_REASONS",
                "password": "HIDDEN_DUE_TO_SECURITY_REASONS",
                "permanent": True,
            },
            additional={"sub": SUB},
        ),
        cognito_api(
            event_id="evt-10-create-user",
            event_time="2026-04-02T16:09:00Z",
            event_name="AdminCreateUser",
            identity=operator,
            source_ip="192.0.2.40",
            request_parameters={
                "userPoolId": POOL,
                "username": "HIDDEN_DUE_TO_SECURITY_REASONS",
                "messageAction": "SUPPRESS",
                "temporaryPassword": "HIDDEN_DUE_TO_SECURITY_REASONS",
            },
            additional={"sub": SUB},
        ),
    ]
    for offset in range(6):
        minute = 10 + offset
        rows.append(
            console_login(
                event_id=f"evt-11-bob-{offset}",
                event_time=f"2026-04-02T16:{minute:02d}:00Z",
                identity=iam_user("bob", with_arn=False),
                source_ip="203.0.113.40",
                result="Failure",
                mfa="No",
                error_message="Failed authentication",
            )
        )
    for offset, name in enumerate(
        ["ada", "bea", "cio", "dee", "eli", "fay", "gia", "hal"]
    ):
        minute = 20 + offset
        rows.append(
            console_login(
                event_id=f"evt-12-spray-{name}",
                event_time=f"2026-04-02T16:{minute:02d}:00Z",
                identity=iam_user(name, with_arn=False),
                source_ip="198.51.100.20",
                result="Failure",
                mfa="No",
                error_message="Failed authentication",
            )
        )
    rows.extend(
        [
            iam_api(
                event_id="evt-13-readonly",
                event_time="2026-04-02T16:30:00Z",
                event_name="AttachUserPolicy",
                identity=operator,
                source_ip="192.0.2.40",
                request_parameters={
                    "userName": "anaya",
                    "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess",
                },
            ),
            cognito_api(
                event_id="evt-14-temporary-password",
                event_time="2026-04-02T16:31:00Z",
                event_name="AdminSetUserPassword",
                identity=operator,
                source_ip="192.0.2.40",
                request_parameters={
                    "userPoolId": POOL,
                    "username": "HIDDEN_DUE_TO_SECURITY_REASONS",
                    "password": "HIDDEN_DUE_TO_SECURITY_REASONS",
                    "permanent": False,
                },
                additional={"sub": SUB},
            ),
            iam_api(
                event_id="evt-15-inline-admin",
                event_time="2026-04-02T16:32:00Z",
                event_name="PutUserPolicy",
                identity=operator,
                source_ip="192.0.2.40",
                request_parameters={
                    "userName": "anaya",
                    "policyName": "inline-admin",
                    "policyDocument": quote(
                        '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}',
                        safe="",
                    ),
                },
            ),
            iam_api(
                event_id="evt-16-denied-attach",
                event_time="2026-04-02T16:33:00Z",
                event_name="AttachUserPolicy",
                identity=operator,
                source_ip="192.0.2.40",
                request_parameters={"userName": "anaya", "policyArn": ADMIN_POLICY},
                error_code="AccessDenied",
            ),
            cognito_api(
                event_id="evt-17-pool-mfa-on",
                event_time="2026-04-02T16:34:00Z",
                event_name="UpdateUserPool",
                identity=operator,
                source_ip="192.0.2.40",
                request_parameters={"userPoolId": POOL, "mfaConfiguration": "ON"},
            ),
        ]
    )
    for offset in range(6):
        minute = 40 + offset
        rows.append(
            cognito_api(
                event_id=f"evt-18-cognito-fail-{offset}",
                event_time=f"2026-04-02T16:{minute:02d}:00Z",
                event_name="InitiateAuth",
                identity={"accountId": ACCOUNT},
                source_ip="203.0.113.200",
                request_parameters={
                    "clientId": "1example23456789",
                    "authFlow": "USER_PASSWORD_AUTH",
                    "authParameters": "HIDDEN_DUE_TO_SECURITY_REASONS",
                },
                error_code="NotAuthorizedException",
                error_message="Incorrect username or password.",
            )
        )
    return rows
