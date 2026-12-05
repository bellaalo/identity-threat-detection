from tests.events import ACCOUNT, cognito_api, iam_api, iam_user

POOL = "us-east-1_Example"


def test_deactivate_mfa_device_alerts(engine):
    findings = engine.analyze(
        iam_api(
            event_id="deactivate",
            event_time="2026-04-02T16:05:00Z",
            event_name="DeactivateMFADevice",
            identity=iam_user("operator"),
            source_ip="192.0.2.40",
            request_parameters={
                "userName": "anaya",
                "serialNumber": f"arn:aws:iam::{ACCOUNT}:mfa/anaya",
            },
        )
    )
    assert [item.rule_id for item in findings] == ["aws_mfa_disabled"]
    assert findings[0].mitre_technique == "T1556.006"


def test_delete_virtual_mfa_device_alerts(engine):
    findings = engine.analyze(
        iam_api(
            event_id="delete-mfa",
            event_time="2026-04-02T16:05:00Z",
            event_name="DeleteVirtualMFADevice",
            identity=iam_user("operator"),
            source_ip="192.0.2.40",
            request_parameters={"serialNumber": f"arn:aws:iam::{ACCOUNT}:mfa/anaya"},
        )
    )
    assert [item.rule_id for item in findings] == ["aws_mfa_disabled"]


def test_denied_deactivate_is_quiet(engine):
    findings = engine.analyze(
        iam_api(
            event_id="deactivate-denied",
            event_time="2026-04-02T16:05:00Z",
            event_name="DeactivateMFADevice",
            identity=iam_user("operator"),
            source_ip="192.0.2.40",
            request_parameters={"userName": "anaya", "serialNumber": "arn:aws:iam::123456789012:mfa/anaya"},
            error_code="AccessDenied",
        )
    )
    assert findings == []


def test_user_pool_mfa_off_alerts(engine):
    findings = engine.analyze(
        cognito_api(
            event_id="pool-off",
            event_time="2026-04-02T16:34:00Z",
            event_name="UpdateUserPool",
            identity=iam_user("operator"),
            source_ip="192.0.2.40",
            request_parameters={"userPoolId": POOL, "mfaConfiguration": "OFF"},
        )
    )
    assert [item.rule_id for item in findings] == ["aws_mfa_disabled"]


def test_user_pool_mfa_on_is_quiet(engine):
    findings = engine.analyze(
        cognito_api(
            event_id="pool-on",
            event_time="2026-04-02T16:34:00Z",
            event_name="UpdateUserPool",
            identity=iam_user("operator"),
            source_ip="192.0.2.40",
            request_parameters={"userPoolId": POOL, "mfaConfiguration": "ON"},
        )
    )
    assert findings == []


def test_disabling_every_cognito_factor_alerts(engine):
    findings = engine.analyze(
        cognito_api(
            event_id="factors-off",
            event_time="2026-04-02T16:35:00Z",
            event_name="AdminSetUserMFAPreference",
            identity=iam_user("operator"),
            source_ip="192.0.2.40",
            request_parameters={
                "userPoolId": POOL,
                "username": "HIDDEN_DUE_TO_SECURITY_REASONS",
                "softwareTokenMfaSettings": {"enabled": False, "preferredMfa": False},
                "smsMfaSettings": {"enabled": False, "preferredMfa": False},
            },
            additional={"sub": "704b1e47-34fe-40e9-8c41-504997494531"},
        )
    )
    assert [item.rule_id for item in findings] == ["aws_mfa_disabled"]


def test_replacing_sms_with_software_token_is_quiet(engine):
    findings = engine.analyze(
        cognito_api(
            event_id="factors-swap",
            event_time="2026-04-02T16:35:00Z",
            event_name="SetUserMFAPreference",
            identity=iam_user("anaya"),
            source_ip="192.0.2.20",
            request_parameters={
                "softwareTokenMfaSettings": {"enabled": True},
                "smsMfaSettings": {"enabled": False},
            },
        )
    )
    assert findings == []
