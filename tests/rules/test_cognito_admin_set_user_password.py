from tests.events import cognito_api, iam_user

POOL = "us-east-1_Example"


def _event(*, permanent: bool) -> dict:
    return cognito_api(
        event_id=f"password-{permanent}",
        event_time="2026-04-02T16:08:00Z",
        event_name="AdminSetUserPassword",
        identity=iam_user("operator"),
        source_ip="192.0.2.40",
        request_parameters={
            "userPoolId": POOL,
            "username": "HIDDEN_DUE_TO_SECURITY_REASONS",
            "password": "HIDDEN_DUE_TO_SECURITY_REASONS",
            "permanent": permanent,
        },
        additional={"sub": "704b1e47-34fe-40e9-8c41-504997494531"},
    )


def test_permanent_password_alerts(engine):
    findings = engine.analyze(_event(permanent=True))
    assert [item.rule_id for item in findings] == ["aws_cognito_admin_set_user_password"]
    assert findings[0].mitre_technique == "T1098"
    assert findings[0].evidence["permanent"] is True
    assert findings[0].evidence["sub"] == "704b1e47-34fe-40e9-8c41-504997494531"
    assert "HIDDEN_DUE_TO_SECURITY_REASONS" not in findings[0].to_dict()["evidence"].values()


def test_temporary_password_is_quiet(engine):
    assert engine.analyze(_event(permanent=False)) == []
