from tests.events import cognito_api, iam_user

POOL = "us-east-1_Example"


def _event(message_action: str | None) -> dict:
    parameters = {
        "userPoolId": POOL,
        "username": "HIDDEN_DUE_TO_SECURITY_REASONS",
    }
    if message_action is not None:
        parameters["messageAction"] = message_action
    return cognito_api(
        event_id=f"create-{message_action}",
        event_time="2026-04-02T16:09:00Z",
        event_name="AdminCreateUser",
        identity=iam_user("operator"),
        source_ip="192.0.2.40",
        request_parameters=parameters,
        additional={"sub": "704b1e47-34fe-40e9-8c41-504997494531"},
    )


def test_suppressed_invitation_alerts(engine):
    findings = engine.analyze(_event("SUPPRESS"))
    assert [item.rule_id for item in findings] == ["aws_cognito_admin_create_user"]
    assert findings[0].mitre_technique == "T1136.003"


def test_resend_and_omitted_action_are_quiet(engine):
    assert engine.analyze(_event("RESEND")) == []
    assert engine.analyze(_event(None)) == []
