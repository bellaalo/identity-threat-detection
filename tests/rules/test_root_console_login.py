from tests.events import console_login, iam_user, root_identity


def test_root_success_alerts(engine):
    findings = engine.analyze(
        console_login(
            event_id="root-ok",
            event_time="2026-04-02T16:00:00Z",
            identity=root_identity(),
            source_ip="192.0.2.10",
            result="Success",
            mfa="Yes",
        )
    )
    assert [item.rule_id for item in findings] == ["aws_root_console_login"]
    assert findings[0].severity == "critical"
    assert findings[0].mitre_technique == "T1078.004"
    assert findings[0].to_dict()["referenceDemo"] is True


def test_root_failure_does_not_alert(engine):
    findings = engine.analyze(
        console_login(
            event_id="root-fail",
            event_time="2026-04-02T16:00:00Z",
            identity=root_identity(),
            source_ip="192.0.2.10",
            result="Failure",
            mfa="No",
            error_message="Failed authentication",
        )
    )
    assert "aws_root_console_login" not in {item.rule_id for item in findings}


def test_iam_user_success_is_not_root(engine):
    findings = engine.analyze(
        console_login(
            event_id="user-ok",
            event_time="2026-04-02T16:00:00Z",
            identity=iam_user("anaya"),
            source_ip="192.0.2.10",
            result="Success",
            mfa="Yes",
        )
    )
    assert findings == []
