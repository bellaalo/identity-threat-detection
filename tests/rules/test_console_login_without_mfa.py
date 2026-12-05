from tests.events import assumed_role_identity, console_login, iam_user, root_identity


def test_iam_user_without_mfa_alerts(engine):
    findings = engine.analyze(
        console_login(
            event_id="no-mfa",
            event_time="2026-04-02T15:20:00Z",
            identity=iam_user("anaya"),
            source_ip="192.0.2.20",
            result="Success",
            mfa="No",
        )
    )
    assert [item.rule_id for item in findings] == ["aws_console_login_without_mfa"]


def test_mfa_yes_is_quiet(engine):
    findings = engine.analyze(
        console_login(
            event_id="mfa-yes",
            event_time="2026-04-02T15:00:00Z",
            identity=iam_user("anaya"),
            source_ip="192.0.2.10",
            result="Success",
            mfa="Yes",
        )
    )
    assert findings == []


def test_federated_mfa_used_no_is_quiet(engine):
    findings = engine.analyze(
        console_login(
            event_id="federated",
            event_time="2026-04-02T15:10:00Z",
            identity=assumed_role_identity(),
            source_ip="192.0.2.11",
            result="Success",
            mfa="No",
        )
    )
    assert findings == []


def test_root_without_mfa_alerts_both_rules(engine):
    ids = {
        item.rule_id
        for item in engine.analyze(
            console_login(
                event_id="root-no-mfa",
                event_time="2026-04-02T16:00:00Z",
                identity=root_identity(),
                source_ip="192.0.2.10",
                result="Success",
                mfa="No",
            )
        )
    }
    assert ids == {"aws_root_console_login", "aws_console_login_without_mfa"}
