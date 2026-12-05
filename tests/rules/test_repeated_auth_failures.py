from tests.events import ACCOUNT, cognito_api, console_login, iam_user, root_identity


def test_five_console_failures_are_quiet(engine):
    findings = []
    for offset in range(5):
        findings.extend(
            engine.analyze(
                console_login(
                    event_id=f"bob-{offset}",
                    event_time=f"2026-04-02T16:{10 + offset:02d}:00Z",
                    identity=iam_user("bob", with_arn=False),
                    source_ip="203.0.113.40",
                    result="Failure",
                    mfa="No",
                    error_message="Failed authentication",
                )
            )
        )
    assert findings == []


def test_sixth_console_failure_alerts(engine):
    findings = []
    for offset in range(6):
        findings.extend(
            engine.analyze(
                console_login(
                    event_id=f"bob-{offset}",
                    event_time=f"2026-04-02T16:{10 + offset:02d}:00Z",
                    identity=iam_user("bob", with_arn=False),
                    source_ip="203.0.113.40",
                    result="Failure",
                    mfa="No",
                    error_message="Failed authentication",
                )
            )
        )
    assert [item.rule_id for item in findings] == ["aws_repeated_auth_failures"]
    assert findings[0].evidence["identityRedacted"] is False
    assert findings[0].mitre_technique == "T1110.001"


def test_failures_outside_the_window_do_not_accumulate(engine):
    findings = []
    for offset, minute in enumerate((0, 1, 2, 3, 4, 20)):
        findings.extend(
            engine.analyze(
                console_login(
                    event_id=f"late-{offset}",
                    event_time=f"2026-04-02T16:{minute:02d}:00Z",
                    identity=iam_user("bob", with_arn=False),
                    source_ip="203.0.113.40",
                    result="Failure",
                    mfa="No",
                    error_message="Failed authentication",
                )
            )
        )
    assert findings == []


def test_redacted_cognito_failures_are_a_volume_signal(engine):
    findings = []
    for offset in range(6):
        findings.extend(
            engine.analyze(
                cognito_api(
                    event_id=f"cog-{offset}",
                    event_time=f"2026-04-02T16:{40 + offset:02d}:00Z",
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
        )
    assert [item.rule_id for item in findings] == ["aws_repeated_auth_failures"]
    assert findings[0].evidence["identityRedacted"] is True
    assert "aws_password_spray" not in {item.rule_id for item in findings}


def test_root_failure_uses_the_root_arn(engine):
    findings = []
    for offset in range(6):
        findings.extend(
            engine.analyze(
                console_login(
                    event_id=f"root-fail-{offset}",
                    event_time=f"2026-04-02T17:{offset:02d}:00Z",
                    identity=root_identity(),
                    source_ip="192.0.2.50",
                    result="Failure",
                    mfa="No",
                    error_message="Failed authentication",
                )
            )
        )
    repeated = [item for item in findings if item.rule_id == "aws_repeated_auth_failures"]
    assert len(repeated) == 1
    assert repeated[0].evidence["identityRedacted"] is False
    assert repeated[0].evidence["principal"].endswith(":root")
