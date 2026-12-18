from tests.events import console_login, iam_user


def _failure(name: str, minute: int) -> dict:
    return console_login(
        event_id=f"spray-{name}",
        event_time=f"2026-04-02T16:{minute:02d}:00Z",
        identity=iam_user(name, with_arn=False),
        source_ip="198.51.100.20",
        result="Failure",
        mfa="No",
        error_message="Failed authentication",
    )


def test_seven_principals_do_not_alert(engine):
    names = ["ada", "bea", "cio", "dee", "eli", "fay", "gia"]
    findings = []
    for offset, name in enumerate(names):
        findings.extend(engine.analyze(_failure(name, 20 + offset)))
    assert "aws_password_spray" not in {item.rule_id for item in findings}


def test_eighth_principal_alerts(engine):
    names = ["ada", "bea", "cio", "dee", "eli", "fay", "gia", "hal"]
    findings = []
    for offset, name in enumerate(names):
        findings.extend(engine.analyze(_failure(name, 20 + offset)))
    spray = [item for item in findings if item.rule_id == "aws_password_spray"]
    assert len(spray) == 1
    assert spray[0].evidence["distinctPrincipals"] == 8
    assert spray[0].mitre_technique == "T1110.003"


def test_repeated_failures_for_one_user_are_not_a_spray(engine):
    findings = []
    for offset in range(8):
        findings.extend(
            engine.analyze(
                console_login(
                    event_id=f"bob-{offset}",
                    event_time=f"2026-04-02T16:{20 + offset}:00Z",
                    identity=iam_user("bob", with_arn=False),
                    source_ip="203.0.113.40",
                    result="Failure",
                    mfa="No",
                    error_message="Failed authentication",
                )
            )
        )
    assert "aws_password_spray" not in {item.rule_id for item in findings}
