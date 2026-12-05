from tests.events import console_login, iam_user


def _login(event_id: str, event_time: str, source_ip: str) -> dict:
    return console_login(
        event_id=event_id,
        event_time=event_time,
        identity=iam_user("anaya"),
        source_ip=source_ip,
        result="Success",
        mfa="Yes",
    )


def test_first_country_is_a_baseline(engine):
    assert engine.analyze(_login("ny", "2026-04-02T15:00:00Z", "192.0.2.10")) == []


def test_second_city_in_the_same_country_is_quiet(engine):
    engine.analyze(_login("ny", "2026-04-02T12:00:00Z", "192.0.2.10"))
    findings = engine.analyze(_login("chicago", "2026-04-02T20:00:00Z", "192.0.2.200"))
    assert "aws_new_country" not in {item.rule_id for item in findings}


def test_new_country_alerts_once(engine):
    engine.analyze(_login("ny", "2026-04-02T12:00:00Z", "192.0.2.10"))
    first = engine.analyze(_login("frankfurt", "2026-04-03T12:00:00Z", "198.51.100.10"))
    second = engine.analyze(_login("frankfurt-again", "2026-04-04T12:00:00Z", "198.51.100.20"))
    assert [item.rule_id for item in first] == ["aws_new_country"]
    assert first[0].evidence["country"] == "DE"
    assert first[0].evidence["priorCountries"] == ["US"]
    assert second == []
