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


def test_flight_speed_inside_one_country_is_quiet(engine):
    engine.analyze(_login("ny", "2026-04-02T12:00:00Z", "192.0.2.10"))
    findings = engine.analyze(_login("chicago", "2026-04-02T18:00:00Z", "192.0.2.200"))
    assert "aws_impossible_travel" not in {item.rule_id for item in findings}


def test_new_york_to_tokyo_in_twenty_minutes_alerts(engine):
    engine.analyze(_login("ny", "2026-04-02T15:20:00Z", "192.0.2.10"))
    findings = engine.analyze(_login("tokyo", "2026-04-02T15:40:00Z", "203.0.113.10"))
    travel = [item for item in findings if item.rule_id == "aws_impossible_travel"]
    assert len(travel) == 1
    assert travel[0].evidence["fromCountry"] == "US"
    assert travel[0].evidence["toCountry"] == "JP"
    assert travel[0].evidence["distanceKm"] > 10000
    assert travel[0].evidence["speedKmh"] > 1000
    assert travel[0].mitre_technique == "T1078.004"


def test_same_fixture_city_does_not_alert(engine):
    engine.analyze(_login("a", "2026-04-02T15:00:00Z", "192.0.2.10"))
    findings = engine.analyze(_login("b", "2026-04-02T15:05:00Z", "192.0.2.20"))
    assert findings == []


def test_unresolved_address_does_not_alert_or_move_the_baseline(engine):
    engine.analyze(_login("private", "2026-04-02T15:00:00Z", "10.1.2.3"))
    findings = engine.analyze(_login("ny", "2026-04-02T15:10:00Z", "192.0.2.10"))
    assert findings == []


def test_out_of_order_event_does_not_alert(engine):
    engine.analyze(_login("tokyo", "2026-04-02T15:40:00Z", "203.0.113.10"))
    findings = engine.analyze(_login("ny-earlier", "2026-04-02T15:00:00Z", "192.0.2.10"))
    assert "aws_impossible_travel" not in {item.rule_id for item in findings}


def test_raising_the_speed_threshold_suppresses_the_alert(rules_path, geo_path):
    from iam_detect.catalog import load_catalog
    from iam_detect.engine import Engine
    from iam_detect.geo import FixtureGeoResolver
    from iam_detect.state import MemoryStateStore

    catalog = load_catalog(rules_path)
    rules = []
    for rule in catalog.rules:
        if rule.id == "aws_impossible_travel":
            rules.append(
                type(rule)(
                    **{
                        **rule.__dict__,
                        "parameters": {**rule.parameters, "max_speed_kmh": 100000},
                    }
                )
            )
        else:
            rules.append(rule)
    tuned = type(catalog)(
        catalog_version=catalog.catalog_version,
        suppress_principals=catalog.suppress_principals,
        suppress_source_ips=catalog.suppress_source_ips,
        failure_observation=catalog.failure_observation,
        rules=tuple(rules),
    )
    tuned_engine = Engine(
        catalog=tuned,
        geo=FixtureGeoResolver.from_file(geo_path),
        state=MemoryStateStore(),
    )
    tuned_engine.analyze(_login("ny", "2026-04-02T15:20:00Z", "192.0.2.10"))
    findings = tuned_engine.analyze(_login("tokyo", "2026-04-02T15:40:00Z", "203.0.113.10"))
    assert "aws_impossible_travel" not in {item.rule_id for item in findings}
