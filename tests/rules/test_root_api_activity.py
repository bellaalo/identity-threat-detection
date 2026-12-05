from tests.events import iam_api, iam_user, root_identity


def test_root_iam_write_alerts(engine):
    findings = engine.analyze(
        iam_api(
            event_id="root-delete",
            event_time="2026-04-02T16:05:00Z",
            event_name="DeleteUser",
            identity=root_identity(),
            source_ip="192.0.2.30",
            request_parameters={"userName": "anaya"},
            error_code="AccessDenied",
        )
    )
    assert [item.rule_id for item in findings] == ["aws_root_api_activity"]
    assert findings[0].evidence["errorCode"] == "AccessDenied"


def test_root_read_only_is_quiet(engine):
    findings = engine.analyze(
        iam_api(
            event_id="root-get",
            event_time="2026-04-02T16:05:00Z",
            event_name="GetUser",
            identity=root_identity(),
            source_ip="192.0.2.30",
            request_parameters={"userName": "anaya"},
            read_only=True,
        )
    )
    assert findings == []


def test_iam_user_write_is_not_root_activity(engine):
    findings = engine.analyze(
        iam_api(
            event_id="user-delete",
            event_time="2026-04-02T16:05:00Z",
            event_name="DeleteUser",
            identity=iam_user("operator"),
            source_ip="192.0.2.40",
            request_parameters={"userName": "anaya"},
        )
    )
    assert findings == []
