from tests.events import iam_api, iam_user


def test_create_access_key_alerts_without_the_secret(engine):
    findings = engine.analyze(
        iam_api(
            event_id="key",
            event_time="2026-04-02T16:07:00Z",
            event_name="CreateAccessKey",
            identity=iam_user("operator"),
            source_ip="192.0.2.40",
            request_parameters={"userName": "anaya"},
            response_elements={
                "accessKey": {
                    "userName": "anaya",
                    "accessKeyId": "AKIAIOSFODNN7EXAMPLE",
                    "status": "Active",
                    "secretAccessKey": "should-not-be-copied",
                }
            },
        )
    )
    assert [item.rule_id for item in findings] == ["aws_create_access_key"]
    assert findings[0].mitre_technique == "T1098.001"
    body = findings[0].to_dict()
    assert body["evidence"]["accessKeyId"] == "AKIAIOSFODNN7EXAMPLE"
    assert "secretAccessKey" not in body["evidence"]
    assert "should-not-be-copied" not in str(body)


def test_failed_create_access_key_is_quiet(engine):
    findings = engine.analyze(
        iam_api(
            event_id="key-denied",
            event_time="2026-04-02T16:07:00Z",
            event_name="CreateAccessKey",
            identity=iam_user("operator"),
            source_ip="192.0.2.40",
            request_parameters={"userName": "anaya"},
            error_code="AccessDenied",
        )
    )
    assert findings == []
