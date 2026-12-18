import json

from tests.events import console_login, eventbridge, iam_user, root_identity

from iam_detect.models import Event, scrub
from iam_detect.normalize import iter_records
from iam_detect.policy import is_risky_policy_document


def test_records_envelope_and_bare_record_all_unwrap():
    record = console_login(
        event_id="evt-1",
        event_time="2026-04-02T16:00:00Z",
        identity=root_identity(),
        source_ip="192.0.2.10",
        result="Success",
        mfa="Yes",
    )
    record["_comment"] = "drop me"
    envelope = eventbridge(
        record,
        detail_type="AWS Console Signin via CloudTrail",
        source="aws.signin",
    )
    assert iter_records({"Records": [record]})[0]["eventID"] == "evt-1"
    assert "_comment" not in iter_records({"Records": [record]})[0]
    assert iter_records(envelope)[0]["eventName"] == "ConsoleLogin"
    assert iter_records(record)[0]["eventSource"] == "signin.amazonaws.com"
    assert iter_records({}) == []


def test_string_response_elements_still_parse():
    record = console_login(
        event_id="evt-string",
        event_time="2026-04-02T16:00:00Z",
        identity=iam_user("anaya"),
        source_ip="192.0.2.10",
        result="Success",
        mfa="No",
    )
    record["responseElements"] = json.dumps(record["responseElements"])
    record["additionalEventData"] = json.dumps(record["additionalEventData"])
    event = Event.from_record(iter_records(record)[0])
    assert event.console_login_result == "Success"
    assert event.mfa_used == "No"


def test_scrub_removes_credential_fields():
    cleaned = scrub({"accessKeyId": "AKIAIOSFODNN7EXAMPLE", "secretAccessKey": "hidden", "nested": {"password": "no"}})
    assert "secretAccessKey" not in cleaned
    assert "password" not in cleaned["nested"]
    assert cleaned["accessKeyId"].startswith("AKIA")


def test_policy_document_forms():
    risky = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    assert is_risky_policy_document(risky, {"*", "iam:*"})
    assert is_risky_policy_document(
        {"Statement": [{"Effect": "Allow", "Action": ["iam:*"], "Resource": "*"}]},
        {"*", "iam:*"},
    )
    assert not is_risky_policy_document(
        {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::bucket"}]},
        {"*"},
    )
    assert not is_risky_policy_document("not-json", {"*"})
