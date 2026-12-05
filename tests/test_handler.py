import pytest
from tests.events import console_login, eventbridge, root_identity

from iam_detect.handler import handler


def _root_event():
    detail = console_login(
        event_id="root-handler",
        event_time="2026-04-02T16:00:00Z",
        identity=root_identity(),
        source_ip="192.0.2.10",
        result="Success",
        mfa="Yes",
    )
    return eventbridge(
        detail,
        detail_type="AWS Console Sign In via CloudTrail",
        source="aws.signin",
    )


def test_handler_publishes_and_suppresses_a_retry(engine):
    published = []

    def publisher(findings):
        published.append(list(findings))

    first = handler(_root_event(), None, engine=engine, publisher=publisher)
    second = handler(_root_event(), None, engine=engine, publisher=publisher)
    assert first["referenceDemo"] is True
    assert first["ruleIds"] == ["aws_root_console_login"]
    assert second["findingCount"] == 0
    assert published[1] == []


def test_failed_publish_leaves_the_event_unacknowledged(engine):
    def publisher(_findings):
        raise RuntimeError("sns down")

    with pytest.raises(RuntimeError, match="sns down"):
        handler(_root_event(), None, engine=engine, publisher=publisher)
    retry = handler(_root_event(), None, engine=engine, publisher=lambda _findings: None)
    assert retry["ruleIds"] == ["aws_root_console_login"]
