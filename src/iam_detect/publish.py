"""Publish findings to SNS. The subject is prefixed so a reader can see this is a demo."""

from __future__ import annotations

import json
from collections.abc import Callable

from iam_detect.models import Finding


def publish_to_sns(findings: list[Finding], topic_arn: str, client: object) -> int:
    if not topic_arn or not findings:
        return 0
    sent = 0
    for finding in findings:
        body = finding.to_dict()
        subject = f"[reference-demo][{finding.severity}] {finding.title}"
        client.publish(  # type: ignore[attr-defined]
            TopicArn=topic_arn,
            Subject=subject[:100],
            Message=json.dumps(body, indent=2, sort_keys=True),
        )
        sent += 1
    return sent


def publisher_from_env() -> Callable[[list[Finding]], None]:
    import os

    topic = os.environ.get("SNS_TOPIC_ARN", "")
    if not topic:
        return lambda _findings: None

    def _publish(findings: list[Finding]) -> None:
        import boto3

        publish_to_sns(findings, topic, boto3.client("sns"))

    return _publish
