"""Minimal CloudTrail records shaped like the AWS-documented examples.

Names, account IDs, and access key IDs are documentation placeholders.
Addresses are RFC 5737 documentation networks.
"""

from __future__ import annotations

from typing import Any

ACCOUNT = "123456789012"
USER_AGENT = "Mozilla/5.0 (reference-demo)"
CLI_AGENT = "aws-cli/2.15.0 reference-demo"


def iam_user(name: str, *, with_arn: bool = True) -> dict[str, Any]:
    identity: dict[str, Any] = {
        "type": "IAMUser",
        "principalId": f"AIDAEXAMPLE{name.upper()}",
        "accountId": ACCOUNT,
        "userName": name,
    }
    if with_arn:
        identity["arn"] = f"arn:aws:iam::{ACCOUNT}:user/{name}"
    return identity


def root_identity() -> dict[str, Any]:
    return {
        "type": "Root",
        "principalId": ACCOUNT,
        "arn": f"arn:aws:iam::{ACCOUNT}:root",
        "accountId": ACCOUNT,
        "accessKeyId": "",
    }


def assumed_role_identity() -> dict[str, Any]:
    return {
        "type": "AssumedRole",
        "principalId": "AROAEXAMPLE:JohnDoe",
        "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/DemoReadOnly/JohnDoe",
        "accountId": ACCOUNT,
        "accessKeyId": "ASIAIOSFODNN7EXAMPLE",
        "sessionContext": {
            "sessionIssuer": {
                "type": "Role",
                "principalId": "AROAEXAMPLE",
                "arn": f"arn:aws:iam::{ACCOUNT}:role/DemoReadOnly",
                "accountId": ACCOUNT,
                "userName": "DemoReadOnly",
            },
            "attributes": {
                "creationDate": "2026-04-02T15:10:00Z",
                "mfaAuthenticated": "false",
            },
        },
    }


def console_login(
    *,
    event_id: str,
    event_time: str,
    identity: dict[str, Any],
    source_ip: str,
    result: str,
    mfa: str,
    error_message: str | None = None,
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "eventVersion": "1.08",
        "userIdentity": identity,
        "eventTime": event_time,
        "eventSource": "signin.amazonaws.com",
        "eventName": "ConsoleLogin",
        "awsRegion": "us-east-1",
        "sourceIPAddress": source_ip,
        "userAgent": USER_AGENT,
        "requestParameters": None,
        "responseElements": {"ConsoleLogin": result},
        "additionalEventData": {
            "MobileVersion": "No",
            "MFAUsed": mfa,
        },
        "eventID": event_id,
        "readOnly": False,
        "eventType": "AwsConsoleSignIn",
        "managementEvent": True,
        "recipientAccountId": identity.get("accountId", ACCOUNT),
        "eventCategory": "Management",
        "tlsDetails": {
            "tlsVersion": "TLSv1.3",
            "cipherSuite": "TLS_AES_128_GCM_SHA256",
            "clientProvidedHostHeader": "us-east-1.signin.aws.amazon.com",
        },
    }
    if error_message:
        record["errorMessage"] = error_message
    return record


def iam_api(
    *,
    event_id: str,
    event_time: str,
    event_name: str,
    identity: dict[str, Any],
    source_ip: str,
    request_parameters: dict[str, Any] | None,
    response_elements: dict[str, Any] | None = None,
    error_code: str | None = None,
    read_only: bool = False,
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "eventVersion": "1.08",
        "userIdentity": identity,
        "eventTime": event_time,
        "eventSource": "iam.amazonaws.com",
        "eventName": event_name,
        "awsRegion": "us-east-1",
        "sourceIPAddress": source_ip,
        "userAgent": CLI_AGENT,
        "requestParameters": request_parameters,
        "responseElements": response_elements,
        "eventID": event_id,
        "readOnly": read_only,
        "eventType": "AwsApiCall",
        "managementEvent": True,
        "recipientAccountId": identity["accountId"],
        "eventCategory": "Management",
    }
    if error_code:
        record["errorCode"] = error_code
        record["errorMessage"] = "Reference demo error"
    return record


def cognito_api(
    *,
    event_id: str,
    event_time: str,
    event_name: str,
    identity: dict[str, Any],
    source_ip: str,
    request_parameters: dict[str, Any] | None,
    additional: dict[str, Any] | None = None,
    error_code: str | None = None,
    error_message: str | None = None,
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "eventVersion": "1.08",
        "userIdentity": identity,
        "eventTime": event_time,
        "eventSource": "cognito-idp.amazonaws.com",
        "eventName": event_name,
        "awsRegion": "us-east-1",
        "sourceIPAddress": source_ip,
        "userAgent": CLI_AGENT,
        "requestParameters": request_parameters,
        "responseElements": None,
        "additionalEventData": additional or {},
        "eventID": event_id,
        "readOnly": False,
        "eventType": "AwsApiCall",
        "managementEvent": True,
        "recipientAccountId": identity.get("accountId", ACCOUNT),
        "eventCategory": "Management",
    }
    if error_code:
        record["errorCode"] = error_code
        record["errorMessage"] = error_message or "Reference demo error"
    return record


def eventbridge(detail: dict[str, Any], *, detail_type: str, source: str) -> dict[str, Any]:
    return {
        "version": "0",
        "id": f"eb-{detail['eventID']}",
        "detail-type": detail_type,
        "source": source,
        "account": ACCOUNT,
        "time": detail["eventTime"],
        "region": detail.get("awsRegion", "us-east-1"),
        "resources": [],
        "detail": detail,
    }
