from urllib.parse import quote

from tests.events import iam_api, iam_user

ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
OPERATOR = iam_user("operator")


def _attach(policy_arn: str, *, event_id: str = "attach", error_code: str | None = None) -> dict:
    return iam_api(
        event_id=event_id,
        event_time="2026-04-02T16:06:00Z",
        event_name="AttachUserPolicy",
        identity=OPERATOR,
        source_ip="192.0.2.40",
        request_parameters={"userName": "anaya", "policyArn": policy_arn},
        error_code=error_code,
    )


def _inline(document: str, *, event_name: str = "PutUserPolicy") -> dict:
    encoded = quote(document, safe="")
    return iam_api(
        event_id="inline",
        event_time="2026-04-02T16:32:00Z",
        event_name=event_name,
        identity=OPERATOR,
        source_ip="192.0.2.40",
        request_parameters={
            "userName": "anaya",
            "policyName": "inline-admin",
            "policyDocument": encoded,
        },
    )


def test_administrator_access_alerts(engine):
    findings = engine.analyze(_attach(ADMIN))
    assert [item.rule_id for item in findings] == ["aws_privilege_escalation_policy"]
    assert findings[0].mitre_technique == "T1098.003"
    assert findings[0].evidence["policyName"] == "AdministratorAccess"


def test_read_only_access_is_quiet(engine):
    findings = engine.analyze(_attach("arn:aws:iam::aws:policy/ReadOnlyAccess"))
    assert findings == []


def test_role_attachment_of_iam_full_access_alerts(engine):
    findings = engine.analyze(
        iam_api(
            event_id="role",
            event_time="2026-04-02T16:06:00Z",
            event_name="AttachRolePolicy",
            identity=OPERATOR,
            source_ip="192.0.2.40",
            request_parameters={
                "roleName": "worker",
                "policyArn": "arn:aws:iam::aws:policy/IAMFullAccess",
            },
        )
    )
    assert [item.rule_id for item in findings] == ["aws_privilege_escalation_policy"]


def test_inline_admin_document_alerts(engine):
    document = (
        '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}'
    )
    findings = engine.analyze(_inline(document))
    assert [item.rule_id for item in findings] == ["aws_privilege_escalation_policy"]


def test_inline_read_and_deny_are_quiet(engine):
    read = (
        '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}'
    )
    deny = '{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}'
    assert engine.analyze(_inline(read)) == []
    assert engine.analyze(_inline(deny)) == []


def test_denied_attachment_is_quiet(engine):
    assert engine.analyze(_attach(ADMIN, event_id="denied", error_code="AccessDenied")) == []


def test_allowlisted_actor_is_quiet(rules_path, geo_path):
    from iam_detect.catalog import load_catalog
    from iam_detect.engine import Engine
    from iam_detect.geo import FixtureGeoResolver
    from iam_detect.state import MemoryStateStore

    catalog = load_catalog(rules_path)
    rules = []
    for rule in catalog.rules:
        if rule.id == "aws_privilege_escalation_policy":
            parameters = {
                **rule.parameters,
                "actor_allowlist": ["arn:aws:iam::123456789012:user/operator"],
            }
            rules.append(type(rule)(**{**rule.__dict__, "parameters": parameters}))
        else:
            rules.append(rule)
    tuned = type(catalog)(
        catalog_version=catalog.catalog_version,
        suppress_principals=catalog.suppress_principals,
        suppress_source_ips=catalog.suppress_source_ips,
        failure_observation=catalog.failure_observation,
        rules=tuple(rules),
    )
    tuned_engine = Engine(tuned, FixtureGeoResolver.from_file(geo_path), MemoryStateStore())
    assert tuned_engine.analyze(_attach(ADMIN)) == []
