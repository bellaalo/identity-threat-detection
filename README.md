# Identity threat detection for AWS sign-in and Cognito

**This is a reference project and a demo.** It shows how an IAM engineer can turn CloudTrail console sign-in, IAM, and Cognito user pool events into a small set of detections. It is not a production detective control, it is not tuned to an environment, and the logs under `samples/` are fictional.

The detector is a Python Lambda. EventBridge rules select the events. Thresholds and the rule list live in YAML, and the same behaviors are written as Sigma rules where Sigma can express them. A local replay script runs the fictional scenario without an AWS account.

## What it flags

| Rule | Signal |
| --- | --- |
| `aws_root_console_login` | Root user completed a console sign-in |
| `aws_root_api_activity` | Root called a non-read-only IAM API. The engine also flags other sources if those events are delivered |
| `aws_console_login_without_mfa` | IAM user or root signed in with `MFAUsed` `No` |
| `aws_mfa_disabled` | MFA device removed, user pool MFA set to `OFF`, or every supplied Cognito factor disabled |
| `aws_impossible_travel` | Successive console sign-ins are too far apart for the elapsed time |
| `aws_new_country` | Console sign-in from a country that principal has not used before |
| `aws_password_spray` | Many distinct principals failed from one source address |
| `aws_repeated_auth_failures` | Many failures for one principal, or many redacted Cognito failures from one address |
| `aws_privilege_escalation_policy` | Risky managed policy attached, or an inline policy allows `*` or `iam:*` on `*` |
| `aws_create_access_key` | `CreateAccessKey` succeeded |
| `aws_cognito_admin_set_user_password` | `AdminSetUserPassword` with `permanent` true |
| `aws_cognito_admin_create_user` | `AdminCreateUser` with `messageAction` `SUPPRESS` |

Technique IDs were checked against MITRE ATT&CK on 2026-12-05. Control IDs were checked against NIST SP 800-53 Rev. 5. The tables, the gaps, and the page URLs are in [docs/mappings.md](docs/mappings.md).

## Architecture

![Identity threat detection reference path: console sign-in, IAM, and Cognito events flow through CloudTrail to EventBridge and a Python Lambda, with a DynamoDB baseline, SNS findings, and an S3-to-Athena review path](docs/diagrams/detection-architecture.png)

[Editable draw.io source](docs/diagrams/detection-architecture.drawio)

The Lambda package reads the compiled JSON catalog. Edit `rules/detections.yaml`, then run `python scripts/compile_rules.py`. Field-level notes, including the EventBridge `detail-type` spelling difference between the EventBridge user guide (`Signin`) and the CloudTrail user guide (`Sign In`), are in [docs/event-formats.md](docs/event-formats.md). The rules match both strings. Operational limits are in [docs/architecture.md](docs/architecture.md).

## Layout

| Path | Contents |
| --- | --- |
| `rules/detections.yaml` | Enabled rules, severities, thresholds, ATT&CK and NIST tags |
| `rules/sample_geo.yaml` | Fictional locations for the documentation IP networks in the samples |
| `sigma/` | Sigma detection and correlation rules |
| `src/iam_detect/` | Normalizer, rule evaluators, Lambda handler |
| `terraform/` | EventBridge rules, Lambda, SNS, DynamoDB, optional trail |
| `samples/` | Fictional CloudTrail file, JSONL, and one EventBridge envelope |
| `scripts/replay.py` | Runs those files through the engine |
| `docs/athena/` | Review queries for the same fields |
| `tests/` | One test module per rule, plus catalog, handler, and replay checks |

## Run the demo locally

Python 3.11 or newer.

```bash
pip install -r requirements-dev.txt
python scripts/replay.py samples/cloudtrail/identity_scenario.json \
  --expect samples/replay/expected_rules.txt --strict
pytest
```

The scenario uses account `123456789012`, the example key id `AKIAIOSFODNN7EXAMPLE`, and the RFC 5737 documentation networks `192.0.2.0/24`, `198.51.100.0/24`, and `203.0.113.0/24`. Those addresses are not a GeoIP result. The fixture in `rules/sample_geo.yaml` assigns them cities so the travel rules are deterministic. Replay prints one JSON finding per match. Every finding has `"referenceDemo": true`.

Regenerate the JSON catalog after editing the YAML. The Lambda package reads JSON so the function does not need PyYAML:

```bash
python scripts/compile_rules.py
python scripts/write_scenario.py
```

## Sigma

Single-event rules in `sigma/` select the same CloudTrail fields as the engine. Password spray and repeated console failures use Sigma correlation rules (`value_count` and `event_count`) over the console-failure building block.

Two correlations are deliberately not pretending to be one Sigma selection:

- Impossible travel and new country need a baseline and a distance. The Sigma files select successful `ConsoleLogin` events and are level `informational`. Do not page on that selection. The engine implements the correlation.
- Cognito usernames are redacted, so the Sigma spray rule counts `userIdentity.userName` on console failures only. The engine's Cognito path is a per-address failure volume, and the finding says the username was redacted.

## Deploy the demo stack

Do this in a sandbox account. `terraform/` creates a Lambda, an SNS topic, a DynamoDB table, and four EventBridge rules. It does **not** create a CloudTrail trail unless you set `create_cloudtrail_trail = true`. EventBridge only receives CloudTrail events when some trail in that region is logging. Event history is not enough.

```bash
cd terraform
terraform init
terraform apply -var alert_email=you@example.com
```

IAM is global and its events are recorded in `us-east-1`, which is the default region. Console sign-in can be recorded in another region, and a Cognito user pool is regional. Deploy the stack in each region you need to watch.

Leave `GEOIP_MMDB_PATH` unset unless you add a Lambda layer that contains a GeoIP database and the `geoip2` package. Without it, impossible travel and new country stay quiet for real addresses. Root, MFA, IAM policy, access key, and Cognito admin rules still run.

Applying the stack creates billable resources. The first management-event trail in an account is the one AWS currently includes at no additional CloudTrail charge. A second trail is not free. The default leaves trail creation off so a copy into an account that already logs does not add one. SNS email subscriptions stay pending until the recipient confirms.

## Athena

[docs/athena/cloudtrail_examples.sql](docs/athena/cloudtrail_examples.sql) has review queries for the same fields: console MFA, root sign-in, failed sign-ins by address, risky policy attachment, MFA removal, access key ids, and the Cognito admin calls. They expect the CloudTrail table from the [Athena user guide](https://docs.aws.amazon.com/athena/latest/ug/cloudtrail-logs.html), where `responseelements` and `additionaleventdata` are JSON strings.

## Limits worth knowing before you reuse this

- Heuristics, not determinations. A VPN, a corporate NAT, or a mobile network moves the source address without anyone traveling. The default speed threshold is 1000 km/h and the minimum distance is 500 km, both set in the YAML.
- The first country seen for a principal is a baseline, not an alert.
- Federated console sign-in records `MFAUsed` as `No` even when the identity provider required MFA. That case is not an alert.
- Cognito redacts usernames and passwords. Admin findings use `userPoolId`, `permanent`, `messageAction`, and `additionalEventData.sub`.
- Failed IAM changes are ignored unless the rule sets `include_errors`. A denied `AttachUserPolicy` is still interesting. Turn the flag on if you want it.
- The in-memory store used by replay does not survive the process. DynamoDB does, and concurrent invocations can still under-count a window.
- A retried Lambda invocation alerts again only when the previous publish failed. Baseline updates are not rolled back.
- There is no allowlist of break-glass principals except `actor_allowlist` on the policy rule, and the catalog-level `suppress` lists. Fill those in before anyone pages on this.

## License

[MIT](LICENSE).
