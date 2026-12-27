# Architecture

This is the reference deployment. It is a demo of the detection path, not a security operations platform.

![Reference deployment and local replay: sandbox CloudTrail events reach four EventBridge rules and the Python Lambda, while local replay runs the same engine against fictional samples](diagrams/reference-deployment.png)

[Editable draw.io source](diagrams/reference-deployment.drawio)

CloudTrail writes the management event. EventBridge matches it on the default bus in the region where the event was recorded and invokes the Lambda with the full envelope. The function unwraps `detail`, evaluates the enabled rules, updates the baseline after the rules have read it, and publishes one SNS message per finding.

The Terraform stack creates four rules on the default bus: console sign-in, IAM writes named in the catalog, root IAM API calls, and selected Cognito user pool events. The console rule also selects `CheckMfa`. The Cognito rule also selects a few admin and hosted-UI event names that the current catalog does not evaluate. Those invocations return no finding. The root rule delivered by EventBridge is limited to IAM. The engine will flag a root write on another event source if that record is handed to it.

The Lambda package loads `rules/detections.json`, which is compiled from `rules/detections.yaml`. Local replay reads the YAML directly.

Local replay skips AWS. `scripts/replay.py` reads a fictional log, constructs the same engine with the in-memory store and the fixture IP table, and prints findings.

The fixture table only resolves the RFC 5737 documentation networks used in the samples. A deployed function will not score impossible travel or new country for real addresses until `GEOIP_MMDB_PATH` points at a database you supply and the `geoip2` package is present in the function's layer. The other rules do not need that database.

State is per principal and per failure bucket. A warm container without `STATE_TABLE_NAME` keeps that state in memory only. The Terraform stack sets the table name. Overlapping invocations can under-count a window. EventBridge can deliver a record more than once. The function remembers an event id after a successful publish so a retry of that invocation does not alert again. If the publish fails, the id is not remembered and the retry can alert.

IAM events are recorded in `us-east-1`. Deploy the stack in each region where you expect console sign-in or a Cognito user pool.
