# Event formats the detector expects

Samples in `samples/` are fictional. Field names were checked against AWS documentation on 2026-12-05. Where AWS does not publish an example for an API, the sample uses the API parameter names and the CloudTrail conventions below, and the file says so by living under `samples/` rather than copying a captured record.

## Console sign-in

Source: [AWS Management Console sign-in events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html).

| Field | Documented value |
| --- | --- |
| `eventSource` | `signin.amazonaws.com` |
| `eventName` | `ConsoleLogin` for a sign-in, `CheckMfa` when the sign-in flow checks MFA |
| `eventType` | `AwsConsoleSignIn` |
| `userIdentity.type` | `IAMUser`, `Root`, or `AssumedRole` for a federated console sign-in |
| `responseElements.ConsoleLogin` | `Success` or `Failure` |
| `additionalEventData.MFAUsed` | `Yes` or `No` |
| `additionalEventData.MFAIdentifier` | Present on the documented MFA success examples |
| `errorMessage` | `Failed authentication` on the documented unsuccessful sign-in |
| `readOnly` | `false` on the documented console examples |
| `sourceIPAddress` | Client address |

The unsuccessful IAM user example includes `userIdentity.userName` and `accountId` and does not include `arn`. The root success example uses `userIdentity.type` `Root` and `arn` `arn:aws:iam::account:root`, with no user name.

AWS states that `MFAUsed` is `Yes` only when an IAM user or the root user used MFA. The federated example is `userIdentity.type` `AssumedRole` with `MFAUsed` `No` and `sessionContext.attributes.mfaAuthenticated` `false`. The missing-MFA rule therefore ignores `AssumedRole`.

Root console sign-in is recorded in `us-east-1`, `us-east-2`, or `us-west-2`. Other console sign-ins are recorded in the region of the endpoint that handled them.

## EventBridge envelope

CloudTrail does not invoke Lambda directly. EventBridge wraps the record.

| Envelope field | Value used by the rules |
| --- | --- |
| `source` | `aws.signin`, `aws.iam`, or `aws.cognito-idp` |
| `detail-type` | See the spelling note below |
| `detail` | The CloudTrail record |

The [EventBridge user guide](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-service-event-cloudtrail.html) currently spells the console detail type `AWS Console Signin via CloudTrail`. The [CloudTrail integrations page](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-aws-service-specific-topics.html) and the AWS Knowledge Center root-login example use `AWS Console Sign In via CloudTrail`. The Terraform rule matches both strings.

API calls use `AWS API Call via CloudTrail`. Cognito hosted UI records use `eventType` `AwsServiceEvent`, which EventBridge delivers as `AWS Service Event via CloudTrail`.

A trail that is logging must exist in the region. Event history alone is not delivered to EventBridge. Read-only management events match a rule only when its state is `ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS`. The demo sets that state on every rule. Documented `ConsoleLogin` records are `readOnly: false`, so they also match a default enabled rule.

## IAM API records

CloudTrail records IAM in `us-east-1` because IAM is a global service. `eventSource` is `iam.amazonaws.com` and `eventType` is `AwsApiCall`. Request parameters use lower camel case of the API names.

| API | Parameters the rules read | Reference |
| --- | --- | --- |
| `AttachUserPolicy`, `AttachRolePolicy`, `AttachGroupPolicy` | `policyArn`, plus `userName`, `roleName`, or `groupName` | [AttachUserPolicy](https://docs.aws.amazon.com/IAM/latest/APIReference/API_AttachUserPolicy.html) |
| `PutUserPolicy`, `PutRolePolicy`, `PutGroupPolicy` | `policyName`, `policyDocument` | IAM API reference for those actions |
| `CreatePolicyVersion` | `policyArn`, `policyDocument` | IAM API reference |
| `DeactivateMFADevice`, `DeleteVirtualMFADevice` | `userName`, `serialNumber` | The documented root `EnableMFADevice` record uses those same parameter names |
| `CreateAccessKey` | request `userName`; response `accessKey.accessKeyId` and `accessKey.status` | [CreateAccessKey](https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateAccessKey.html) |

`policyDocument` is often URL-encoded JSON in the log. The engine accepts that string, a raw JSON string, or an object. The secret access key is not part of the finding. The sample `CreateAccessKey` response omits it.

AWS does not publish a CloudTrail example for `AttachUserPolicy` on the console sign-in page. The sample uses the API parameter names and `eventSource` / `eventName` / `eventType` from the record-contents documentation.

## Cognito user pool records

Sources: [Cognito CloudTrail logging](https://docs.aws.amazon.com/cognito/latest/developerguide/logging-using-cloudtrail.html), [example Cognito events](https://docs.aws.amazon.com/cognito/latest/developerguide/understanding-amazon-cognito-entries.html), and the [EventBridge Cognito pattern](https://docs.aws.amazon.com/eventbridge/latest/ref/events-ref-cognito-idp.html).

| Field | What AWS documents |
| --- | --- |
| `eventSource` | `cognito-idp.amazonaws.com` |
| `eventType` | `AwsApiCall` for user pool APIs, `AwsServiceEvent` for hosted UI and managed login |
| Sensitive fields | Replaced with `HIDDEN_DUE_TO_SECURITY_REASONS` |
| User identity | `UserSub` is recorded and `UserName` is not, for user-specific requests |

The hosted UI examples show `additionalEventData.userPoolId`, `userPoolDomain`, and redacted `username` / `password` arrays. The engine treats `additionalEventData.sub` as the user id when it is present and not redacted.

`AdminSetUserPassword` is detected from `permanent` (the API's `Permanent` parameter) because the username and password are redacted. `AdminCreateUser` is detected from `messageAction` `SUPPRESS`. `UpdateUserPool` is detected from `mfaConfiguration` `OFF`. `AdminSetUserMFAPreference` and `SetUserMFAPreference` are detected only when every supplied factor has `enabled` false.

`InitiateAuth` failures are detected from `errorCode` `NotAuthorizedException` or `UserNotFoundException`. Those are Cognito exception names. The username is not available, so the engine does not call that pattern a confirmed spray.

Cognito user pool records are regional. A stack in `us-east-1` does not see a pool in another region.
