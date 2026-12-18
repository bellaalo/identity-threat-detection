# Technique and control mapping

Verified on 2026-12-05 against the public ATT&CK and NIST pages linked below.
This is a reference mapping for the demo rules. It is not a control inheritance
claim and it does not assert that deploying the demo satisfies any baseline.

## MITRE ATT&CK

| Rule | Technique | Name | Why this ID |
| --- | --- | --- | --- |
| `aws_root_console_login`, `aws_root_api_activity`, `aws_console_login_without_mfa`, `aws_impossible_travel`, `aws_new_country` | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | Valid Accounts: Cloud Accounts | Root and IAM users are cloud accounts. Impossible travel and a new country are anomalous use of a valid account. ATT&CK has no impossible-travel technique. |
| `aws_password_spray` | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | Brute Force: Password Spraying | The technique covers one password, or a small set, tried against many accounts, including cloud and SSO sign-in. |
| `aws_repeated_auth_failures` | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Brute Force: Password Guessing | Many attempts against one principal. Sibling of T1110.003, listed on the password-spraying page. |
| `aws_mfa_disabled` | [T1556.006](https://attack.mitre.org/techniques/T1556/006/) | Modify Authentication Process: Multi-Factor Authentication | The technique is disabling or changing MFA so later access does not need it. |
| `aws_privilege_escalation_policy` | [T1098.003](https://attack.mitre.org/techniques/T1098/003/) | Account Manipulation: Additional Cloud Roles | The technique page names `AttachUserPolicy` as the AWS example. |
| `aws_create_access_key` | [T1098.001](https://attack.mitre.org/techniques/T1098/001/) | Account Manipulation: Additional Cloud Credentials | The technique page names `CreateAccessKey`. |
| `aws_cognito_admin_set_user_password` | [T1098](https://attack.mitre.org/techniques/T1098/) | Account Manipulation | No sub-technique names `AdminSetUserPassword`. T1098.001 is the access-key and login-profile case, so the mapping stays on the parent. |
| `aws_cognito_admin_create_user` | [T1136.003](https://attack.mitre.org/techniques/T1136/003/) | Create Account: Cloud Account | Creating a cloud user for persistence. `messageAction=SUPPRESS` is this project's heuristic, not part of the technique text. |

Parent and sub-technique pages checked:

- https://attack.mitre.org/techniques/T1078/004/
- https://attack.mitre.org/techniques/T1110/003/ (page lists T1110.001 Password Guessing)
- https://attack.mitre.org/techniques/T1110/001/
- https://attack.mitre.org/techniques/T1556/006/
- https://attack.mitre.org/techniques/T1098/003/
- https://attack.mitre.org/techniques/T1098/001/
- https://attack.mitre.org/techniques/T1098/
- https://attack.mitre.org/techniques/T1136/003/

Tactic tags in the Sigma rules use the tactic names those technique pages publish: initial access, persistence, privilege escalation, defense evasion, and credential access, depending on the technique.

## NIST SP 800-53 Revision 5

Control text checked against NIST SP 800-53 Rev. 5 (AU-2, AU-3, AU-6 and AU-6(1), AU-7, AU-12) and the SI-4 enhancement titles published with that revision. AU-6(2) is withdrawn and is not used.

| Control | Title used here | How the demo relates |
| --- | --- | --- |
| AU-2 | Event Logging | The optional trail logs management events. The EventBridge rules select console sign-in, IAM changes, and Cognito user pool events. |
| AU-3 | Content of Audit Records | Each finding keeps what happened, when, where (region and source address), the outcome, and the identity fields CloudTrail provided. |
| AU-6 | Audit Record Review, Analysis, and Reporting | The rules are the analysis for the unusual activity named in the catalog. SNS is the report path. |
| AU-6(1) | Automated Process Integration | EventBridge invokes the Lambda without an analyst in the path. |
| AU-7 | Audit Record Reduction and Report Generation | The replay script, the findings, and the Athena queries reduce a CloudTrail file to a review set. |
| AU-12 | Audit Record Generation | Generation is CloudTrail's job. The demo can create a trail. It does not replace AU-12. |
| SI-4 | System Monitoring | The catalog is the monitoring objective: sign-in anomalies, MFA changes, and IAM changes. |
| SI-4(2) | Automated Tools and Mechanisms for Real-time Analysis | The Lambda runs when the matching event is delivered. |
| SI-4(5) | System-generated Alerts | A finding is published to SNS. |
| SI-4(12) | Automated Organization-generated Alerts | The YAML catalog is the organization-defined activity list. Delivery is automated. The demo ships a starter list, not your list. |
| SI-4(13) | Analyze Traffic and Event Patterns | Impossible travel and new country compare an event with the principal's stored sign-in profile. |
| SI-4(16) | Correlate Monitoring Information | Spray and repeated-failure rules correlate several records in a time window. |
| SI-4(20) | Privileged Users | Root console sign-in and root API calls are extra monitoring of that principal. |

SI-4 enhancement titles were checked on 2026-12-05 against the Rev. 5 SI-4 statement, including SI-4(2), SI-4(5), SI-4(12), SI-4(13), SI-4(16), and SI-4(20).
