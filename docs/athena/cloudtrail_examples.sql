-- Example Athena queries for the same CloudTrail fields the detector reads.
--
-- These are review queries, not the real-time path. Point them at the CloudTrail
-- table created from the Athena user guide:
-- https://docs.aws.amazon.com/athena/latest/ug/cloudtrail-logs.html
--
-- In that DDL, requestparameters, responseelements, and additionaleventdata are
-- strings of JSON. useridentity is a struct. Replace cloudtrail_logs with the
-- table name in your account. The predicates below are the ones the reference
-- rules use.

-- Console sign-ins by an IAM user or root without MFA.
-- AWS documents MFAUsed as Yes only for those two identity types.
SELECT
  eventtime,
  useridentity.type AS identity_type,
  useridentity.username,
  sourceipaddress,
  json_extract_scalar(additionaleventdata, '$.MFAUsed') AS mfa_used
FROM cloudtrail_logs
WHERE eventsource = 'signin.amazonaws.com'
  AND eventname = 'ConsoleLogin'
  AND json_extract_scalar(responseelements, '$.ConsoleLogin') = 'Success'
  AND json_extract_scalar(additionaleventdata, '$.MFAUsed') = 'No'
  AND useridentity.type IN ('IAMUser', 'Root')
ORDER BY eventtime DESC;

-- Successful root console sign-in.
SELECT
  eventtime,
  useridentity.arn,
  sourceipaddress,
  json_extract_scalar(additionaleventdata, '$.MFAUsed') AS mfa_used,
  awsregion
FROM cloudtrail_logs
WHERE eventsource = 'signin.amazonaws.com'
  AND eventname = 'ConsoleLogin'
  AND useridentity.type = 'Root'
  AND json_extract_scalar(responseelements, '$.ConsoleLogin') = 'Success'
ORDER BY eventtime DESC;

-- Failed console sign-ins, for a password-spray review.
-- The documented IAM user failure record includes useridentity.username
-- and errorMessage "Failed authentication".
SELECT
  eventtime,
  useridentity.username,
  useridentity.type AS identity_type,
  sourceipaddress,
  errormessage
FROM cloudtrail_logs
WHERE eventsource = 'signin.amazonaws.com'
  AND eventname = 'ConsoleLogin'
  AND json_extract_scalar(responseelements, '$.ConsoleLogin') = 'Failure'
  AND from_iso8601_timestamp(eventtime) > current_timestamp - INTERVAL '1' DAY
ORDER BY sourceipaddress, eventtime;

-- Distinct failing console user names per source address in one day.
SELECT
  sourceipaddress,
  count(*) AS failures,
  count(DISTINCT useridentity.username) AS distinct_user_names
FROM cloudtrail_logs
WHERE eventsource = 'signin.amazonaws.com'
  AND eventname = 'ConsoleLogin'
  AND json_extract_scalar(responseelements, '$.ConsoleLogin') = 'Failure'
  AND from_iso8601_timestamp(eventtime) > current_timestamp - INTERVAL '1' DAY
GROUP BY sourceipaddress
HAVING count(DISTINCT useridentity.username) >= 8
ORDER BY distinct_user_names DESC;

-- Managed policy attachment. The API parameters are userName and policyArn,
-- recorded in CloudTrail as userName and policyArn.
SELECT
  eventtime,
  useridentity.arn AS actor,
  json_extract_scalar(requestparameters, '$.userName') AS target_user,
  json_extract_scalar(requestparameters, '$.roleName') AS target_role,
  json_extract_scalar(requestparameters, '$.policyArn') AS policy_arn,
  errorcode
FROM cloudtrail_logs
WHERE eventsource = 'iam.amazonaws.com'
  AND eventname IN ('AttachUserPolicy', 'AttachRolePolicy', 'AttachGroupPolicy')
  AND (
    json_extract_scalar(requestparameters, '$.policyArn') LIKE '%/AdministratorAccess'
    OR json_extract_scalar(requestparameters, '$.policyArn') LIKE '%/IAMFullAccess'
    OR json_extract_scalar(requestparameters, '$.policyArn') LIKE '%/PowerUserAccess'
  )
ORDER BY eventtime DESC;

-- MFA device removal.
SELECT
  eventtime,
  useridentity.arn AS actor,
  eventname,
  json_extract_scalar(requestparameters, '$.userName') AS target_user,
  json_extract_scalar(requestparameters, '$.serialNumber') AS serial_number
FROM cloudtrail_logs
WHERE eventsource = 'iam.amazonaws.com'
  AND eventname IN ('DeactivateMFADevice', 'DeleteVirtualMFADevice')
ORDER BY eventtime DESC;

-- Access key creation. Do not select a secret from this table.
-- CloudTrail does not log the secret access key. The query projects the key id only.
SELECT
  eventtime,
  useridentity.arn AS actor,
  json_extract_scalar(requestparameters, '$.userName') AS target_user,
  json_extract_scalar(responseelements, '$.accessKey.accessKeyId') AS access_key_id
FROM cloudtrail_logs
WHERE eventsource = 'iam.amazonaws.com'
  AND eventname = 'CreateAccessKey'
  AND errorcode IS NULL
ORDER BY eventtime DESC;

-- Cognito admin password set. Username and password are redacted.
-- permanent and userPoolId are the fields that remain useful.
SELECT
  eventtime,
  useridentity.arn AS actor,
  sourceipaddress,
  json_extract_scalar(requestparameters, '$.userPoolId') AS user_pool_id,
  json_extract_scalar(requestparameters, '$.permanent') AS permanent,
  json_extract_scalar(additionaleventdata, '$.sub') AS user_sub
FROM cloudtrail_logs
WHERE eventsource = 'cognito-idp.amazonaws.com'
  AND eventname = 'AdminSetUserPassword'
  AND json_extract_scalar(requestparameters, '$.permanent') = 'true'
ORDER BY eventtime DESC;

-- Cognito user created with the invitation suppressed.
SELECT
  eventtime,
  useridentity.arn AS actor,
  sourceipaddress,
  json_extract_scalar(requestparameters, '$.userPoolId') AS user_pool_id,
  json_extract_scalar(requestparameters, '$.messageAction') AS message_action,
  json_extract_scalar(additionaleventdata, '$.sub') AS user_sub
FROM cloudtrail_logs
WHERE eventsource = 'cognito-idp.amazonaws.com'
  AND eventname = 'AdminCreateUser'
  AND json_extract_scalar(requestparameters, '$.messageAction') = 'SUPPRESS'
ORDER BY eventtime DESC;

-- Cognito authentication failures. Usernames are redacted, so group by address.
SELECT
  sourceipaddress,
  eventname,
  errorcode,
  count(*) AS failures
FROM cloudtrail_logs
WHERE eventsource = 'cognito-idp.amazonaws.com'
  AND eventname IN ('InitiateAuth', 'AdminInitiateAuth', 'RespondToAuthChallenge')
  AND errorcode IN ('NotAuthorizedException', 'UserNotFoundException')
  AND from_iso8601_timestamp(eventtime) > current_timestamp - INTERVAL '1' DAY
GROUP BY sourceipaddress, eventname, errorcode
HAVING count(*) >= 6
ORDER BY failures DESC;
