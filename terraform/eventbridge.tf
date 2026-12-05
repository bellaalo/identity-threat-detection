locals {
  # ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS is required for read-only
  # management events. Several Cognito authentication calls are read-only.
  # Write events, including ConsoleLogin (readOnly false in the AWS examples),
  # also match this state.
  rule_state = "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"

  event_rules = {
    console-signin = {
      description = "Reference demo: AWS console sign-in records from CloudTrail."
      pattern = {
        source = ["aws.signin"]
        # The EventBridge user guide spells this "AWS Console Signin via CloudTrail".
        # The CloudTrail user guide and the AWS Knowledge Center use "Sign In".
        # Matching both keeps the demo aligned with either published string.
        detail-type = [
          "AWS Console Sign In via CloudTrail",
          "AWS Console Signin via CloudTrail",
        ]
        detail = {
          eventSource = ["signin.amazonaws.com"]
          eventName   = ["ConsoleLogin", "CheckMfa"]
        }
      }
    }
    iam-changes = {
      description = "Reference demo: IAM writes associated with the detection catalog."
      pattern = {
        source      = ["aws.iam"]
        detail-type = ["AWS API Call via CloudTrail"]
        detail = {
          eventSource = ["iam.amazonaws.com"]
          eventName = [
            "AttachUserPolicy",
            "AttachRolePolicy",
            "AttachGroupPolicy",
            "PutUserPolicy",
            "PutRolePolicy",
            "PutGroupPolicy",
            "CreatePolicyVersion",
            "DeactivateMFADevice",
            "DeleteVirtualMFADevice",
            "CreateAccessKey",
          ]
        }
      }
    }
    iam-root = {
      description = "Reference demo: any IAM API call made by the root user."
      pattern = {
        source      = ["aws.iam"]
        detail-type = ["AWS API Call via CloudTrail"]
        detail = {
          eventSource = ["iam.amazonaws.com"]
          userIdentity = {
            type = ["Root"]
          }
        }
      }
    }
    cognito-user-pool = {
      description = "Reference demo: Cognito user pool API calls and hosted-UI service events."
      pattern = {
        source = ["aws.cognito-idp"]
        detail-type = [
          "AWS API Call via CloudTrail",
          "AWS Service Event via CloudTrail",
        ]
        detail = {
          eventSource = ["cognito-idp.amazonaws.com"]
          eventName = [
            "AdminCreateUser",
            "AdminSetUserPassword",
            "AdminSetUserMFAPreference",
            "SetUserMFAPreference",
            "AdminDisableUser",
            "AdminEnableUser",
            "AdminDeleteUser",
            "UpdateUserPool",
            "InitiateAuth",
            "AdminInitiateAuth",
            "RespondToAuthChallenge",
            "Login_POST",
            "login_POST",
          ]
        }
      }
    }
  }
}

resource "aws_cloudwatch_event_rule" "identity" {
  for_each = local.event_rules

  name           = "${var.name_prefix}-${each.key}"
  description    = each.value.description
  event_pattern  = jsonencode(each.value.pattern)
  event_bus_name = "default"
  state          = local.rule_state
}

resource "aws_cloudwatch_event_target" "identity" {
  for_each = aws_cloudwatch_event_rule.identity

  rule      = each.value.name
  arn       = aws_lambda_function.detector.arn
  target_id = "detector"
}

resource "aws_lambda_permission" "identity" {
  for_each = aws_cloudwatch_event_rule.identity

  statement_id  = "AllowEventBridge-${each.key}"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.detector.function_name
  principal     = "events.amazonaws.com"
  source_arn    = each.value.arn
}
