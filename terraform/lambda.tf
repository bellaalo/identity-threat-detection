locals {
  lambda_files = merge(
    {
      for file in fileset("${path.module}/../src/iam_detect", "**/*.py") :
      "iam_detect/${file}" => "${path.module}/../src/iam_detect/${file}"
    },
    {
      for file in fileset("${path.module}/../rules", "*.json") :
      "rules/${file}" => "${path.module}/../rules/${file}"
    }
  )
}

data "archive_file" "detector" {
  type        = "zip"
  output_path = "${path.module}/build/detector.zip"

  dynamic "source" {
    for_each = local.lambda_files
    content {
      filename = source.key
      content  = file(source.value)
    }
  }
}

resource "aws_cloudwatch_log_group" "detector" {
  name              = "/aws/lambda/${var.name_prefix}-detector"
  retention_in_days = var.log_retention_days
}

resource "aws_iam_role" "detector" {
  name = "${var.name_prefix}-detector"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "detector" {
  name = "${var.name_prefix}-detector"
  role = aws_iam_role.detector.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "WriteDetectorLogs"
        Effect = "Allow"
        Action = [
          "logs:CreateLogStream",
          "logs:PutLogEvents",
        ]
        Resource = "${aws_cloudwatch_log_group.detector.arn}:*"
      },
      {
        Sid      = "PublishDemoFindings"
        Effect   = "Allow"
        Action   = "sns:Publish"
        Resource = aws_sns_topic.alerts.arn
      },
      {
        Sid    = "ReadWriteDetectionBaseline"
        Effect = "Allow"
        Action = [
          "dynamodb:GetItem",
          "dynamodb:PutItem",
          "dynamodb:Query",
        ]
        Resource = aws_dynamodb_table.state.arn
      },
    ]
  })
}

resource "aws_lambda_function" "detector" {
  function_name    = "${var.name_prefix}-detector"
  role             = aws_iam_role.detector.arn
  runtime          = "python3.12"
  handler          = "iam_detect.handler.handler"
  filename         = data.archive_file.detector.output_path
  source_code_hash = data.archive_file.detector.output_base64sha256
  timeout          = 30
  memory_size      = 256
  description      = "Reference demo. Analyzes CloudTrail sign-in, IAM, and Cognito events. Not a production control."

  environment {
    variables = {
      RULES_PATH       = "/var/task/rules/detections.json"
      GEO_FIXTURE_PATH = "/var/task/rules/sample_geo.json"
      SNS_TOPIC_ARN    = aws_sns_topic.alerts.arn
      STATE_TABLE_NAME = aws_dynamodb_table.state.name
      REFERENCE_DEMO   = "true"
    }
  }

  depends_on = [aws_cloudwatch_log_group.detector]
}

resource "aws_sns_topic" "alerts" {
  name = "${var.name_prefix}-alerts"
}

resource "aws_sns_topic_subscription" "email" {
  count     = var.alert_email == "" ? 0 : 1
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

resource "aws_dynamodb_table" "state" {
  name         = "${var.name_prefix}-state"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "pk"
  range_key    = "sk"

  attribute {
    name = "pk"
    type = "S"
  }

  attribute {
    name = "sk"
    type = "S"
  }

  ttl {
    attribute_name = "expires_at"
    enabled        = true
  }
}
