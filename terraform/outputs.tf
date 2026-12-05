output "detector_function_name" {
  description = "Lambda function that runs the reference detections."
  value       = aws_lambda_function.detector.function_name
}

output "alert_topic_arn" {
  description = "SNS topic that receives demo findings."
  value       = aws_sns_topic.alerts.arn
}

output "state_table_name" {
  description = "DynamoDB table used for the sign-in baseline and failure windows."
  value       = aws_dynamodb_table.state.name
}

output "event_rule_names" {
  description = "EventBridge rules on the default bus."
  value       = [for rule in aws_cloudwatch_event_rule.identity : rule.name]
}

output "cloudtrail_trail_name" {
  description = "Trail name when create_cloudtrail_trail is true."
  value       = try(aws_cloudtrail.identity[0].name, null)
}
