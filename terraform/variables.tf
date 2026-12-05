variable "aws_region" {
  type        = string
  description = "Region for the rules, function, and state table. IAM events are recorded in us-east-1. Console sign-in and Cognito events are recorded in the region of the sign-in endpoint or user pool, so a sandbox that uses other regions needs this stack deployed there too."
  default     = "us-east-1"
}

variable "name_prefix" {
  type        = string
  description = "Prefix for demo resource names. Keep the demo marker so these resources are obvious in an account."
  default     = "iam-threat-detect-demo"
}

variable "alert_email" {
  type        = string
  description = "Optional address subscribed to the demo SNS topic. Leave empty to create the topic without a subscription. AWS still asks the recipient to confirm."
  default     = ""
}

variable "create_cloudtrail_trail" {
  type        = bool
  description = "Create a multi-region management trail and S3 bucket. Leave false when the account already logs management events. EventBridge receives CloudTrail events only from a trail that is logging, not from Event history alone."
  default     = false
}

variable "log_retention_days" {
  type        = number
  description = "Retention for the detector Lambda log group."
  default     = 30
}
