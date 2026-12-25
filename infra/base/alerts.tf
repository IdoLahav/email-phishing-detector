resource "aws_sns_topic" "alerts" {
  name = "phishing-detector-alerts"
}

# AWS sends an email with a link that must be clicked once.
resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# Counts the use before credits. With the credits counted, the cost would always look like zero.
resource "aws_budgets_budget" "month" {
  name         = "phishing-detector"
  budget_type  = "COST"
  time_unit    = "MONTHLY"
  limit_amount = "20"
  limit_unit   = "USD"
  cost_types {
    include_credit = false
    include_refund = false
  }
  notification {
    notification_type          = "ACTUAL"
    comparison_operator        = "GREATER_THAN"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    subscriber_email_addresses = [var.alert_email]
  }
}
