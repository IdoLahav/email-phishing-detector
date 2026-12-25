locals {
  balancer = ["LoadBalancer", aws_lb.main.arn_suffix]
  servers  = ["TargetGroup", aws_lb_target_group.servers.arn_suffix, "LoadBalancer", aws_lb.main.arn_suffix]
  database = ["DBInstanceIdentifier", local.base.database_id]
  cache    = ["CacheClusterId", local.base.cache_id]

  # One row for each question of the assignment. A chart is a title, how to add up its values, and its metrics.
  charts = [
    [
      { title = "1. Are the servers healthy?", stat = "Minimum", metrics = [
        concat(["AWS/ApplicationELB", "HealthyHostCount"], local.servers, [{ label = "healthy", color = "#2ca02c" }]),
        concat(["AWS/ApplicationELB", "UnHealthyHostCount"], local.servers, [{ label = "unhealthy", color = "#d62728", stat = "Maximum" }]),
      ] },
    ],
    [
      { title = "2. CPU of each server, %", stat = "Average", metrics = [[{ expression = "SEARCH('{AWS/EC2,InstanceId} MetricName=\"CPUUtilization\"', 'Average', 60)" }]] },
      { title = "Memory of each server, %", stat = "Average", metrics = [[{ expression = "SEARCH('{CWAgent,InstanceId} MetricName=\"mem_used_percent\"', 'Average', 60)" }]] },
      { title = "Disk of each server, %", stat = "Average", metrics = [[{ expression = "SEARCH('{CWAgent,InstanceId,fstype,path} MetricName=\"disk_used_percent\"', 'Average', 60)" }]] },
    ],
    [
      { title = "3. How many requests reach the servers?", stat = "Sum", metrics = [concat(["AWS/ApplicationELB", "RequestCount"], local.balancer)] },
    ],
    [
      { title = "4. Do they succeed or fail?", stat = "Sum", metrics = [
        concat(["AWS/ApplicationELB", "HTTPCode_Target_2XX_Count"], local.balancer, [{ label = "succeeded", color = "#2ca02c" }]),
        concat(["AWS/ApplicationELB", "HTTPCode_Target_4XX_Count"], local.balancer, [{ label = "refused (4xx)", color = "#ff7f0e" }]),
        concat(["AWS/ApplicationELB", "HTTPCode_Target_5XX_Count"], local.balancer, [{ label = "app failed (5xx)", color = "#d62728" }]),
        concat(["AWS/ApplicationELB", "HTTPCode_ELB_5XX_Count"], local.balancer, [{ label = "no server answered (5xx)", color = "#9467bd" }]),
      ] },
      { title = "Time to answer, seconds", stat = "Average", metrics = [
        concat(["AWS/ApplicationELB", "TargetResponseTime"], local.balancer, [{ label = "average" }]),
        concat(["AWS/ApplicationELB", "TargetResponseTime"], local.balancer, [{ label = "95% are faster than", stat = "p95" }]),
      ] },
    ],
    [
      { title = "Database: CPU %", stat = "Average", metrics = [concat(["AWS/RDS", "CPUUtilization"], local.database)] },
      { title = "Database: connections", stat = "Average", metrics = [concat(["AWS/RDS", "DatabaseConnections"], local.database)] },
      { title = "Database: free space, bytes", stat = "Average", metrics = [concat(["AWS/RDS", "FreeStorageSpace"], local.database)] },
      { title = "Cache: domains found and not found", stat = "Sum", metrics = [
        concat(["AWS/ElastiCache", "CacheHits"], local.cache, [{ label = "found" }]),
        concat(["AWS/ElastiCache", "CacheMisses"], local.cache, [{ label = "not found" }]),
      ] },
    ],
  ]

  logs_page = "https://eu-north-1.console.aws.amazon.com/cloudwatch/home?region=eu-north-1#logsV2:log-groups/log-group/$252Fphishing-detector$252F"
}

resource "aws_cloudwatch_dashboard" "main" {
  dashboard_name = "phishing-detector"
  dashboard_body = jsonencode({
    widgets = concat(
      flatten([
        for row, charts in local.charts : [
          for column, chart in charts : {
            type   = "metric"
            x      = column * 24 / length(charts) # the page is 24 wide
            y      = row * 6
            width  = 24 / length(charts)
            height = 6
            properties = {
              title   = chart.title
              stat    = chart.stat
              metrics = chart.metrics
              region  = "eu-north-1"
              period  = 60
              yAxis   = { left = { min = 0 } }
            }
          }
        ]
      ]),
      [
        {
          type       = "text", x = 0, y = 30, width = 6, height = 6
          properties = { markdown = "### 5. Where are the logs?\n[Requests](${local.logs_page}access)\n\n[App and its errors](${local.logs_page}app)\n\n[Server installation](${local.logs_page}install)" }
        },
        {
          type = "log", x = 6, y = 30, width = 18, height = 6
          properties = {
            title  = "Newest errors of the app"
            region = "eu-north-1"
            view   = "table"
            query  = "SOURCE '${aws_cloudwatch_log_group.logs["app"].name}' | fields @timestamp, @message, @logStream | filter @message like /ERROR|failed|Error/ | sort @timestamp desc | limit 20"
          }
        },
      ],
    )
  })
}

locals {
  alarms = {
    "server-missing" = {
      about     = "Fewer than two healthy servers. A new one should start by itself within 10 minutes."
      namespace = "AWS/ApplicationELB", metric = "HealthyHostCount", stat = "Minimum"
      compare   = "LessThanThreshold", limit = 2, minutes = 2
      of        = { TargetGroup = aws_lb_target_group.servers.arn_suffix, LoadBalancer = aws_lb.main.arn_suffix }
    }
    "app-errors" = {
      about     = "The app failed 5 times or more in 5 minutes. Look in the log group app."
      namespace = "AWS/ApplicationELB", metric = "HTTPCode_Target_5XX_Count", stat = "Sum"
      compare   = "GreaterThanOrEqualToThreshold", limit = 5, minutes = 5
      of        = { LoadBalancer = aws_lb.main.arn_suffix }
    }
    "no-answer" = {
      about     = "The load balancer got no answer from a server 5 times or more in 5 minutes."
      namespace = "AWS/ApplicationELB", metric = "HTTPCode_ELB_5XX_Count", stat = "Sum"
      compare   = "GreaterThanOrEqualToThreshold", limit = 5, minutes = 5
      of        = { LoadBalancer = aws_lb.main.arn_suffix }
    }
    "busy-servers" = {
      about     = "The two servers together used more than 80% of their CPU, on average, for 5 minutes."
      namespace = "AWS/EC2", metric = "CPUUtilization", stat = "Average"
      compare   = "GreaterThanThreshold", limit = 80, minutes = 5
      of        = { AutoScalingGroupName = aws_autoscaling_group.servers.name }
    }
    "database-full" = {
      about     = "The database has less than 2GB of free space."
      namespace = "AWS/RDS", metric = "FreeStorageSpace", stat = "Minimum"
      compare   = "LessThanThreshold", limit = 2000000000, minutes = 5
      of        = { DBInstanceIdentifier = local.base.database_id }
    }
  }
}

# Sends an email when something is wrong, and another when it is fine again.
resource "aws_cloudwatch_metric_alarm" "alarms" {
  for_each            = local.alarms
  alarm_name          = "phishing-detector-${each.key}"
  alarm_description   = each.value.about
  namespace           = each.value.namespace
  metric_name         = each.value.metric
  statistic           = each.value.stat
  dimensions          = each.value.of
  comparison_operator = each.value.compare
  threshold           = each.value.limit
  period              = each.value.minutes * 60
  evaluation_periods  = 1
  treat_missing_data  = each.key == "server-missing" ? "breaching" : "notBreaching" # no errors means no data, but no server also means no data
  alarm_actions       = [local.base.alerts_topic_arn]
  ok_actions          = [local.base.alerts_topic_arn]
  depends_on          = [aws_autoscaling_group.servers] # no alarm while the first servers are being built
}
