locals {
  root  = "${path.module}/../.."
  files = concat(["app.py", "cloud.py", "index.html", "requirements.txt"], tolist(fileset(local.root, "detector/*.py")), tolist(fileset(local.root, "data/*.json")))
}

# Only the files that are named above, so no local database or secret can slip in.
data "archive_file" "app" {
  type        = "zip"
  output_path = "${path.module}/app.zip"
  dynamic "source" {
    for_each = local.files
    content {
      filename = source.value
      content  = file("${local.root}/${source.value}")
    }
  }
}

resource "aws_s3_bucket" "app" {
  bucket_prefix = "phishing-detector-app-"
  force_destroy = true
}

# The name changes with the content, so new code gives the servers a new start script.
resource "aws_s3_object" "app" {
  bucket      = aws_s3_bucket.app.id
  key         = "app-${data.archive_file.app.output_md5}.zip"
  source      = data.archive_file.app.output_path
  source_hash = data.archive_file.app.output_md5
  lifecycle { create_before_destroy = true }
}

resource "aws_cloudwatch_log_group" "logs" {
  for_each          = toset(["access", "app", "install"])
  name              = "/phishing-detector/${each.key}"
  retention_in_days = 7
}

# What the servers may do in AWS, and nothing more.
resource "aws_iam_role" "server" {
  name = "phishing-detector-server"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "ec2.amazonaws.com" } }]
  })
}

resource "aws_iam_role_policy" "server" {
  name = "phishing-detector-server"
  role = aws_iam_role.server.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "s3:GetObject", Resource = "${aws_s3_bucket.app.arn}/*" },
      { Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = [local.base.app_secret_arn, local.base.database_secret_arn] },
      { Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"], Resource = [for group in aws_cloudwatch_log_group.logs : "${group.arn}:*"] },
      { Effect = "Allow", Action = "cloudwatch:PutMetricData", Resource = "*", Condition = { StringEquals = { "cloudwatch:namespace" = "CWAgent" } } },
    ]
  })
}

# Session Manager: a way into a server without SSH, keys or an open port.
resource "aws_iam_role_policy_attachment" "session_manager" {
  role       = aws_iam_role.server.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "server" {
  name = "phishing-detector-server"
  role = aws_iam_role.server.name
}

data "aws_ssm_parameter" "amazon_linux" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

resource "aws_launch_template" "server" {
  name_prefix            = "phishing-detector-"
  image_id               = data.aws_ssm_parameter.amazon_linux.insecure_value
  instance_type          = "t3.small"
  vpc_security_group_ids = [local.base.security_group_ids["server"]]
  user_data = base64encode(templatefile("${path.module}/start.sh.tftpl", {
    app_zip            = "s3://${aws_s3_bucket.app.id}/${aws_s3_object.app.key}"
    site_url           = "https://${aws_lb.main.dns_name}"
    app_secret_id      = local.base.app_secret_arn
    database_secret_id = local.base.database_secret_arn
    database_host      = local.base.database_host
    cache_host         = local.base.cache_host
  }))
  iam_instance_profile { arn = aws_iam_instance_profile.server.arn }
  credit_specification { cpu_credits = "unlimited" } # a new server has no saved credits, and installing is heavy
  monitoring { enabled = true }                      # CPU every minute and not every five
  metadata_options { http_tokens = "required" }      # IMDSv2: a tricked server cannot give away its permissions
  block_device_mappings {
    device_name = "/dev/xvda"
    ebs {
      volume_size = 10 # GB
      volume_type = "gp3"
      encrypted   = true
    }
  }
  tag_specifications {
    resource_type = "instance"
    tags          = { Name = "phishing-detector", Project = "phishing-detector" }
  }
}

# Always two servers, one in each data center. A server that fails is replaced by itself.
resource "aws_autoscaling_group" "servers" {
  name                      = "phishing-detector"
  min_size                  = 2
  max_size                  = 2
  vpc_zone_identifier       = local.base.private_subnet_ids
  target_group_arns         = [aws_lb_target_group.servers.arn]
  health_check_type         = "ELB" # asks /health, and not only whether the machine is on
  health_check_grace_period = 600   # seconds for a new server to install everything
  wait_for_elb_capacity     = 2     # the first terraform apply ends only when both servers answer
  wait_for_capacity_timeout = "15m"
  launch_template {
    id      = aws_launch_template.server.id
    version = aws_launch_template.server.latest_version
  }
  # New code: start new servers first, and remove the old ones only when the new ones answer.
  # This goes on for about 12 minutes after terraform apply ends.
  instance_refresh {
    strategy = "Rolling"
    preferences {
      min_healthy_percentage = 100
      max_healthy_percentage = 200
    }
  }
  # A server installs itself as soon as it starts, so these must be ready before it.
  depends_on = [aws_route.way_out, aws_iam_role_policy.server, aws_iam_role_policy_attachment.session_manager, aws_lb_listener_rule.site]
}
