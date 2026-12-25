# The only entrance from the internet. It shares the requests between the healthy servers.
resource "aws_lb" "main" {
  name                       = "phishing-detector"
  load_balancer_type         = "application"
  subnets                    = local.base.public_subnet_ids
  security_groups            = [local.base.security_group_ids["balancer"]]
  idle_timeout               = 75 # seconds; the slowest scan is shorter
  drop_invalid_header_fields = true
}

resource "aws_lb_target_group" "servers" {
  name                 = "phishing-detector"
  vpc_id               = local.base.vpc_id
  port                 = 8000
  protocol             = "HTTP"
  deregistration_delay = 60 # lets a running scan finish before a server is removed
  health_check {
    path                = "/health"
    interval            = 10
    timeout             = 5
    healthy_threshold   = 2
    unhealthy_threshold = 3
  }
}

resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.main.arn
  port              = 80
  protocol          = "HTTP"
  default_action {
    type = "redirect"
    redirect {
      port        = "443"
      protocol    = "HTTPS"
      status_code = "HTTP_301"
    }
  }
}

# Answers 404 to everything except our own address.
resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.main.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = local.base.certificate_arn
  default_action {
    type = "fixed-response"
    fixed_response {
      content_type = "text/plain"
      status_code  = "404"
    }
  }
}

resource "aws_lb_listener_rule" "site" {
  listener_arn = aws_lb_listener.https.arn
  action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.servers.arn
  }
  condition {
    host_header { values = [local.base.site_name] }
  }
}

resource "aws_route53_record" "site" {
  zone_id = local.base.zone_id
  name    = local.base.site_name
  type    = "A"
  alias {
    name                   = aws_lb.main.dns_name
    zone_id                = aws_lb.main.zone_id
    evaluate_target_health = false
  }
}
