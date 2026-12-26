# The only way from the internet to the servers. It shares the requests between the healthy servers.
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

# Encrypts the traffic at the free address that AWS gives the load balancer. We sign the certificate ourselves, because
# only the owner of a domain can get a trusted one. So the browser warns that it cannot tell who runs the site.
resource "tls_private_key" "site" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P256"
}

resource "tls_self_signed_cert" "site" {
  private_key_pem       = tls_private_key.site.private_key_pem
  validity_period_hours = 90 * 24
  dns_names             = [aws_lb.main.dns_name]
  is_ca_certificate     = true # we are the signer, and API Gateway wants to see that
  allowed_uses          = ["digital_signature", "server_auth", "cert_signing"]
  subject { common_name = aws_lb.main.dns_name }
}

resource "aws_acm_certificate" "site" {
  private_key      = tls_private_key.site.private_key_pem
  certificate_body = tls_self_signed_cert.site.cert_pem
  lifecycle { create_before_destroy = true }
}

# Answers 404 to everything except our own address.
resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.main.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = aws_acm_certificate.site.arn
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
    host_header { values = [aws_lb.main.dns_name] }
  }
}
