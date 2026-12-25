# Each part accepts connections only from the part before it:
# internet -> balancer -> server -> database and cache.
resource "aws_security_group" "main" {
  for_each    = toset(["balancer", "server", "database", "cache"])
  name        = "phishing-detector-${each.key}"
  description = "Phishing detector: ${each.key}"
  vpc_id      = aws_vpc.main.id
  tags        = { Name = each.key }
}

locals {
  links = {
    "server"   = { from = "balancer", port = 8000 }
    "database" = { from = "server", port = 5432 }
    "cache"    = { from = "server", port = 6379 }
  }
}

resource "aws_vpc_security_group_ingress_rule" "link" {
  for_each                     = local.links
  security_group_id            = aws_security_group.main[each.key].id
  referenced_security_group_id = aws_security_group.main[each.value.from].id
  ip_protocol                  = "tcp"
  from_port                    = each.value.port
  to_port                      = each.value.port
}

resource "aws_vpc_security_group_egress_rule" "link" {
  for_each                     = local.links
  security_group_id            = aws_security_group.main[each.value.from].id
  referenced_security_group_id = aws_security_group.main[each.key].id
  ip_protocol                  = "tcp"
  from_port                    = each.value.port
  to_port                      = each.value.port
}

resource "aws_vpc_security_group_ingress_rule" "internet" {
  for_each          = toset(["80", "443"]) # 80 only redirects to 443
  security_group_id = aws_security_group.main["balancer"].id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = each.key
  to_port           = each.key
}

# For installing, for the AWS services and for the age of domains.
resource "aws_vpc_security_group_egress_rule" "internet" {
  security_group_id = aws_security_group.main["server"].id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}
