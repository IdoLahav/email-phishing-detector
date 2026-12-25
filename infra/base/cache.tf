resource "aws_elasticache_subnet_group" "main" {
  name       = "phishing-detector"
  subnet_ids = [for subnet in aws_subnet.private : subnet.id]
}

# Built here because it takes 11 minutes, too long for a demo.
# Remembers the age of domains for all the servers. One node is enough: losing it only makes a scan slower.
resource "aws_elasticache_replication_group" "main" {
  replication_group_id       = "phishing-detector"
  description                = "The registration dates of domains"
  engine                     = "valkey"
  node_type                  = "cache.t4g.micro"
  num_cache_clusters         = 1
  automatic_failover_enabled = false
  transit_encryption_enabled = true
  at_rest_encryption_enabled = true
  subnet_group_name          = aws_elasticache_subnet_group.main.name
  security_group_ids         = [aws_security_group.main["cache"].id]
}
