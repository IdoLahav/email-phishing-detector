# Read by infra/app.
output "vpc_id" { value = aws_vpc.main.id }
output "public_subnet_ids" { value = [for subnet in aws_subnet.public : subnet.id] }
output "private_subnet_ids" { value = [for subnet in aws_subnet.private : subnet.id] }
output "private_route_table_id" { value = aws_route_table.private.id }
output "security_group_ids" { value = { for name, group in aws_security_group.main : name => group.id } }
output "database_id" { value = aws_db_instance.main.identifier }
output "database_host" { value = aws_db_instance.main.address }
output "database_secret_arn" { value = aws_db_instance.main.master_user_secret[0].secret_arn }
output "cache_id" { value = tolist(aws_elasticache_replication_group.main.member_clusters)[0] }
output "cache_host" { value = aws_elasticache_replication_group.main.primary_endpoint_address }
output "app_secret_arn" { value = aws_secretsmanager_secret.app.arn }
output "alerts_topic_arn" { value = aws_sns_topic.alerts.arn }
