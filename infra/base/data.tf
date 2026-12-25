resource "aws_db_subnet_group" "main" {
  name       = "phishing-detector"
  subnet_ids = [for subnet in aws_subnet.private : subnet.id]
}

# The history of the scans, with a copy in the second data center that takes over by itself.
resource "aws_db_instance" "main" {
  identifier                  = "phishing-detector"
  engine                      = "postgres"
  engine_version              = "18"
  instance_class              = "db.t4g.micro"
  allocated_storage           = 20 # GB
  storage_type                = "gp3"
  storage_encrypted           = true
  multi_az                    = true
  db_name                     = "detector"
  username                    = "detector"
  manage_master_user_password = true # RDS creates the password, keeps it in Secrets Manager and replaces it
  db_subnet_group_name        = aws_db_subnet_group.main.name
  vpc_security_group_ids      = [aws_security_group.main["database"].id]
  publicly_accessible         = false
  backup_retention_period     = 1 # day

  # The assignment ends with terraform destroy. A real system would keep both protections.
  deletion_protection = false
  skip_final_snapshot = true
}

# Ephemeral values exist only while Terraform runs, so they are never in the state file.
ephemeral "random_password" "site" {
  length  = 32
  special = false
}

ephemeral "random_password" "api_key" {
  length  = 32
  special = false
}

resource "aws_secretsmanager_secret" "app" {
  name                    = "phishing-detector-login"
  description             = "The password of the site and the key of the Gmail add-on"
  recovery_window_in_days = 0 # really deleted by terraform destroy, so the name can be used again
}

resource "aws_secretsmanager_secret_version" "app" {
  secret_id = aws_secretsmanager_secret.app.id
  secret_string_wo = jsonencode({
    username = "upwind"
    password = ephemeral.random_password.site.result
    api_key  = ephemeral.random_password.api_key.result
  })
  secret_string_wo_version = 1 # raise it to get new values, then restart the servers
}
