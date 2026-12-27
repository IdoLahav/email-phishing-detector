# Built during the demo: the way out to the internet, the servers, the load balancer and the monitoring.
terraform {
  required_version = ">= 1.11"
  required_providers {
    aws     = { source = "hashicorp/aws", version = "~> 6.23" }
    archive = { source = "hashicorp/archive", version = "~> 2.7" }
    tls     = { source = "hashicorp/tls", version = "~> 4.0" }
  }
}

provider "aws" {
  region  = "eu-north-1"
  profile = "phishing-detector"
  default_tags { tags = { Project = "phishing-detector" } }
}

data "terraform_remote_state" "base" {
  backend = "local"
  config  = { path = "${path.module}/../base/terraform.tfstate" }
}

locals {
  base = data.terraform_remote_state.base.outputs
}

# The way out for the private servers. It accepts no connection from the internet.
resource "aws_eip" "nat" {
  domain = "vpc"
}

resource "aws_nat_gateway" "main" {
  subnet_id     = local.base.public_subnet_ids[0]
  allocation_id = aws_eip.nat.id
  tags          = { Name = "phishing-detector" }
}

resource "aws_route" "way_out" {
  route_table_id         = local.base.private_route_table_id
  destination_cidr_block = "0.0.0.0/0"
  nat_gateway_id         = aws_nat_gateway.main.id
}

output "site_url" {
  description = "The site, with a trusted certificate. Also the SITE of the Gmail add-on."
  value       = "${aws_api_gateway_stage.main.invoke_url}/"
}

output "balancer_url" {
  description = "The same site directly at the load balancer. The browser warns about our own certificate."
  value       = "https://${aws_lb.main.dns_name}"
}
