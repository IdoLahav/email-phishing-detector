# Built ahead of the demo: the network, the database, the cache, the secrets, the domain and the alerts.
terraform {
  required_version = ">= 1.11" # the first version that can write a secret without keeping it in the state
  required_providers {
    aws    = { source = "hashicorp/aws", version = "~> 6.23" }
    random = { source = "hashicorp/random", version = "~> 3.7" }
  }
}

provider "aws" {
  region  = "eu-north-1"
  profile = "phishing-detector"
  default_tags { tags = { Project = "phishing-detector" } }
}

variable "domain" {
  description = "The domain that was bought, for example example.com. The site is at detector.<domain>."
  type        = string
}

variable "alert_email" {
  description = "Receives the alarms and the budget warning."
  type        = string
}
