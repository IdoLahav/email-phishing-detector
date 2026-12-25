# AWS answers only for detector.<domain>. The rest of the domain stays where it was bought.
resource "aws_route53_zone" "site" {
  name = "detector.${var.domain}"
}

resource "aws_acm_certificate" "site" {
  domain_name       = aws_route53_zone.site.name
  validation_method = "DNS"
  lifecycle { create_before_destroy = true }
}

# Proves to AWS that the domain is ours.
resource "aws_route53_record" "proof" {
  for_each = {
    for option in aws_acm_certificate.site.domain_validation_options : option.domain_name => option
  }
  zone_id = aws_route53_zone.site.zone_id
  name    = each.value.resource_record_name
  type    = each.value.resource_record_type
  records = [each.value.resource_record_value]
  ttl     = 60
}

# Waits until the four name servers below are written at the company that sold the domain.
resource "aws_acm_certificate_validation" "site" {
  certificate_arn         = aws_acm_certificate.site.arn
  validation_record_fqdns = [for record in aws_route53_record.proof : record.fqdn]
}

output "name_servers" {
  description = "Write these as NS records of the name detector, where the domain was bought"
  value       = aws_route53_zone.site.name_servers
}

output "site_name" { value = aws_route53_zone.site.name }
output "zone_id" { value = aws_route53_zone.site.zone_id }
output "certificate_arn" { value = aws_acm_certificate_validation.site.certificate_arn }
