# The entrance of the Gmail add-on. Google refuses a certificate that we signed ourselves, and the address of
# API Gateway has a trusted one. Only a scan can pass, and the app still asks for the key.
resource "aws_api_gateway_rest_api" "gmail" {
  name = "phishing-detector-gmail"
  endpoint_configuration { types = ["REGIONAL"] }
  body = jsonencode({
    openapi                                  = "3.0.1"
    info                                     = { title = "phishing-detector-gmail", version = "1" }
    "x-amazon-apigateway-binary-media-types" = ["*/*"] # pass the email on without changing its bytes
    paths = {
      "/api/scan" = {
        post = {
          "x-amazon-apigateway-integration" = {
            type                = "http_proxy"
            httpMethod          = "POST"
            uri                 = "https://${aws_lb.main.dns_name}/api/scan"
            passthroughBehavior = "when_no_match"
            timeoutInMillis     = 25000 # Google stops the add-on after 30 seconds, so give up before it
            # Accept our own certificate. The traffic is encrypted and the name and dates are checked, but not who signed.
            tlsConfig = { insecureSkipVerification = true }
          }
        }
      }
    }
  })
}

resource "aws_api_gateway_deployment" "gmail" {
  rest_api_id = aws_api_gateway_rest_api.gmail.id
  triggers    = { body = aws_api_gateway_rest_api.gmail.body }
  lifecycle { create_before_destroy = true }
}

resource "aws_api_gateway_stage" "gmail" {
  rest_api_id   = aws_api_gateway_rest_api.gmail.id
  deployment_id = aws_api_gateway_deployment.gmail.id
  stage_name    = "v1"
}

# A person clicks a button, so a few requests per second are more than enough.
resource "aws_api_gateway_method_settings" "gmail" {
  rest_api_id = aws_api_gateway_rest_api.gmail.id
  stage_name  = aws_api_gateway_stage.gmail.stage_name
  method_path = "*/*"
  settings {
    throttling_rate_limit  = 2
    throttling_burst_limit = 5
  }
}

output "gmail_url" {
  value = aws_api_gateway_stage.gmail.invoke_url
}
