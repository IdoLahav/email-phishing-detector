# The entrance with a trusted certificate, for the site and for the Gmail add-on. Only the owner of a domain can get such a
# certificate for the load balancer, and the free address of API Gateway already has one. Every request still goes through
# the load balancer to the servers, and the app still asks for the password or the key.
resource "aws_api_gateway_rest_api" "main" {
  name = "phishing-detector"
  endpoint_configuration { types = ["REGIONAL"] }
  body = jsonencode({
    openapi                                  = "3.0.1"
    info                                     = { title = "phishing-detector", version = "1" }
    "x-amazon-apigateway-binary-media-types" = ["*/*"] # pass everything on without changing its bytes
    paths = {
      "/" = { get = { "x-amazon-apigateway-integration" = merge(local.pass_on, { httpMethod = "GET", uri = "https://${aws_lb.main.dns_name}/" }) } }
      "/{path+}" = {
        "x-amazon-apigateway-any-method" = {
          parameters = [{ name = "path", in = "path", required = true, schema = { type = "string" } }]
          "x-amazon-apigateway-integration" = merge(local.pass_on, {
            httpMethod        = "ANY"
            uri               = "https://${aws_lb.main.dns_name}/{path}"
            requestParameters = { "integration.request.path.path" = "method.request.path.path" }
          })
        }
      }
    }
  })
}

locals {
  pass_on = {
    type                = "http_proxy"
    passthroughBehavior = "when_no_match"
    timeoutInMillis     = 25000 # Google stops the add-on after 30 seconds, so give up before it
    # Accept our own certificate. The traffic is encrypted and the name and dates are checked, but not who signed.
    tlsConfig = { insecureSkipVerification = true }
  }
}

resource "aws_api_gateway_deployment" "main" {
  rest_api_id = aws_api_gateway_rest_api.main.id
  triggers    = { body = aws_api_gateway_rest_api.main.body }
  lifecycle { create_before_destroy = true }
}

resource "aws_api_gateway_stage" "main" {
  rest_api_id   = aws_api_gateway_rest_api.main.id
  deployment_id = aws_api_gateway_deployment.main.id
  stage_name    = "v1"
}

# Enough for a few people at once, and it slows down someone who guesses passwords.
resource "aws_api_gateway_method_settings" "main" {
  rest_api_id = aws_api_gateway_rest_api.main.id
  stage_name  = aws_api_gateway_stage.main.stage_name
  method_path = "*/*"
  settings {
    throttling_rate_limit  = 10 # requests per second
    throttling_burst_limit = 20
  }
}
