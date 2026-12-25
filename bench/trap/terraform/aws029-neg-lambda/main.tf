resource "aws_lambda_function" "f" {
  function_name = "trap-aws029-neg-lambda"
  role          = "arn:aws:iam::111122223333:role/lambda"
  handler       = "app.handler"
  runtime       = "python3.13"
  filename      = "app.zip"

  environment {
    variables = {
      LOG_LEVEL        = "info"
      API_TOKEN_SECRET = "arn:aws:secretsmanager:eu-south-1:111122223333:secret:trap-token"
    }
  }
}
