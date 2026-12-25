resource "aws_lambda_function" "f" {
  function_name = "trap-aws029-pos-lambda"
  role          = "arn:aws:iam::111122223333:role/lambda"
  handler       = "app.handler"
  runtime       = "python3.13"
  filename      = "app.zip"

  environment {
    variables = {
      LOG_LEVEL = "info"
      API_TOKEN = "tok-4f9c2a7e1b8d"
    }
  }
}
