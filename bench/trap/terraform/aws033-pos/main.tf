resource "aws_dynamodb_table" "t" {
  name         = "trap-aws033-pos"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"

  attribute {
    name = "id"
    type = "S"
  }
}
