resource "aws_iam_policy" "p" {
  name = "trap-aws016-neg"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Deny", Action = "*", Resource = "*" }]
  })
}
