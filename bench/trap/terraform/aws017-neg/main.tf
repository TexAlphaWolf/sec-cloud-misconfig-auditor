resource "aws_iam_policy" "p" {
  name = "trap-aws017-neg"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["s3:*"], Resource = ["arn:aws:s3:::trap-logs", "arn:aws:s3:::trap-logs/*"] }]
  })
}
