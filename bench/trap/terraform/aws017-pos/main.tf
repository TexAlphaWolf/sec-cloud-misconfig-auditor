resource "aws_iam_policy" "p" {
  name = "trap-aws017-pos"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["s3:*"], Resource = "*" }]
  })
}
