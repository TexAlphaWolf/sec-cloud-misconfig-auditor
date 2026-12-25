data "aws_iam_policy_document" "admin" {
  statement {
    effect    = "Allow"
    actions   = ["*"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "p" {
  name   = "trap-aws016-pos-document"
  role   = "trap-role"
  policy = data.aws_iam_policy_document.admin.json
}
