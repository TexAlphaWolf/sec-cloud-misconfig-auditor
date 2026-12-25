resource "aws_ecr_repository" "r" {
  name                 = "trap-aws025-neg"
  image_tag_mutability = "IMMUTABLE"

  image_scanning_configuration {
    scan_on_push = true
  }
}
