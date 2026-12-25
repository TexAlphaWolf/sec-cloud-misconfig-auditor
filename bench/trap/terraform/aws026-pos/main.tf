resource "aws_ecr_repository" "r" {
  name                 = "trap-aws026-pos"
  image_tag_mutability = "IMMUTABLE"

  image_scanning_configuration {
    scan_on_push = false
  }
}
