resource "aws_ecr_repository" "r" {
  name                 = "trap-aws025-pos"
  image_tag_mutability = "MUTABLE"

  image_scanning_configuration {
    scan_on_push = true
  }
}
