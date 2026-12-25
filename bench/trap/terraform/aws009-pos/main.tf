resource "aws_security_group" "g" {
  name        = "trap-aws009-pos"
  description = "trap case aws009-pos"

  ingress {
    description = "the rule under test"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
