resource "aws_security_group" "g" {
  name        = "trap-aws007-pos"
  description = "trap case aws007-pos"

  ingress {
    description = "the rule under test"
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
