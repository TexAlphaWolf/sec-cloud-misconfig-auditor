resource "aws_security_group" "g" {
  name        = "trap-aws007-neg"
  description = "trap case aws007-neg"

  ingress {
    description = "the rule under test"
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["192.168.10.0/24"]
  }
}
