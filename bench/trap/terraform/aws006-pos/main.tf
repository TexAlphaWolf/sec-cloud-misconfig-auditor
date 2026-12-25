resource "aws_security_group" "g" {
  name        = "trap-aws006-pos"
  description = "trap case aws006-pos"

  ingress {
    description = "the rule under test"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
