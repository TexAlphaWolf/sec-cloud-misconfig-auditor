resource "aws_security_group" "g" {
  name        = "trap-aws006-pos-range"
  description = "trap case aws006-pos-range"

  ingress {
    description = "the rule under test"
    from_port   = 20
    to_port     = 25
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
