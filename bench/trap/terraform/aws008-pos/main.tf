resource "aws_security_group" "g" {
  name        = "trap-aws008-pos"
  description = "trap case aws008-pos"

  ingress {
    description = "the rule under test"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
