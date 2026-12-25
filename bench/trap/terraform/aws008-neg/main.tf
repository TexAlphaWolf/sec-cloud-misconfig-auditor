resource "aws_security_group" "g" {
  name        = "trap-aws008-neg"
  description = "trap case aws008-neg"

  ingress {
    description = "the rule under test"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["10.20.0.0/16"]
  }
}
