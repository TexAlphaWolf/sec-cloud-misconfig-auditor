resource "aws_security_group" "g" {
  name        = "trap-aws009-neg"
  description = "trap case aws009-neg"

  ingress {
    description = "the rule under test"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["10.20.0.0/16"]
  }
}
