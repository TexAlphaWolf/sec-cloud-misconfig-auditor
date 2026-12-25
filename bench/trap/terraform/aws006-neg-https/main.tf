resource "aws_security_group" "g" {
  name        = "trap-aws006-neg-https"
  description = "trap case aws006-neg-https"

  ingress {
    description = "the rule under test"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
