resource "aws_security_group" "g" {
  name        = "trap-aws006-pos-ipv6"
  description = "trap case aws006-pos-ipv6"

  ingress {
    description = "the rule under test"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["::/0"]
  }
}
