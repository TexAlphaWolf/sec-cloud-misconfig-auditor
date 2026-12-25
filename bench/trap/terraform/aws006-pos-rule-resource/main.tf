resource "aws_security_group" "g" {
  name        = "trap-aws006-pos-rule-resource"
  description = "trap case aws006-pos-rule-resource"
}

resource "aws_vpc_security_group_ingress_rule" "ssh" {
  security_group_id = aws_security_group.g.id
  description       = "the rule under test"
  from_port         = 22
  to_port           = 22
  ip_protocol       = "tcp"
  cidr_ipv4         = "0.0.0.0/0"
}
