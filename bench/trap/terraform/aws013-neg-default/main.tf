resource "aws_ebs_encryption_by_default" "on" {
  enabled = true
}

resource "aws_ebs_volume" "v" {
  availability_zone = "eu-south-1a"
  size              = 20
}
