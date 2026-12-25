resource "aws_ebs_volume" "v" {
  availability_zone = "eu-south-1a"
  size              = 20
  encrypted         = true
}
