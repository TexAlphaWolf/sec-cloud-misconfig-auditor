resource "aws_launch_template" "t" {
  name     = "trap-aws031-neg-template"
  image_id = "ami-0123456789abcdef0"

  metadata_options {
    http_tokens = "required"
  }

  network_interfaces {
    associate_public_ip_address = false
  }
}
