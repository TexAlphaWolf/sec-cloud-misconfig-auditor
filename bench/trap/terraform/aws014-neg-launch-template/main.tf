resource "aws_launch_template" "t" {
  name     = "trap-aws014-neg-launch-template"
  image_id = "ami-0123456789abcdef0"

  metadata_options {
    http_tokens = "required"
  }

  block_device_mappings {
    device_name = "/dev/xvda"
    ebs {
      encrypted = true
    }
  }
}

resource "aws_instance" "i" {
  associate_public_ip_address = false

  launch_template {
    id      = aws_launch_template.t.id
    version = "$Latest"
  }
}
