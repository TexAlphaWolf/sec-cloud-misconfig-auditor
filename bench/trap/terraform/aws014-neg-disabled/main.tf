resource "aws_instance" "i" {
  ami                         = "ami-0123456789abcdef0"
  instance_type               = "t3.micro"
  associate_public_ip_address = false

  root_block_device {
    encrypted = true
  }

  metadata_options {
    http_endpoint = "disabled"
  }
}
