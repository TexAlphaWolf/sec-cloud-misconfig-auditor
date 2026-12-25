resource "aws_instance" "i" {
  ami                         = "ami-0123456789abcdef0"
  instance_type               = "t3.micro"
  associate_public_ip_address = false
  user_data = "#!/bin/sh\nexport DB_PASSWORD=$(aws ssm get-parameter --name db --with-decryption)\n"

  root_block_device {
    encrypted = true
  }

  metadata_options {
    http_tokens = "required"
  }
}
