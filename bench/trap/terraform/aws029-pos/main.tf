variable "db_password" {
  type      = string
  sensitive = true
}

resource "aws_db_instance" "db" {
  identifier              = "trap-aws029-pos"
  engine                  = "postgres"
  instance_class          = "db.t4g.micro"
  allocated_storage       = 20
  username                = "app"
  password                = "Sup3r-S3cret-Passw0rd"
  publicly_accessible     = false
  storage_encrypted       = true
  backup_retention_period = 7
}
