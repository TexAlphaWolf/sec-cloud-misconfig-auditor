resource "aws_rds_cluster" "c" {
  cluster_identifier          = "trap-aws011-neg-aurora"
  engine                      = "aurora-postgresql"
  master_username             = "app"
  manage_master_user_password = true
  storage_encrypted           = true
  backup_retention_period     = 7
}

resource "aws_rds_cluster_instance" "i" {
  identifier          = "trap-aws011-neg-aurora-1"
  cluster_identifier  = aws_rds_cluster.c.id
  engine              = aws_rds_cluster.c.engine
  instance_class      = "db.r6g.large"
  publicly_accessible = false
}
