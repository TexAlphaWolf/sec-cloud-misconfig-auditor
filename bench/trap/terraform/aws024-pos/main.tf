resource "aws_eks_cluster" "c" {
  name     = "trap-aws024-pos"
  role_arn = "arn:aws:iam::111122223333:role/eks"

  vpc_config {
    subnet_ids = ["subnet-0123456789abcdef0", "subnet-0123456789abcdef1"]
    endpoint_public_access = false
    endpoint_private_access = true
  }
}
