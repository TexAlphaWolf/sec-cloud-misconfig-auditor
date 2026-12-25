resource "aws_eks_cluster" "c" {
  name     = "trap-aws024-neg"
  role_arn = "arn:aws:iam::111122223333:role/eks"

  vpc_config {
    subnet_ids = ["subnet-0123456789abcdef0", "subnet-0123456789abcdef1"]
    endpoint_public_access = false
    endpoint_private_access = true
  }

  encryption_config {
    resources = ["secrets"]
    provider {
      key_arn = "arn:aws:kms:eu-south-1:111122223333:key/0d7f3d5c-1111-2222-3333-444455556666"
    }
  }
}
