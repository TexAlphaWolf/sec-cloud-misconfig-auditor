resource "aws_kms_key" "k" {
  description              = "trap-aws022-neg"
  customer_master_key_spec = "RSA_2048"
  key_usage                = "SIGN_VERIFY"
}
