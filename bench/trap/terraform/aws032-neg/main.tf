resource "aws_sns_topic" "t" {
  name              = "trap-aws032-neg"
  kms_master_key_id = "alias/aws/sns"
}
