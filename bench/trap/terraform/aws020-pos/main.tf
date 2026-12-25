resource "aws_cloudtrail" "t" {
  name                       = "trap-aws020-pos"
  s3_bucket_name             = "trap-trail-logs"
  is_multi_region_trail      = true
  enable_log_file_validation = false
  kms_key_id                 = "arn:aws:kms:eu-south-1:111122223333:key/0d7f3d5c-1111-2222-3333-444455556666"
}
