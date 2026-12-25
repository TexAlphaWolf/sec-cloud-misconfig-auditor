resource "aws_kms_key" "trail" {
  description         = "trail logs"
  enable_key_rotation = true
}

resource "aws_cloudtrail" "t" {
  name                       = "trap-aws021-neg-reference"
  s3_bucket_name             = "trap-trail-logs"
  is_multi_region_trail      = true
  enable_log_file_validation = true
  kms_key_id                 = aws_kms_key.trail.arn
}
