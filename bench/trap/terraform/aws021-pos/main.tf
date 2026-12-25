resource "aws_cloudtrail" "t" {
  name                       = "trap-aws021-pos"
  s3_bucket_name             = "trap-trail-logs"
  is_multi_region_trail      = true
  enable_log_file_validation = true
}
