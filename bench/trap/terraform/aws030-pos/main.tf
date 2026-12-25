resource "aws_opensearch_domain" "d" {
  domain_name    = "trap-aws030-pos"
  engine_version = "OpenSearch_2.17"
}
