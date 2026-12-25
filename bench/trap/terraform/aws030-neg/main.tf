resource "aws_opensearch_domain" "d" {
  domain_name    = "trap-aws030-neg"
  engine_version = "OpenSearch_2.17"

  encrypt_at_rest {
    enabled = true
  }
}
