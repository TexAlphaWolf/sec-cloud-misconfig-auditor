locals {
  deploy_key_id = "@@AWS_KEY_ID@@"
}

output "key" {
  value = local.deploy_key_id
}
