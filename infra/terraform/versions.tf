terraform {
  required_version = ">= 1.6"
  required_providers {
    kind = { source = "tehcyx/kind", version = "~> 0.9" }
    helm = { source = "hashicorp/helm", version = "~> 2.17" }
  }
}
