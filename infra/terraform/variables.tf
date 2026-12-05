variable "cluster_name" {
  type    = string
  default = "store-platform"
}

variable "kubeconfig_path" {
  type    = string
  default = "~/.kube/config"
}

# Chart versions are pinned so every build installs exactly the same platform.
variable "chart_versions" {
  type = map(string)
  default = {
    "kube-prometheus-stack" = null
    "kyverno"               = null
    "metrics-server"        = null
  }
}
