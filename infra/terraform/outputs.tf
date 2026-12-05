output "kubeconfig_path" {
  value = kind_cluster.platform.kubeconfig_path
}

output "endpoints" {
  value = {
    store        = "http://localhost:8080 (through the WAF)"
    prometheus   = "http://localhost:9090"
    alertmanager = "http://localhost:9093"
  }
}
