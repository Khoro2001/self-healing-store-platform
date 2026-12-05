# The whole platform as code: a Kubernetes cluster plus monitoring, alerting and autoscaling.
# (Admission policies use Kubernetes' built-in ValidatingAdmissionPolicy, see k8s/policies.)
# Locally and in CI the cluster is kind (Kubernetes in Docker), so the full platform runs for free.

resource "kind_cluster" "platform" {
  name            = var.cluster_name
  wait_for_ready  = true
  kubeconfig_path = pathexpand(var.kubeconfig_path)

  kind_config {
    kind        = "Cluster"
    api_version = "kind.x-k8s.io/v1alpha4"

    node {
      role = "control-plane"
      # Expose the store (through the WAF), Prometheus and Alertmanager on the host
      extra_port_mappings {
        container_port = 30080
        host_port      = 8080
      }
      extra_port_mappings {
        container_port = 30090
        host_port      = 9090
      }
      extra_port_mappings {
        container_port = 30093
        host_port      = 9093
      }
    }
    node { role = "worker" }
    node { role = "worker" }
  }
}

provider "helm" {
  kubernetes {
    config_path = kind_cluster.platform.kubeconfig_path
  }
}

# Prometheus, Alertmanager, kube-state-metrics and node metrics. Alertmanager sends every alert to the autopilot.
resource "helm_release" "monitoring" {
  name             = "monitoring"
  repository       = "https://prometheus-community.github.io/helm-charts"
  chart            = "kube-prometheus-stack"
  version          = var.chart_versions["kube-prometheus-stack"]
  namespace        = "monitoring"
  create_namespace = true
  timeout          = 900
  wait             = true
  values           = [file("${path.module}/values/kube-prometheus-stack.yaml")]
}

# CPU and memory metrics for the HorizontalPodAutoscaler
resource "helm_release" "metrics_server" {
  name       = "metrics-server"
  repository = "https://kubernetes-sigs.github.io/metrics-server/"
  chart      = "metrics-server"
  version    = var.chart_versions["metrics-server"]
  namespace  = "kube-system"
  timeout    = 300
  wait       = true
  values     = [file("${path.module}/values/metrics-server.yaml")]
}
