"""remediator: the platform's autopilot.

Alertmanager sends every firing and resolved alert here. Each alert type is mapped to a
runbook, a small, safe, automatic fix. Every alert becomes an incident record with a
timeline (detected, action taken, resolved), so the time to detect and the time to recover
are measured for every problem.

Safety rules:
* each runbook has a cooldown per target, so a flapping alert cannot trigger a storm of actions;
* the service account may only touch the `shop` namespace (see k8s/base/remediator.yaml);
* DRY_RUN=true records what would be done without doing it.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest

NAMESPACE = os.environ.get("TARGET_NAMESPACE", "shop")
DEPLOYMENT = os.environ.get("TARGET_DEPLOYMENT", "shop-api")
HPA = os.environ.get("TARGET_HPA", "shop-api")
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "")
DRY_RUN = os.environ.get("DRY_RUN", "false").lower() == "true"
COOLDOWN = float(os.environ.get("COOLDOWN_SECONDS", "90"))
MAX_REPLICAS = int(os.environ.get("MAX_REPLICAS", "8"))
LOG = Path(os.environ.get("INCIDENT_LOG", "/var/lib/remediator/incidents.jsonl"))

ACTIONS = Counter("remediator_actions_total", "Runbook actions", ["runbook", "result"])
DETECT_TO_ACT = Histogram("remediator_detect_to_action_seconds", "Alert start to runbook action",
                          buckets=(1, 2, 5, 10, 20, 30, 60, 120, 300))


def now() -> datetime:
    return datetime.now(timezone.utc)


def parse_ts(s: str) -> datetime:
    """Parse Alertmanager's RFC 3339 timestamps, which may carry nanoseconds."""
    m = re.match(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)$", s)
    if not m:
        raise ValueError(f"unrecognised timestamp: {s}")
    base, frac, tz = m.groups()
    tz = "+00:00" if tz == "Z" else tz
    return datetime.fromisoformat(f"{base}.{(frac or '0')[:6].ljust(6, '0')}{tz}")


@dataclass
class Incident:
    id: str
    alert: str
    severity: str
    target: str
    summary: str
    started_at: str
    detected_at: str
    runbook: str
    action: str = ""
    action_result: str = ""
    action_at: str | None = None
    resolved_at: str | None = None
    timeline: list = field(default_factory=list)

    def log(self, event: str) -> None:
        self.timeline.append({"at": now().isoformat(timespec="seconds"), "event": event})


# ---------------------------------------------------------------------------------------
# Kubernetes access, behind a small interface so runbooks can be unit-tested with a fake
# ---------------------------------------------------------------------------------------
class Kube:
    def __init__(self):
        from kubernetes import client, config
        try:
            config.load_incluster_config()
        except config.ConfigException:
            config.load_kube_config()
        self.core, self.apps, self.autoscaling = client.CoreV1Api(), client.AppsV1Api(), client.AutoscalingV2Api()

    def delete_pod(self, pod: str) -> str:
        self.core.delete_namespaced_pod(pod, NAMESPACE, grace_period_seconds=10)
        return f"deleted pod {pod}; the Deployment starts a fresh replica"

    def pod_ip(self, pod: str) -> str:
        return self.core.read_namespaced_pod(pod, NAMESPACE).status.pod_ip

    def rollback(self, deployment: str) -> str:
        """Same effect as `kubectl rollout undo`: restore the previous ReplicaSet's pod template."""
        dep = self.apps.read_namespaced_deployment(deployment, NAMESPACE)
        current = int(dep.metadata.annotations.get("deployment.kubernetes.io/revision", "0"))
        selector = ",".join(f"{k}={v}" for k, v in dep.spec.selector.match_labels.items())
        sets = self.apps.list_namespaced_replica_set(NAMESPACE, label_selector=selector).items
        older = [rs for rs in sets if int(rs.metadata.annotations.get("deployment.kubernetes.io/revision", "0")) < current]
        if not older:
            return "no earlier revision to roll back to"
        prev = max(older, key=lambda rs: int(rs.metadata.annotations["deployment.kubernetes.io/revision"]))
        template = prev.spec.template
        template.metadata.labels.pop("pod-template-hash", None)
        # Replace the whole template. A patch would merge lists such as env by name, so a bad
        # setting added by the faulty release would survive the "rollback".
        dep.spec.template = template
        self.apps.replace_namespaced_deployment(deployment, NAMESPACE, dep)
        rev = prev.metadata.annotations["deployment.kubernetes.io/revision"]
        return f"rolled {deployment} back from revision {current} to the template of revision {rev}"

    def raise_min_replicas(self, hpa: str, step: int = 2) -> str:
        h = self.autoscaling.read_namespaced_horizontal_pod_autoscaler(hpa, NAMESPACE)
        new_min = min(h.spec.min_replicas + step, h.spec.max_replicas, MAX_REPLICAS)
        if new_min == h.spec.min_replicas:
            return f"already at the replica ceiling ({new_min})"
        self.autoscaling.patch_namespaced_horizontal_pod_autoscaler(hpa, NAMESPACE, {"spec": {"min_replicas": new_min}})
        return f"raised {hpa} minimum replicas from {h.spec.min_replicas} to {new_min}"


# ---------------------------------------------------------------------------------------
# Runbooks
# ---------------------------------------------------------------------------------------
def rb_restart_pod(kube, labels):
    return kube.delete_pod(labels["pod"])


def rb_cleanup_disk(kube, labels):
    ip = kube.pod_ip(labels["pod"])
    r = httpx.post(f"http://{ip}:8000/admin/cleanup", headers={"x-admin-token": ADMIN_TOKEN}, timeout=10)
    r.raise_for_status()
    return f"cleared temporary files on {labels['pod']}: {r.json()['freed_bytes'] / 1e6:.1f} MB freed"


def rb_rollback(kube, labels):
    return kube.rollback(DEPLOYMENT)


def rb_scale_out(kube, labels):
    return kube.raise_min_replicas(HPA)


def rb_notify(kube, labels):
    return "no automatic action: blocked at the edge; recorded for the security team"


RUNBOOKS = {
    "ShopMemoryLeak":    ("restart-leaking-pod", rb_restart_pod, "pod"),
    "ShopDiskFilling":   ("clean-temp-files", rb_cleanup_disk, "pod"),
    "ShopHighErrorRate": ("roll-back-release", rb_rollback, None),
    "ShopPodCrashLoop":  ("roll-back-release", rb_rollback, None),
    "ShopHighLatency":   ("scale-out", rb_scale_out, None),
    "ShopAttackSpike":   ("record-attack", rb_notify, None),
}


class Autopilot:
    def __init__(self, kube=None):
        self._kube = kube
        self.incidents: dict[str, Incident] = {}
        self.last_action: dict[str, float] = {}
        self.lock = threading.Lock()

    @property
    def kube(self):
        if self._kube is None:
            self._kube = Kube()
        return self._kube

    def handle(self, alert: dict) -> Incident | None:
        labels = alert.get("labels", {})
        name = labels.get("alertname", "")
        if name not in RUNBOOKS:
            return None
        runbook, fn, target_label = RUNBOOKS[name]
        target = labels.get(target_label, DEPLOYMENT) if target_label else DEPLOYMENT
        key = f"{name}|{target}|{alert.get('startsAt', '')}"
        with self.lock:
            inc = self.incidents.get(key)
            if alert.get("status") == "resolved":
                if inc and not inc.resolved_at:
                    inc.resolved_at = alert.get("endsAt") or now().isoformat()
                    inc.log("alert resolved")
                    self._persist(inc)
                return inc
            if inc:                                   # repeat notification for an open incident
                return inc
            inc = Incident(id=f"INC-{len(self.incidents) + 1:04d}", alert=name, severity=labels.get("severity", "warning"),
                           target=target, summary=alert.get("annotations", {}).get("summary", name),
                           started_at=alert.get("startsAt", now().isoformat()), detected_at=now().isoformat(timespec="seconds"),
                           runbook=runbook)
            inc.log(f"alert received: {inc.summary}")
            self.incidents[key] = inc
            cool_key = f"{runbook}|{target}"
            if time.monotonic() - self.last_action.get(cool_key, -1e9) < COOLDOWN:
                inc.action, inc.action_result = "skipped", "cooldown: the same fix ran moments ago"
                inc.log(inc.action_result)
                ACTIONS.labels(runbook, "cooldown").inc()
            else:
                self.last_action[cool_key] = time.monotonic()
                try:
                    inc.action = "dry run" if DRY_RUN else fn(self.kube, labels)
                    inc.action_result = "success"
                    ACTIONS.labels(runbook, "success").inc()
                except Exception as exc:  # noqa: BLE001 - a failed fix is recorded, never crashes the autopilot
                    inc.action, inc.action_result = f"failed: {exc}", "failed"
                    ACTIONS.labels(runbook, "failed").inc()
                inc.action_at = now().isoformat(timespec="seconds")
                inc.log(f"runbook {runbook}: {inc.action}")
                try:
                    DETECT_TO_ACT.observe(max(0.0, (now() - parse_ts(inc.started_at)).total_seconds()))
                except ValueError:
                    pass
            self._persist(inc)
            return inc

    def _persist(self, inc: Incident) -> None:
        try:
            LOG.parent.mkdir(parents=True, exist_ok=True)
            with LOG.open("a") as f:
                f.write(json.dumps(asdict(inc)) + "\n")
        except OSError:
            pass


autopilot = Autopilot()
app = FastAPI(title="remediator")


@app.post("/alerts")
async def alerts(request: Request):
    payload = await request.json()
    handled = [autopilot.handle(a) for a in payload.get("alerts", [])]
    return {"handled": [i.id for i in handled if i]}


@app.get("/incidents")
def incidents():
    return [asdict(i) for i in autopilot.incidents.values()]


@app.get("/healthz")
def healthz():
    return {"status": "ok", "dry_run": DRY_RUN}


@app.get("/metrics")
def metrics():
    return PlainTextResponse(generate_latest(), media_type=CONTENT_TYPE_LATEST)
