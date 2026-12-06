# Self-Healing, Self-Defending Store Platform

**A Kubernetes platform for an online store that fixes its own outages and blocks attacks, plus a release gate that proves it on every release by breaking the platform on purpose and attacking it before anything ships.**

The business problem: every minute the shop is down or under attack costs sales and customer trust, and nobody wants to be woken at 2am. This platform detects common failures, fixes them automatically, writes the incident report itself, and refuses unsafe or vulnerable releases.

🔗 **Live evidence dashboard:** https://khoro2001.github.io/self-healing-store-platform/

![Evidence dashboard](docs/images/dashboard_overview.png)

---

## What the release gate proves

On every change, and weekly, GitHub Actions builds the whole platform from code on a fresh Kubernetes cluster. It then runs these scenarios while customer-like traffic flows through the store. A release is published only if every check passes.

| Scenario | What is injected | How the platform responds |
|---|---|---|
| **Process crash** | A store pod's process dies | Kubernetes restarts it; the other replicas keep serving |
| **Memory leak** | One pod leaks 2 MB of memory per second | Prometheus alert → autopilot replaces the pod *before* it is killed for running out of memory |
| **Disk filling up** | A runaway temp file fills 40 MB of a 64 MB volume | Prometheus alert → autopilot clears temporary files through a protected admin endpoint |
| **Bad release** | A new version that fails 30% of requests | Error-rate alert → autopilot rolls back to the previous version |
| **Traffic spike** | A flash sale hammers a CPU-heavy endpoint | Autoscalers add store and firewall replicas within seconds |
| **7 web attacks** | SQL injection (2 kinds), cross-site scripting, path traversal, command injection, a vulnerability scanner, Log4Shell | Blocked at the OWASP firewall, *and* blocked again when sent straight to the app, bypassing the firewall |
| **Password guessing** | 8 rapid logins against one account | Locked out after 5 attempts, across all replicas |
| **False positives** | Normal shopper requests | Must all succeed |
| **4 unsafe deployments** | `:latest` image, no resource limits, no health probes, a privileged container | Refused at admission, before they run |

The gate measures **time to detect**, **time to recover** and **customer availability** for every fault, and publishes them to the [dashboard](https://khoro2001.github.io/self-healing-store-platform/). The raw results are in [`evidence/latest.json`](evidence/latest.json), with the run history in [`evidence/history.jsonl`](evidence/history.jsonl).

### Results from a full gate run (6 December 2026)
18 of 18 checks passed in 6 minutes 38 seconds, with 4,727 customer requests flowing through the store the whole time. Overall availability was **96.5%** while the platform was being broken on purpose. Every run since is on the [dashboard](https://khoro2001.github.io/self-healing-store-platform/).

| Fault | Detected after | Recovered after | Customer availability |
|---|---|---|---|
| Process crash | 1.2 s | 4.0 s | 100% (requests that hit the crashed pod were retried on a healthy one) |
| Memory leak | 61 s | 73 s | 100% (the pod was replaced before it crashed) |
| Disk filling up | 18 s | 24 s | 100% |
| Bad release | 39 s | 75 s (rolled back) | 81.5% (166 failed requests before the rollback) |
| Traffic spike | 23 s | — | 100%; store scaled from 3 to 8 replicas |

All 7 attacks were blocked at the firewall and again at the app, password guessing was cut off after 5 attempts, every normal shopper request succeeded, and all 4 unsafe deployments were refused.

The signed images are published to GitHub Container Registry with a keyless cosign signature and an SPDX bill of materials attached, so anyone can verify exactly what was built and from which commit.

### What the gate caught while this platform was being built
The gate earned its place before the first release:

1. **The vulnerability scan blocked the first build.** The pinned web framework pulled in Starlette 0.41.3, which has three known high-severity flaws, and the base image had unpatched OpenSSL and zstd. Both were fixed by upgrading and applying OS security patches in the image build.
2. **The automatic rollback didn't really roll back.** The autopilot patched the deployment's pod template, but Kubernetes merges environment-variable lists by name, so the faulty setting survived. The rollback now replaces the whole template.
3. **Password guessing wasn't stopped.** Each of the 3 replicas counted attempts in its own memory, so an attacker's guesses were spread across pods and no pod reached the limit. The counter now lives in Redis, shared by all replicas, keyed by both client address and target account. It ignores spoofable `X-Forwarded-For` entries.
4. **The policy engine changed underneath us.** Kyverno 1.20 stopped accepting its legacy policy type, so the admission rules were moved to Kubernetes' built-in **ValidatingAdmissionPolicy** (CEL), leaving one less component to run and upgrade.
5. **A crash still cost customers.** Kubernetes restarted a crashed pod within seconds, but the requests already heading to it failed, and in one weekly run availability during the crash dipped to 95.7%, under the 97% target. The firewall now sends traffic to the store through an upstream that retries a failed connection on a healthy replica. An order that already reached the store is never repeated. Availability during a crash went to 100%.

---

## Architecture

```
                         ┌───────────────────────────── kind cluster (built by Terraform) ─────────────────────────────┐
 customers / attackers   │                                                                                               │
 ───────────────────────►│  WAF (OWASP ModSecurity CRS, autoscaled) ──► shop-api (3-8 replicas, HPA) ──► Redis           │
                         │        blocks attacks at the edge              blocks attacks in-app,         shared rate     │
                         │                                                 exposes metrics               limits          │
                         │                                   │                                                           │
                         │                             Prometheus (5 s scrape) ──► alert rules ──► Alertmanager          │
                         │                                                                               │               │
                         │                     Kubernetes API ◄── runbook action ◄── remediator (autopilot) ◄┘               │
                         │                     (restart pod, roll back,         writes incident reports,                 │
                         │                      raise replicas, clean disk)     least-privilege RBAC                     │
                         │                                                                                               │
                         │  Admission: ValidatingAdmissionPolicy (CEL) + Pod Security "restricted"                       │
                         └───────────────────────────────────────────────────────────────────────────────────────────────┘
```

### The autopilot (`remediator/`)
Alertmanager sends every alert to the autopilot, which maps it to a runbook:

| Alert (Prometheus rule) | Runbook | Action |
|---|---|---|
| `ShopMemoryLeak`: memory above 60% of the limit for 10 s | restart-leaking-pod | Delete the pod gracefully; the Deployment replaces it |
| `ShopDiskFilling`: data volume over 50% for 10 s | clean-temp-files | Call the pod's token-protected cleanup endpoint |
| `ShopHighErrorRate`: over 5% of requests failing for 15 s | roll-back-release | Restore the previous ReplicaSet's pod template |
| `ShopPodCrashLoop`: more than 2 restarts in 2 minutes | roll-back-release | As above |
| `ShopHighLatency`: p95 latency over 500 ms for 15 s | scale-out | Raise the autoscaler's minimum replicas |
| `ShopAttackSpike`: attacks reaching the app | record-attack | Record it for the security team; no automatic action |

Safety rules:
- **Cooldowns:** each runbook waits 90 seconds per target, so a flapping alert can't trigger a storm of actions.
- **Duplicates ignored:** a repeat notification for an open incident doesn't repeat the fix.
- **Failures recorded:** a failed fix is logged, never crashes the autopilot.
- **Dry-run mode** records what it would do without doing it.
- **Least privilege:** its service account can only get or delete pods, update deployments and patch autoscalers, and only in the `shop` namespace.

Every alert becomes an **incident record** with a timeline (received, action taken, resolved), served at `/incidents` and published by the gate.

---

## Security in depth

| Layer | Control |
|---|---|
| Supply chain | Trivy scans images and blocks fixable critical or high vulnerabilities. Syft produces an SPDX SBOM. Released images are signed with **cosign (keyless, Sigstore)** and the SBOM is attached as a signed attestation. |
| Infrastructure code | Trivy misconfiguration scan; `terraform validate`; kubeconform schema validation |
| Admission | ValidatingAdmissionPolicy (CEL): resource limits, a fixed image tag and health probes are required. Pod Security Standard **restricted** on the namespace: no root, no privilege escalation, all capabilities dropped, a seccomp profile. |
| Edge | OWASP ModSecurity Core Rule Set in blocking mode |
| Application | Attack-signature detection (second layer), input validation, parameterised SQL, shared login rate limits, hidden fault-injection endpoints (test environment only, token-protected), read-only root filesystem, non-root user |
| Secrets | Tokens generated at deploy time with `openssl rand` and stored as Kubernetes Secrets, never in Git |

---

## Tech stack

| Area | Tools |
|---|---|
| Infrastructure as code | Terraform (kind and Helm providers) |
| Kubernetes | kind (multi-node), Deployments, HPA, PodDisruptionBudgets, RBAC, ValidatingAdmissionPolicy (CEL), Pod Security Standards |
| Observability | Prometheus and Alertmanager (kube-prometheus-stack), kube-state-metrics, metrics-server, ServiceMonitors, PrometheusRules |
| Security | OWASP ModSecurity Core Rule Set (WAF), Trivy, Syft (SBOM), cosign / Sigstore keyless signing |
| Services | Python 3.12, FastAPI, Uvicorn, prometheus-client, Redis |
| Autopilot | Python, Kubernetes Python client, httpx |
| Testing | pytest (unit), plus a release gate that injects faults and attacks into a live cluster |
| CI/CD | GitHub Actions: checks → build and scan → release gate → sign and publish to GitHub Container Registry |
| Dashboard | HTML, CSS and JavaScript with Chart.js, hosted on GitHub Pages |

---

## Folder structure

```
self-healing-store-platform/
├── app/                      # shop-api: the store service (FastAPI)
│   ├── main.py               #   catalogue, orders, login, metrics, probes, fault injection (test only)
│   ├── security.py           #   attack detection and shared login rate limiting
│   └── Dockerfile            #   non-root, patched, read-only image
├── remediator/               # the autopilot
│   ├── autopilot.py          #   alert → runbook → action → incident record
│   └── Dockerfile
├── k8s/
│   ├── base/                 # namespace, store, WAF, Redis, autopilot + RBAC, alert rules (kustomize)
│   ├── policies/             # ValidatingAdmissionPolicies (CEL)
│   └── scenarios/            # unsafe workloads the gate tries to deploy
├── infra/terraform/          # kind cluster + monitoring and metrics via Helm
├── gate/run_gate.py          # the release gate: traffic, faults, attacks, policy checks, evidence
├── tests/                    # unit tests for the store and the autopilot
├── evidence/                 # results of each gate run (published by CI)
├── docs/index.html           # evidence dashboard (GitHub Pages)
└── .github/workflows/platform.yml
```

---

## Skills demonstrated

- **Infrastructure as code:** a reproducible cluster plus a monitoring stack from Terraform
- **Kubernetes operations:** probes, autoscaling, disruption budgets, rolling updates, RBAC, admission control
- **Observability and incident response:** metrics design, alert rules, Alertmanager routing, automated runbooks, incident timelines, detection and recovery measured on every run
- **DevSecOps:** a WAF, defence in depth, vulnerability scanning, SBOMs, keyless image signing, policy as code
- **Chaos engineering:** deliberate fault injection with measured recovery, gating releases
- **CI/CD design:** staged pipeline; only releases that survived the gate are published

## Licence

MIT. See [LICENSE](LICENSE). The store is a demo service; the fault-injection endpoints exist only in the test environment and are switched off unless `CHAOS_ENABLED=true` is set and a token is supplied.
