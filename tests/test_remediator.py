"""Unit tests for the autopilot's decision logic, using a fake Kubernetes API."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "remediator"))
import autopilot as rem  # noqa: E402


class FakeKube:
    def __init__(self):
        self.calls = []

    def delete_pod(self, pod):
        self.calls.append(("delete", pod))
        return f"deleted {pod}"

    def rollback(self, dep):
        self.calls.append(("rollback", dep))
        return "rolled back"

    def raise_min_replicas(self, hpa):
        self.calls.append(("scale", hpa))
        return "scaled"


def alert(name, status="firing", pod="shop-api-abc", starts="2026-12-05T18:00:00.123456789Z"):
    return {"status": status, "labels": {"alertname": name, "pod": pod, "severity": "critical"},
            "annotations": {"summary": name}, "startsAt": starts, "endsAt": "2026-12-05T18:02:00Z"}


@pytest.fixture
def pilot(tmp_path, monkeypatch):
    monkeypatch.setattr(rem, "LOG", tmp_path / "incidents.jsonl")
    return rem.Autopilot(kube=FakeKube())


def test_memory_leak_restarts_the_leaking_pod(pilot):
    inc = pilot.handle(alert("ShopMemoryLeak", pod="shop-api-1"))
    assert pilot.kube.calls == [("delete", "shop-api-1")]
    assert inc.action_result == "success" and inc.runbook == "restart-leaking-pod"


def test_bad_release_is_rolled_back(pilot):
    pilot.handle(alert("ShopHighErrorRate"))
    assert pilot.kube.calls == [("rollback", "shop-api")]


def test_repeat_notifications_do_not_repeat_the_fix(pilot):
    a = alert("ShopHighLatency")
    pilot.handle(a)
    pilot.handle(a)
    assert pilot.kube.calls == [("scale", "shop-api")]


def test_cooldown_blocks_action_storms(pilot):
    pilot.handle(alert("ShopHighLatency", starts="2026-12-05T18:00:00Z"))
    inc = pilot.handle(alert("ShopHighLatency", starts="2026-12-05T18:00:30Z"))     # a new alert 30 s later
    assert len(pilot.kube.calls) == 1 and inc.action == "skipped"


def test_resolution_closes_the_incident(pilot):
    pilot.handle(alert("ShopMemoryLeak"))
    inc = pilot.handle(alert("ShopMemoryLeak", status="resolved"))
    assert inc.resolved_at == "2026-12-05T18:02:00Z"
    assert [e["event"] for e in inc.timeline][-1] == "alert resolved"


def test_failed_fix_is_recorded_not_raised(pilot):
    def boom(*_):
        raise RuntimeError("API unavailable")
    pilot.kube.delete_pod = boom
    inc = pilot.handle(alert("ShopMemoryLeak"))
    assert inc.action_result == "failed" and "API unavailable" in inc.action


def test_unknown_alerts_are_ignored(pilot):
    assert pilot.handle(alert("Watchdog")) is None and pilot.kube.calls == []


def test_alertmanager_timestamps_with_nanoseconds_parse():
    assert rem.parse_ts("2026-12-05T18:00:00.123456789Z").microsecond == 123456
