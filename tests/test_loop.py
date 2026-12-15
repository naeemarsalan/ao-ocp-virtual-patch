"""End-to-end runs of the playbooks against fake Kubernetes and RHACS APIs."""
import json
import os
import pathlib
import re
import subprocess
import time

import pytest
from fakes import FakeACS, FakeBridge, FakeKube

ROOT = pathlib.Path(__file__).resolve().parent.parent
CVE = "CVE-2021-44228"
ANP = ("policy.networking.k8s.io/v1alpha1", "AdminNetworkPolicy")
EF = ("k8s.ovn.org/v1", "EgressFirewall")


def play(name, extra, tmp_path, kube=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("K8S_AUTH")}
    env.update(ANSIBLE_CONFIG=str(ROOT / "ansible.cfg"), ANSIBLE_NOCOLOR="1", ANSIBLE_CALLBACK_RESULT_FORMAT="json",
               ANSIBLE_SHOW_CUSTOM_STATS="1", LIGHTWELL_LEDGER_DIR=str(tmp_path))
    if kube:
        env.update(K8S_AUTH_HOST=kube.url, K8S_AUTH_API_KEY="test")
    return subprocess.run(
        ["ansible-playbook", f"playbooks/{name}.yml", "-e", json.dumps(extra)],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=120)


def ok(result):
    assert result.returncode == 0, result.stdout + result.stderr
    return result


def refused(result, why):
    """It failed, and for the reason we expect rather than by accident."""
    assert result.returncode != 0, result.stdout
    assert why in " ".join(result.stdout.split()), result.stdout + result.stderr


def stats(result):
    """The set_stats artifacts the orchestrator would receive."""
    text = ok(result).stdout.split("CUSTOM STATS")[1]
    return json.loads(re.search(r"RUN: (\{.*\})", text, re.S)[1])


def workload(ns="pay", **kw):
    return {"namespace": ns, "name": "app", "image": "quay.io/demo/pay:1.0", **kw}


def analyse(tmp_path, alert, **extra):
    return play("impact-analysis", {"acs_alert": {"cve": CVE, **alert}, **extra}, tmp_path)


@pytest.mark.parametrize("alert,score,shield,path", [
    ({"cvss": 9.8, "exploit_status": "public",
      "workloads": [workload(exposure="external", tier=1)]},
     117.6, "admin-network-policy-isolate", "manual"),
    ({"cvss": 9.0, "exploit_status": "observed",
      "workloads": [workload(exposure="external", tier=0)]},
     202.5, "admin-network-policy-isolate", "manual"),
    ({"cvss": 9.8, "exploit_status": "public",
      "workloads": [workload(exposure="internal", tier=0)]},
     58.8, "egress-deny", "auto"),
    ({"cvss": 3.1, "workloads": [workload(exposure="external", tier=1)]},
     18.6, "none", "manual"),
    ({"cvss": 9.8, "workloads": [workload(exposure="dmz", tier="dev")]},
     19.6, "none", "manual"),
    ({"cvss": 9.8, "exploit_status": "public", "workloads": [workload()]},
     47.0, "egress-deny", "manual"),
])
def test_scoring_and_selection(tmp_path, alert, score, shield, path):
    out = stats(analyse(tmp_path, alert))
    assert (float(out["risk_score"]), out["shield_type"], out["auto_approved"]) == (score, shield, path)


def test_approver_sees_blast_radius(tmp_path):
    out = stats(analyse(tmp_path, {"cvss": 9.8, "exploit_status": "public", "workloads": [
        workload("pay", exposure="external"), workload("ledger")]}))
    assert out["namespaces"] == "pay, ledger"
    assert int(out["workload_count"]) == 2


@pytest.mark.parametrize("ns", ['x"\n  evil: "y', "UPPER", "pay\n", ""])
def test_bad_namespace_is_refused(tmp_path, ns):
    refused(analyse(tmp_path, {"workloads": [workload(ns)]}), "missing or invalid namespace")


def test_platform_namespaces_are_never_shielded(tmp_path):
    alert = {"cvss": 9.8, "exploit_status": "public",
             "workloads": [workload("openshift-ingress", exposure="external"), workload("pay")]}
    out = stats(analyse(tmp_path, alert))
    assert [w["namespace"] for w in out["shield_request"]["workloads"]] == ["pay"]
    out = stats(analyse(tmp_path, {"workloads": [workload("openshift-ingress")]}))
    assert (float(out["risk_score"]), out["shield_type"]) == (0, "none")


def test_rhacs_stream_is_parsed(tmp_path):
    with FakeACS({"namespace": "pay", "name": "a", "ports": [{"exposure": "ROUTE"}],
                  "labels": {"shield.lightwell.io/tier": "0"}},
                 {"namespace": "ledger", "name": "b"}) as acs:
        out = stats(analyse(tmp_path, {"cvss": 9.8, "exploit_status": "public"},
                            acs_api_url=acs.url, acs_api_token="t"))
    assert float(out["risk_score"]) == 147.0
    assert out["namespaces"] == "pay, ledger"


@pytest.mark.parametrize("raw", [b'{"error": {"message": "boom"}}', b"<html>", b'{"result": {"dep'])
def test_unreadable_rhacs_answer_is_not_no_impact(tmp_path, raw):
    with FakeACS(raw=raw) as acs:
        refused(analyse(tmp_path, {}, acs_api_url=acs.url, acs_api_token="t"), "RHACS export")


def deploy(tmp_path, kube, shield, *namespaces, cve=CVE, **extra):
    return play("deploy-shield", {"shield_request": {
        "cve_id": cve, "shield_type": shield, "risk_score": 99,
        "workloads": [workload(n) for n in namespaces]}, **extra}, tmp_path, kube)


def retire(tmp_path, kube, **extra):
    extra = extra or {"ao_event": {"remediation": {"cve_id": CVE, "status": "deployed"}}}
    return play("retire-shield", extra, tmp_path, kube)


@pytest.mark.parametrize("shield,plural", [
    ("admin-network-policy-isolate", "adminnetworkpolicies"),
    ("egress-deny", "egressfirewalls")])
def test_deploy_then_retire(tmp_path, shield, plural):
    with FakeKube() as kube:
        ok(deploy(tmp_path, kube, shield, "pay", "ledger"))
        assert len(kube.names(plural)) == (1 if shield.startswith("admin") else 2)
        assert "shield-deployed" in kube.ledger(CVE)
        ok(retire(tmp_path, kube))
        assert kube.names(plural) == []
        assert "shield-retired" in kube.ledger(CVE)
        assert "unverified-no-acs" in kube.ledger(CVE)


@pytest.mark.parametrize("namespaces", [["openshift-ingress"], ["Bad_Name"], []])
def test_direct_deploy_is_validated_too(tmp_path, namespaces):
    with FakeKube() as kube:
        refused(deploy(tmp_path, kube, "egress-deny", *namespaces), "refusing to apply a shield")
        assert kube.objects == {}


def test_second_cve_cannot_take_over_an_egress_shield(tmp_path):
    with FakeKube() as kube:
        ok(deploy(tmp_path, kube, "egress-deny", "pay"))
        ok(deploy(tmp_path, kube, "egress-deny", "pay"))  # same CVE: idempotent
        refused(deploy(tmp_path, kube, "egress-deny", "pay", cve="CVE-2022-42889"),
                f"owned by {CVE}")
        owner = kube.objects[("egressfirewalls", "pay", "default")]["metadata"]["labels"]
        assert owner["shield.lightwell.io/cve"] == CVE


def test_fleet_mode_refuses_egress(tmp_path):
    with FakeKube() as kube:
        refused(deploy(tmp_path, kube, "egress-deny", "pay", fleet_mode=True), "on the hub only")
        assert kube.objects == {}


@pytest.fixture
def shielded():
    with FakeKube() as kube:
        kube.add(*ANP, "shield-cve-2021-44228", labels={"shield.lightwell.io/cve": CVE})
        yield kube


def still_up(kube):
    return bool(kube.names("adminnetworkpolicies")) and "shield-retired" not in kube.ledger(CVE)


@pytest.mark.parametrize("extra", [
    {"cve_id": CVE},
    {"cve_id": CVE, "break_glass": True},
    {"ao_event": {"remediation": {"cve_id": CVE, "status": "in-progress"}}}])
def test_retirement_needs_a_deployed_fix(tmp_path, shielded, extra):
    refused(retire(tmp_path, shielded, **extra), "only retired for deployed fixes")
    assert still_up(shielded)


def test_break_glass_is_recorded(tmp_path, shielded):
    ok(retire(tmp_path, shielded, cve_id=CVE, break_glass=True, break_glass_reason="INC-1"))
    assert not shielded.names("adminnetworkpolicies")
    assert "break-glass: INC-1" in shielded.ledger(CVE)


def test_rhacs_still_vulnerable_keeps_the_shield(tmp_path, shielded):
    event = {"remediation": {"cve_id": CVE, "status": "deployed"}}
    with FakeACS({"namespace": "pay", "name": "a"}) as acs:
        refused(retire(tmp_path, shielded, ao_event=event,
                       acs_api_url=acs.url, acs_api_token="t"), "1 workloads still vulnerable")
    assert still_up(shielded)
    with FakeACS() as acs:
        ok(retire(tmp_path, shielded, ao_event=event, acs_api_url=acs.url, acs_api_token="t"))
    assert not shielded.names("adminnetworkpolicies")


@pytest.mark.parametrize("last_h,since_h,verdict", [
    (1, 100, None), (48, 100, "falco-quiet"), (None, 100, "falco-quiet"),
    (None, 1, "falco-inconclusive")])
def test_falco_verdict(tmp_path, shielded, last_h, since_h, verdict):
    now = int(time.time())
    with FakeBridge(now - last_h * 3600 if last_h else 0, now - since_h * 3600) as bridge:
        result = retire(tmp_path, shielded, enable_falco_shields=True, falco_bridge_url=bridge.url,
                        ao_event={"remediation": {"cve_id": CVE, "status": "deployed"}})
    if verdict is None:
        refused(result, "the fix has not stopped it")
        assert still_up(shielded)
    else:
        ok(result)
        assert verdict in shielded.ledger(CVE)


def test_retiring_nothing_is_not_recorded_as_retired(tmp_path):
    with FakeKube() as kube:
        ok(retire(tmp_path, kube))
        assert "no-shield-found" in kube.ledger(CVE)
        assert "shield-retired" not in kube.ledger(CVE)


def test_sweep_escalates_and_never_removes(tmp_path, shielded):
    ok(retire(tmp_path, shielded, ao_event={"source": "schedule"}))
    assert shielded.names("adminnetworkpolicies")
    assert "ttl-expired-escalation" in shielded.ledger(CVE)
