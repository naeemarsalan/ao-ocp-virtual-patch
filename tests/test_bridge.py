"""The Falco bridge, run exactly as shipped in its ConfigMap."""
import json
import pathlib
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
EVENT = {"rule": "deserialization RCE", "priority": "Critical",
         "tags": ["CVE-2021-44228", "lightwell"],
         "output_fields": {"k8s.ns.name": "pay", "k8s.pod.name": "app-1"}}


@pytest.fixture
def bridge(monkeypatch):
    for key, value in {"AO_URL": "https://ao.invalid", "AO_CLIENT_ID": "i",
                       "AO_CLIENT_SECRET": "s", "BRIDGE_TOKEN": "tok"}.items():
        monkeypatch.setenv(key, value)
    docs = yaml.safe_load_all((ROOT / "cluster/falco-ao-bridge.yaml").read_text())
    source = next(d for d in docs if d["kind"] == "ConfigMap")["data"]["bridge.py"]
    ns = {"__name__": "bridge"}
    exec(compile(source, "bridge.py", "exec"), ns)
    ns["sent"] = []
    ns["forward"] = ns["sent"].append
    server = ThreadingHTTPServer(("127.0.0.1", 0), ns["H"])
    threading.Thread(target=server.serve_forever, daemon=True).start()
    ns["url"] = f"http://127.0.0.1:{server.server_port}"
    yield ns
    server.shutdown()
    server.server_close()


def post(bridge, body, token="tok"):
    data = body if isinstance(body, bytes) else json.dumps(body).encode()
    req = urllib.request.Request(bridge["url"], data=data, headers={"X-Bridge-Token": token})
    try:
        return urllib.request.urlopen(req).status
    except urllib.error.HTTPError as exc:
        return exc.code


def test_tagged_event_is_forwarded_and_counted(bridge):
    assert post(bridge, EVENT) == 200
    alert = bridge["sent"][0]["alert"]
    assert (alert["cve"], alert["exploit_status"], alert["workloads"][0]["namespace"]) == (
        "CVE-2021-44228", "observed", "pay")
    seen = json.load(urllib.request.urlopen(bridge["url"] + "/events/CVE-2021-44228"))
    assert seen["count"] == 1 and seen["last"] >= seen["since"] > 0


@pytest.mark.parametrize("change", [
    {"tags": ["lightwell"], "output": "proc named CVE-2021-44228"},
    {"tags": ["CVE-2021-44228"]},
    {"output_fields": {}}])
def test_unshieldable_events_are_dropped(bridge, change):
    assert post(bridge, {**EVENT, **change}) == 202
    assert bridge["sent"] == []


@pytest.mark.parametrize("body", [b"not json", b"[]",
                                  {**EVENT, "output_fields": {"k8s.ns.name": "pay", "cvss": "high"}}])
def test_malformed_events_are_rejected(bridge, body):
    assert post(bridge, body) == 400


def test_wrong_token_is_rejected(bridge):
    assert post(bridge, EVENT, token="nope") == 401
    assert bridge["sent"] == []
