"""In-memory stand-ins for the Kubernetes API and the RHACS export endpoint."""
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

# (group, version, kind, plural, namespaced)
RESOURCES = [
    ("", "v1", "Namespace", "namespaces", False),
    ("", "v1", "ConfigMap", "configmaps", True),
    ("policy.networking.k8s.io", "v1alpha1", "AdminNetworkPolicy", "adminnetworkpolicies", False),
    ("k8s.ovn.org", "v1", "EgressFirewall", "egressfirewalls", True),
]  # bpfman and RHACM are deliberately absent, as on a cluster without them.
PATH = re.compile(
    r"^/(?:api|apis/(?P<group>[^/]+))/(?P<version>[^/]+)"
    r"(?:/namespaces/(?P<ns>[^/]+)(?=/[^/]))?/(?P<plural>[^/]+)(?:/(?P<name>[^/]+))?$")


def merge(base, patch):
    for key, value in patch.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            merge(base[key], value)
        else:
            base[key] = value
    return base


class _Server:
    def __enter__(self):
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def handle_any(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length)
                url = urlparse(self.path)
                status, out = outer.respond(
                    self.command, url.path, parse_qs(url.query), body)
                data = out if isinstance(out, bytes) else json.dumps(out).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_PATCH = do_DELETE = handle_any

            def log_message(self, *args):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_port}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()


class FakeKube(_Server):
    def __init__(self):
        self.objects = {}  # (plural, namespace, name) -> object

    def add(self, api_version, kind, name, namespace=None, labels=None):
        plural = next(r[3] for r in RESOURCES if r[2] == kind)
        meta = {"name": name, "labels": labels or {},
                "creationTimestamp": "2020-01-01T00:00:00Z"}
        if namespace:
            meta["namespace"] = namespace
        self.objects[(plural, namespace, name)] = {
            "apiVersion": api_version, "kind": kind, "metadata": meta}

    def names(self, plural):
        return sorted((ns, name) for p, ns, name in self.objects if p == plural)

    def ledger(self, cve):
        cm = self.objects.get(("configmaps", "lightwell-shield", f"lightwell-ledger-{cve.lower()}"))
        return cm["data"]["entries.yml"] if cm else ""

    def respond(self, method, path, query, body):
        if path == "/version":
            return 200, {"major": "1", "minor": "30", "gitVersion": "v1.30.0"}
        if path == "/api":
            return 200, {"kind": "APIVersions", "versions": ["v1"]}
        if path == "/apis":
            groups = [{"name": g, "versions": [{"groupVersion": f"{g}/{v}", "version": v}],
                       "preferredVersion": {"groupVersion": f"{g}/{v}", "version": v}}
                      for g, v, *_ in RESOURCES if g]
            return 200, {"kind": "APIGroupList", "groups": groups}
        for group, version in {(r[0], r[1]) for r in RESOURCES}:
            if path == (f"/apis/{group}/{version}" if group else f"/api/{version}"):
                return 200, {
                    "kind": "APIResourceList",
                    "groupVersion": f"{group}/{version}" if group else version,
                    "resources": [
                        {"name": r[3], "singularName": r[2].lower(), "kind": r[2],
                         "namespaced": r[4],
                         "verbs": ["get", "list", "create", "patch", "delete"]}
                        for r in RESOURCES if (r[0], r[1]) == (group, version)]}

        match = PATH.match(path)
        res = match and next((r for r in RESOURCES if (r[0], r[1], r[3]) == (
            match["group"] or "", match["version"], match["plural"])), None)
        if not res:
            return 404, {"kind": "Status", "code": 404, "reason": "NotFound"}
        key = (match["plural"], match["ns"], match["name"])
        if not match["name"] and method == "GET":
            items = [o for (p, ns, _), o in self.objects.items()
                     if p == key[0] and match["ns"] in (None, ns)]
            for selector in query.get("labelSelector", []):
                k, _, v = selector.partition("=")
                items = [o for o in items if k in o["metadata"]["labels"]
                         and (not v or o["metadata"]["labels"][k] == v)]
            return 200, {"kind": res[2] + "List", "metadata": {},
                         "apiVersion": f"{res[0]}/{res[1]}" if res[0] else res[1],
                         "items": items}
        if not match["name"] and method == "DELETE":
            return 405, {"kind": "Status", "code": 405, "reason": "MethodNotAllowed"}
        if method == "POST":
            obj = json.loads(body)
            self.objects[(key[0], key[1], obj["metadata"]["name"])] = obj
            return 201, obj
        if key not in self.objects:
            return 404, {"kind": "Status", "code": 404, "reason": "NotFound"}
        if method == "PATCH":
            merge(self.objects[key], json.loads(body))
        obj = self.objects[key]
        if method == "DELETE":
            del self.objects[key]
        return 200, obj


class FakeACS(_Server):
    """Streams {"result": ...} objects, as the real export endpoint does."""

    def __init__(self, *deployments, raw=None):
        self.body = raw if raw is not None else "\n".join(
            json.dumps({"result": {"deployment": d, "images": [
                {"name": {"fullName": "quay.io/demo/pay:1.0"}}]}})
            for d in deployments).encode()

    def respond(self, method, path, query, body):
        return 200, self.body


class FakeBridge(_Server):
    def __init__(self, last, since):
        self.events = {"count": 1 if last else 0, "last": last, "since": since}

    def respond(self, method, path, query, body):
        return 200, self.events
