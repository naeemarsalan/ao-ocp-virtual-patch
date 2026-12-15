"""Parse the RHACS vulnerability-management workload export.

GET /v1/export/vuln-mgmt/workloads is a server-streaming endpoint: the body is
a sequence of {"result": {"deployment": {...}, "images": [...]}} objects, not
one JSON document. Anything we do not recognise raises, because an unreadable
answer must never be mistaken for "no workload is affected".
"""
import json

from ansible.errors import AnsibleFilterError

EXTERNAL_LEVELS = {"EXTERNAL", "ROUTE"}
NODE_LEVELS = {"NODE", "HOST"}
TIER_LABEL = "shield.lightwell.io/tier"


def _exposure(deployment):
    levels = {p.get("exposure") for p in deployment.get("ports") or []}
    if levels & EXTERNAL_LEVELS:
        return "external"
    if levels & NODE_LEVELS:
        return "dmz"
    return "internal"


def acs_export_workloads(body):
    """Return [{namespace, name, images, exposure, tier?}] from an export body."""
    decoder = json.JSONDecoder()
    text = (body or "").strip()
    pos, workloads = 0, []
    while pos < len(text):
        try:
            item, pos = decoder.raw_decode(text, pos)
        except ValueError as exc:
            raise AnsibleFilterError(f"RHACS export is not valid JSON: {exc}") from exc
        while pos < len(text) and text[pos].isspace():
            pos += 1

        if not isinstance(item, dict) or "deployment" not in (item.get("result") or {}):
            raise AnsibleFilterError(
                f"unexpected object in RHACS export: {json.dumps(item)[:200]}")

        result = item["result"]
        deployment = result["deployment"]
        workload = {
            "namespace": deployment.get("namespace", ""),
            "name": deployment.get("name", ""),
            "images": [i["name"]["fullName"] for i in result.get("images") or []
                       if (i.get("name") or {}).get("fullName")],
            "exposure": _exposure(deployment),
        }
        tier = (deployment.get("labels") or {}).get(TIER_LABEL)
        if tier is not None:
            workload["tier"] = tier
        workloads.append(workload)
    return workloads


class FilterModule:
    def filters(self):
        return {"acs_export_workloads": acs_export_workloads}
