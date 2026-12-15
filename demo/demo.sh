#!/bin/bash
# Shield & Fix demo/test driver.
# Usage:
#   source demo/.env            # AO_URL, AO_CLIENT_ID, AO_CLIENT_SECRET
#   demo/demo.sh alert          # critical CVE -> holds at human approval
#   demo/demo.sh exploit [CVE]  # simulated Falco detection -> top risk, shield
#   demo/demo.sh auto           # internal tier-0 CVE -> auto-approved egress shield
#   demo/demo.sh lowrisk        # CVSS 3.1 -> stops at risk gate, no shield
#   demo/demo.sh retire CVE-ID  # remediation deployed -> shield removed
#   demo/demo.sh badretire CVE-ID  # status=in-progress -> refused
#   demo/demo.sh sweep          # TTL sweep tick
#   demo/demo.sh status         # shields + ledgers on the cluster
set -euo pipefail
: "${AO_URL:?source demo/.env first}" "${AO_CLIENT_ID:?}" "${AO_CLIENT_SECRET:?}"

# curl uses -k below: this is a demo/test driver for a lab AO route with a
# self-signed cert. Do NOT reuse this pattern in production — the token
# exchange and webhook POST carry the client secret and bearer token.

token() {
  curl -sk -X POST "$AO_URL/api/v1/auth/token" \
    -H "Content-Type: application/x-www-form-urlencoded" \
    -d "grant_type=client_credentials&client_id=$AO_CLIENT_ID&client_secret=$AO_CLIENT_SECRET" \
    | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])"
}

fire() { # fire <webhook-path> <json>
  curl -sk -X POST "$AO_URL/api/v1/webhooks/$1" \
    -H "Authorization: Bearer $(token)" -H "Content-Type: application/json" \
    -d "$2" | python3 -m json.tool
}

CVE_DEFAULT="CVE-2026-$(shuf -i 10000-99999 -n1)"
case "${1:-}" in
  alert)
    echo "Firing critical external CVE ($CVE_DEFAULT) — expect: hold at approval"
    fire lightwell-acs-alerts "{\"alert\":{\"cve\":\"$CVE_DEFAULT\",\"policy\":{\"name\":\"Critical fixable CVE\",\"severity\":\"CRITICAL_SEVERITY\"},\"cvss\":9.8,\"exploit_status\":\"public\"}}"
    echo "-> Approve or reject in the AO UI (Approvals), then: demo/demo.sh status"
    ;;
  exploit)
    # Simulate Falco observing active exploitation. The Falco->AO bridge
    # normalizes a Falcosidekick event into this alert.* shape; here we fire
    # that normalized shape straight at the loop so it runs without Falco
    # installed. exploit_status=observed drives the highest risk multiplier.
    CVE="${2:-CVE-2021-44228}"
    echo "Simulating a Falco detection of $CVE — expect: top risk, shield deployed"
    # cvss 9.0 matches the bridge's conservative default (FALCO_DEFAULT_CVSS),
    # so this simulated shape equals what the real bridge would emit.
    fire lightwell-acs-alerts "{\"alert\":{\"cve\":\"$CVE\",\"exploit_status\":\"observed\",\"cvss\":9.0,\"policy\":{\"name\":\"Deserialization RCE exploitation (Falco)\",\"severity\":\"CRITICAL\"},\"source\":\"falco\",\"workloads\":[{\"namespace\":\"lightwell-demo\",\"name\":\"pay-svc-7c9\",\"image\":\"quay.io/demo/pay:1.0\",\"exposure\":\"external\",\"tier\":0}]}}"
    echo "-> Approve in the AO UI (unless auto_approve_on_observed_exploit), then: demo/demo.sh status"
    ;;
  auto)
    echo "Firing internal tier-0 CVE ($CVE_DEFAULT) — expect: auto-approved EgressFirewall"
    fire lightwell-acs-alerts "{\"alert\":{\"cve\":\"$CVE_DEFAULT\",\"policy\":{\"name\":\"Internal critical\",\"severity\":\"CRITICAL_SEVERITY\"},\"cvss\":9.8,\"exploit_status\":\"public\",\"workloads\":[{\"namespace\":\"lightwell-demo\",\"name\":\"pay-svc\",\"image\":\"quay.io/demo/pay:1.0\",\"exposure\":\"internal\",\"tier\":0}]}}"
    ;;
  lowrisk)
    echo "Firing low-risk CVE ($CVE_DEFAULT) — expect: run ends at risk gate, no shield"
    fire lightwell-acs-alerts "{\"alert\":{\"cve\":\"$CVE_DEFAULT\",\"policy\":{\"name\":\"Low severity\",\"severity\":\"LOW_SEVERITY\"},\"cvss\":3.1,\"exploit_status\":\"theoretical\"}}"
    ;;
  retire)
    : "${2:?usage: demo/demo.sh retire CVE-2026-NNNNN}"
    echo "Remediation deployed for $2 — expect: shield removed, ledger closed"
    fire lightwell-remediation-events "{\"remediation\":{\"cve_id\":\"$2\",\"status\":\"deployed\"}}"
    ;;
  badretire)
    : "${2:?usage: demo/demo.sh badretire CVE-2026-NNNNN}"
    echo "Remediation IN-PROGRESS for $2 — expect: refused, shield stays"
    fire lightwell-remediation-events "{\"remediation\":{\"cve_id\":\"$2\",\"status\":\"in-progress\"}}"
    ;;
  sweep)
    echo "TTL sweep tick — expect: completes; escalates only shields older than 30d"
    fire lightwell-remediation-events '{"source":"manual-sweep"}'
    ;;
  status)
    echo "== AdminNetworkPolicies =="; oc get anp 2>/dev/null || true
    echo "== EgressFirewalls ==";      oc get egressfirewall -A 2>/dev/null || true
    echo "== Ledger =="
    for cm in $(oc get cm -n lightwell-shield -o name 2>/dev/null | grep lightwell-ledger); do
      echo "-- $cm"; oc get "$cm" -n lightwell-shield -o jsonpath='{.data.entries\.yml}'; echo
    done
    ;;
  *)
    grep '^#   demo' "$0" | sed 's/^#   //'
    ;;
esac
