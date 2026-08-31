# Lightwell Shield & Fix — Ansible Automation

Event-driven "virtual patch" orchestration for OpenShift, built entirely on the
native stack (RHACS, RHACM, OVN-Kubernetes, bpfman) with **Ansible Automation
Orchestrator (Syntara)** driving the loop and AAP running the playbooks. No
custom operator.

## The loop (deployed on AO: hammer lab, project `lightwell-shield`)

```
RHACS alert ──► AO webhook  POST /api/v1/webhooks/lightwell-acs-alerts
        ▼         (payload must carry alert.cve = "CVE-…"; validated by regex)
[AO: Lightwell Shield Loop]
  impact_analysis (AAP job: lightwell-impact-analysis → impact-analysis.yml)
        ▼ risk_score / shield_request / auto_approved via set_stats artifacts
  risk_gate (condition: risk_score >= 20; below → run ends, no shield)
        ▼ true
  auto_gate (auto_approved == "yes" for load-tested templates at risk >= 50)
     ├─ true ──► deploy_shield_auto (approved_by: auto-approve-policy)
     └─ false ─► shield_approval (AO native approval — 4h window, reject on
                 timeout) ──approved──► deploy_shield
                 (approved_by: the approver's username, from the approval node)
        ▼ ANP (namespace-isolating) / EgressFirewall (per affected namespace)
          / bpfman XdpProgram — wrapped in ACM Policy when fleet_mode: true
        ▼ ledger entry (ConfigMap in lightwell-shield namespace)

Tekton/ArgoCD ──► AO webhook  POST /api/v1/webhooks/lightwell-remediation-events
        ▼         (remediation.status must be "deployed"; else refused)
[AO: Lightwell Shield Retirement]  (+ scheduled TTL sweep every 6h)
  retire_shield (AAP job: lightwell-retire-shield → retire-shield.yml)
```

## Layout

- `orchestrator/` — AO workflow definitions (schema 2.0.0), deployed & published
  (Shield Loop `40472fcf`, Retirement `a0bdbdcc`)
- `playbooks/` — impact-analysis, deploy-shield, retire-shield, generate-vex
- `roles/risk_score` — CVSS × exploitability × exposure × tier
- `roles/shield_network` — ANP-isolate + per-namespace EgressFirewall templates
  (+ ACM Policy wrapper for fleet mode)
- `roles/shield_ebpf` — bpfman XdpProgram (cosign-verified bytecode with a
  pinned keyless identity; refuses to load unverified images)
- `roles/ledger` — append-only audit trail as ConfigMaps in the shield
  namespace (falls back to a local file when no cluster credential is present)
- `cluster/rbac.yaml` — the enforcement ServiceAccount, ClusterRole, and the
  namespaced ledger-writer Role. No cluster-admin, no secrets access.
- `group_vars/all.yml` — thresholds, TTLs, approval policy, fleet mode

## Prereqs

- OpenShift 4.14+ with RHACS (generic webhook notifier pointed at the AO
  webhook; the payload must include the CVE id as `alert.cve` — RHACS policy
  names are not CVE ids and are rejected); RHACM optional (`fleet_mode`);
  bpfman-operator optional (`enable_ebpf_shields` + cosign identity pins)
- Automation Orchestrator + AAP with job templates
  `lightwell-impact-analysis`, `lightwell-deploy-shield`,
  `lightwell-retire-shield` pointing at this repo; the deploy/retire/impact
  templates carry the `lightwell-hammer-k8s` bearer-token credential
- `oc apply -f cluster/rbac.yaml`
- `ansible-galaxy collection install -r collections/requirements.yml`

## Run (dev, direct playbook runs without AO/AAP)

```bash
ansible-playbook playbooks/impact-analysis.yml -e manual_cve_id=CVE-2026-12345
ansible-playbook playbooks/retire-shield.yml -e sweep=true
```

## Deployed state (hammer AO, 2026-08-31) — E2E VERIFIED

Full loop validated live: test ACS alert → impact analysis (risk 117.6) →
approval gate → ANP `shield-cve-2026-77777` applied on hammer → remediation
event → shield removed. Negative paths validated too: low-risk alert stops at
the risk gate, rejected approval deploys nothing, sweep with no expired
shields touches nothing.

- AO project `lightwell-shield` (`1ece68b8`): Shield Loop `40472fcf` (v6,
  webhook `lightwell-acs-alerts`), Retirement `a0bdbdcc` (v3, webhook
  `lightwell-remediation-events` + 6h TTL sweep).
- AAP (org Default): project `lightwell-shield` (#163, this repo), job
  templates #164/#165/#166, inventory `lightwell-localhost` (#13), K8s
  credential `lightwell-hammer-k8s` (SA `lightwell-shield-automation`,
  see `cluster/rbac.yaml`).
- AO expression syntax: `${trigger.*}` / `${<node_id>.artifacts.*}`;
  condition edges need `from_port: "true"/"false"`, approval edges
  `from_port: "approved"`. Approval output exposes `decided_by`.
- AAP credential `lightwell-aap-admin` (`fdb7657a`) scoped to the project;
  integration = global AAP integration (`14650de2`).
- Webhook auth: service account `lightwell-acs-webhook` (`4626f4c4`),
  client_credentials grant against `POST /api/v1/auth/token` (form-encoded).
  RHACS notifier must send `Authorization: Bearer <token>`.
- Cluster fixes applied: CR `spec.workflowHttpRequestAllowedHosts` +
  `APP_INTEGRATION_URL_ALLOWED_HOSTS` env on the AO worker deployment (SSRF
  allowlist for the AAP host).

## Design decisions encoded here

- Shields are policy objects first; eBPF shields only from the curated,
  cosign-verified template library in `roles/shield_ebpf` — never generated
  on the fly.
- Human-gated by default: only `auto_approve_shield_types` (load-tested
  templates, currently egress-deny) take the workflow's auto-approve branch,
  and only at risk >= 50. ANP-isolate always requires a human decision.
- Every shield carries a `shield.lightwell.io/expires` label derived from
  `shield_max_ttl_days`; the 6h sweep compares creation time against the TTL
  and escalates (ledger + page) rather than silently extending or removing.
  Orphaned shields are treated as incidents.
- Retirement requires `remediation.status == "deployed"`, re-checks ACS for
  still-vulnerable workloads when a Central is configured, and marks the
  ledger entry `unverified-no-acs` when it is not.
- The ledger records deploys only when a shield actually applied, with the
  real approver (`decided_by` from the AO approval node, or
  `auto-approve-policy`).
- VEX: inherited Red Hat CSAF/VEX is fetched and (with ACS available)
  attached automatically; asserted "not_affected" statements are only ever
  rendered as DRAFTs for a human in `vex_asserters` to review and sign —
  automation never publishes an assertion.

## Known limitations

- Demo mode (no ACS) synthesizes affected workloads from the alert payload
  and cannot verify remediation before retiring a shield.
- Concurrent alerts for the same CVE each run the loop; shield application is
  idempotent by name, but ledger entries append per run.
- The RHACS webhook payload must be enriched with `alert.cve`; raw RHACS
  policy violations do not carry a single CVE id.
