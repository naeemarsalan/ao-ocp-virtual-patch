# Lightwell Shield & Fix — Ansible Automation

Event-driven "virtual patch" orchestration for OpenShift, built entirely on the
native stack (RHACS, RHACM, OVN-Kubernetes, Ingress Node Firewall, bpfman) with
**Ansible Automation Orchestrator (Syntara)** driving the loop and AAP running
the playbooks. No custom operator.

## The loop (deployed on AO: apps.hammer.na-launch.com, project `lightwell-shield`)

```
RHACS alert ──► AO webhook  POST /api/v1/webhooks/lightwell-acs-alerts
        ▼
[AO: Lightwell Shield Loop]
  impact_analysis (AAP job: lightwell-impact-analysis → impact-analysis.yml)
        ▼ risk_score / shield_request via set_stats artifacts
  risk_gate (condition: risk_score >= 20)
        ▼
  shield_approval (AO native approval — security-ops, 4h window, reject on timeout)
        ▼
  deploy_shield (AAP job: lightwell-deploy-shield → deploy-shield.yml)
        ▼ ANP / EgressFirewall / IngressNodeFirewall / bpfman CR
          (wrapped in ACM Policy when fleet_mode: true) + ledger entry

Tekton/ArgoCD ──► AO webhook  POST /api/v1/webhooks/lightwell-remediation-events
[AO: Lightwell Shield Retirement]  (+ scheduled TTL sweep every 6h)
  retire_shield (AAP job: lightwell-retire-shield → retire-shield.yml)
```

## Layout

- `orchestrator/` — AO workflow definitions (schema 2.0.0), deployed & published
  (Shield Loop `40472fcf`, Retirement `a0bdbdcc`)
- `playbooks/` — impact-analysis, deploy-shield, retire-shield, generate-vex
- `rulebooks/shield-loop.yml` — legacy EDA alternative (superseded by AO)
- `roles/risk_score` — CVSS × exploitability × exposure × tier
- `roles/shield_network` — ANP / EgressFirewall / IngressNodeFirewall templates
- `roles/shield_ebpf` — bpfman XdpProgram template (curated, signed bytecode only)
- `roles/ledger` — audit trail entries under `ledger/` (commit via GitOps)
- `group_vars/all.yml` — thresholds, TTLs, approval policy, fleet mode

## Prereqs

- OpenShift 4.14+ with RHACS (generic webhook notifier pointed at the AO
  webhook `POST /api/v1/webhooks/lightwell-acs-alerts`); RHACM optional
  (`fleet_mode`); bpfman-operator optional (`enable_ebpf_shields`)
- Automation Orchestrator (workflows already deployed to the hammer instance)
  + AAP with job templates `lightwell-impact-analysis`,
  `lightwell-deploy-shield`, `lightwell-retire-shield` pointing at this repo
- `ansible-galaxy collection install -r collections/requirements.yml`

## Run (dev, direct playbook runs without AO/AAP)

```bash
ansible-playbook playbooks/impact-analysis.yml -e manual_cve_id=CVE-2026-12345
ansible-playbook playbooks/retire-shield.yml -e sweep=true
```

## Deployed state (hammer AO, 2026-08-31) — E2E VERIFIED

Full loop validated live: test ACS alert → impact analysis (risk 117.6) →
approval gate → ANP `shield-cve-2026-77777` applied on hammer → remediation
event → shield removed.

- AO project `lightwell-shield` (`1ece68b8`): Shield Loop `40472fcf` (v5,
  webhook `lightwell-acs-alerts`), Retirement `a0bdbdcc` (v3, webhook
  `lightwell-remediation-events` + 6h TTL sweep).
- AAP (org Default): project `lightwell-shield` (#163, this repo), job
  templates #164/#165/#166, inventory `lightwell-localhost` (#13), K8s
  credential `lightwell-hammer-k8s` (SA `lightwell-shield-automation`,
  ClusterRole `lightwell-shield-manager`).
- AO expression syntax: `${trigger.*}` / `${<node_id>.artifacts.*}`;
  condition edges need `from_port: "true"`, approval edges
  `from_port: "approved"`.
- AAP credential `lightwell-aap-admin` (`fdb7657a`) scoped to the project;
  integration = global AAP integration (`14650de2`).
- Webhook auth: service account `lightwell-acs-webhook` (`4626f4c4`),
  client_credentials grant against `POST /api/v1/auth/token` (form-encoded).
  RHACS notifier must send `Authorization: Bearer <token>`.
- Cluster fixes applied: CR `spec.workflowHttpRequestAllowedHosts` +
  `APP_INTEGRATION_URL_ALLOWED_HOSTS` env on the worker deployment (SSRF
  allowlist for aap-aap.apps.hammer.na-launch.com).
- REMAINING: push this repo to a git URL and create AAP job templates
  `lightwell-impact-analysis` / `lightwell-deploy-shield` /
  `lightwell-retire-shield` (org Default) pointing at it.

## Design decisions encoded here

- Shields are policy objects first; eBPF shields only from the curated template
  library in `roles/shield_ebpf` — never generated on the fly.
- Human-gated by default: `auto_approve_shield_types` lists the load-tested
  templates allowed to bypass the AAP approval node.
- Every shield carries `shield_max_ttl`; the sweep escalates rather than
  silently extending. Orphaned shields are treated as incidents.
- VEX: inherited Red Hat CSAF/VEX passes through; asserted "not_affected"
  statements require `vex_asserters` sign-off (see generate-vex.yml).
