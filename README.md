# Virtual patching for OpenShift

When a critical CVE lands, the real fix takes days to build, test and roll out.
This repo covers those days. It puts a temporary network shield around the
affected workloads, asks a person first when the shield is disruptive, records
who approved it, and takes it down once the fix is deployed.

It runs on Ansible Automation Orchestrator (AO), Ansible Automation Platform
(AAP) and OVN-Kubernetes, with alerts from Red Hat Advanced Cluster Security
(RHACS) or Falco. There is no custom operator.

> **These shields contain an attack. They do not filter it.** They cut network
> paths for whole namespaces, good traffic included, and cannot tell an exploit
> from a normal request. [Virtual patching](docs/virtual-patching.md) explains
> which CVEs that helps with, and which it does not.

## How it works

```mermaid
flowchart LR
  A[RHACS or Falco alert] --> B[Score the risk]
  B -->|below 20| X[No shield]
  B -->|20 or more| C{Auto-approvable<br/>and 50 or more?}
  C -->|yes| E[Apply shield]
  C -->|no| D[Human approval<br/>4 h, then reject]
  D -->|approved| E
  E --> L[(Ledger)]
  F[Fix deployed] --> G{Checks pass?}
  G -->|yes| H[Remove shield]
  G -->|no| K[Shield stays]
  H --> L
```

Risk is CVSS × exploitability × exposure × tier. A CVSS 9.8 with a public
exploit on an external tier-1 service scores 9.8 × 2 × 3 × 2 = 117.6.

| Shield | Effect | Chosen when | Approval |
|---|---|---|---|
| `egress-deny` | Cuts outbound traffic from the namespace, except two Red Hat hosts | No affected workload is external | Automatic at risk 50+, else human |
| `admin-network-policy-isolate` | Cuts ingress from every namespace; expect an outage | Any affected workload is external | Human by default |

## Set it up

You need OpenShift 4.14+ with OVN-Kubernetes, AO and AAP. RHACS is optional but
recommended: without it, the loop trusts the workloads named in the alert and
cannot check that a fix really landed.

1. Create the enforcement identity: `oc apply -f cluster/rbac.yaml`
2. In AAP, add this repo as a project and create the job templates
   `lightwell-impact-analysis`, `lightwell-deploy-shield` and
   `lightwell-retire-shield`, one per playbook. Attach a Kubernetes credential
   holding the token from step 1.
3. Review `group_vars/all.yml`, above all `protected_namespace_pattern`,
   `auto_approve_shield_types` and the risk thresholds. Set `acs_api_url` there
   and supply `acs_api_token` from an AAP credential.
4. Import `orchestrator/shield-loop.json` and `orchestrator/shield-retire.json`
   into AO. Replace the integration, credential and service account ids with
   your own.
5. Point the alert source at `POST /api/v1/webhooks/lightwell-acs-alerts` and your
   pipeline at `POST /api/v1/webhooks/lightwell-remediation-events`.

The alert must carry the CVE id, which a raw RHACS policy violation does not:

```json
{"alert": {"cve": "CVE-2021-44228", "cvss": 9.8, "exploit_status": "public"}}
```

```json
{"remediation": {"cve_id": "CVE-2021-44228", "status": "deployed"}}
```

To set a workload's tier, label its Deployment `shield.lightwell.io/tier: "0"`.
Unlabelled workloads count as tier 1. For Falco, see [falco/](falco/README.md).

## Try it

`demo/demo.sh` sends sample alerts to a deployed loop. Copy `demo/.env.example`
to `demo/.env`, fill it in, then:

```bash
source demo/.env
demo/demo.sh alert                  # waits for your approval in AO
demo/demo.sh auto                   # auto-approved egress shield
demo/demo.sh lowrisk                # stops at the risk gate
demo/demo.sh retire CVE-2026-12345  # fix deployed, shield removed
demo/demo.sh status                 # shields and ledger
```

To pull a shield in an emergency, launch `lightwell-retire-shield` with the
variables below. It skips the checks, and the reason goes in the ledger.

```yaml
cve_id: CVE-2021-44228
break_glass: true
break_glass_reason: "INC-1234: checkout is down"
```

## Develop

The tests run the real playbooks against in-memory Kubernetes and RHACS APIs. No
cluster is needed.

```bash
pip install -r tests/requirements.txt
ansible-galaxy collection install -r collections/requirements.yml
pytest tests
ansible-lint playbooks roles
```

| Path | Contents |
|---|---|
| `orchestrator/` | AO workflows: the shield loop and retirement, for each lab cluster |
| `playbooks/` | `impact-analysis`, `deploy-shield`, `retire-shield`, and the hand-run `generate-vex` |
| `roles/` | Risk scoring, RHACS lookup, shields, ledger |
| `cluster/` | RBAC, the Falco bridge, Helm values |
| `falco/` | Detection rules |
| `docs/` | [Virtual patching](docs/virtual-patching.md), [lab record](docs/lab-deployment.md), [ocp-dev runbook](docs/ocp-dev-falco-runbook.md), brief, storyboard, blog |

## Known limits

- **Shield choice looks only at exposure.** An external Log4Shell-style CVE gets
  `isolate`, which does not block the outbound callback. Approvers should
  [check the shield fits the CVE](docs/virtual-patching.md#how-the-loop-picks-one-and-where-that-falls-short).
- **"Deployed" means accepted by the API server.** Nothing probes the traffic.
- **One egress shield per namespace.** OVN-Kubernetes allows a single
  `EgressFirewall`, so a second CVE in the same namespace fails with a message
  naming the first, which is still containing it.
- **Shields do not remove themselves on a timer.** After 30 days the sweep
  writes a ledger entry. It does not page anyone.
- **The enforcement token is powerful.** It can change cluster-wide network
  policy. Anyone who can post to the alert webhook influences what it does.
- **The ledger is a ConfigMap** that the same identity can edit, and concurrent
  runs for one CVE can lose an entry. Export it if you need tamper evidence.
- **Fleet mode is partial.** It covers `isolate` only, needs
  `cluster/rbac-fleet.yaml`, and needs a Placement you supply.
- **eBPF shields are not usable.** The role verifies signatures, but there is no
  bytecode to load and nothing selects it.
