# Falco on ocp-dev, automation driven from hammer AO/AAP

This wires **Falco runtime detection on the `ocp-dev` cluster** into the
**hammer** Automation Orchestrator + AAP so a real in-cluster exploit deploys a
virtual-patch shield **on ocp-dev**. The orchestration lives on hammer; only
Falco, the bridge, and the shields live on ocp-dev.

## Topology

```
ocp-dev                                   hammer
┌─────────────────────────────┐           ┌──────────────────────────────┐
│ Falco (modern eBPF)         │           │ AO: Lightwell Shield Loop     │
│   detects exploit syscalls  │           │     (ocp-dev)                 │
│      │ http_output          │  webhook  │   webhook lightwell-ocp-dev-  │
│      ▼                       │──────────▶│   alerts → impact → gate →    │
│ falco-ao-bridge (mints AO    │           │   deploy (AAP job templates)  │
│   token, maps to alert.*)    │           │        │ ocp-dev k8s cred     │
│                              │◀──────────│        ▼ kubernetes.core      │
│ AdminNetworkPolicy shield ◀──┼───────────┤   applies shield ON ocp-dev   │
└─────────────────────────────┘           └──────────────────────────────┘
```

## What was built (IDs from the live hammer/ocp-dev setup, 2026-09-11)

**On ocp-dev**
- `oc apply -f cluster/rbac.yaml` — shield SA `lightwell-shield-automation`
  (ClusterRole verified: create ANP/EgressFirewall/namespaces).
- `cluster/falco-ao-bridge.yaml` in ns `lightwell-falco`, Secret patched with the
  AO webhook SA creds, `AO_WEBHOOK_PATH=lightwell-ocp-dev-alerts`,
  `AO_INSECURE_TLS=true` (lab AO route). Running on a control-plane node.
- Falco (helm `falcosecurity/falco`, `driver.kind=modern_ebpf`) + the
  `falco/rules/lightwell-cve-shields.yaml` rules, Falcosidekick → the bridge.
  Because ocp-dev's control plane was degraded (a down master), a single Falco
  pod pinned with `nodeName` (`scratchpad .../falco-standalone.yaml`) was used
  to bypass the stuck DaemonSet controller; native Falco `http_output` posts
  straight to the bridge.

**On hammer**
- AAP K8s bearer-token credential `lightwell-ocp-dev-k8s` (id 33) →
  `https://api.ocp-dev.na-launch.com:6443`, ocp-dev SA token.
- AAP job templates (project 163, GitHub `main`): `lightwell-impact-analysis-ocp-dev`
  (175), `lightwell-deploy-shield-ocp-dev` (176), `lightwell-retire-shield-ocp-dev`
  (177) — all carry the ocp-dev credential and `enable_falco_shields: true`.
- AO workflow **Lightwell Shield Loop (ocp-dev)** (`c5c178f2`, published v1),
  webhook `lightwell-ocp-dev-alerts`, nodes call the `-ocp-dev` job templates.
  Definition: `orchestrator/shield-loop-ocp-dev.json`.

## Proven live

- **AAP(hammer) → ocp-dev shield deploy**: ANP `shield-cve-2021-44228` applied on
  ocp-dev via job 48648, ledger `shield-deployed` risk 202.5, then removed.
- **Falco-event → bridge → AO → approval → deploy**: firing the ocp-dev webhook
  and posting a Falcosidekick-shaped event to the bridge both paused the loop at
  the human gate with risk **202.5** (the new `observed`=3.0 multiplier live).

## Finish the last step (when ocp-dev control plane is healthy)

The only step blocked by ocp-dev's degraded control plane (exec/pod-create
timeouts) is the live Falco process auto-forwarding a detection. To complete it:

```bash
export KUBECONFIG=~/.kube/ocp-dev-admin.kubeconfig
# ensure the standalone Falco pod is Running (scratchpad falco-standalone.yaml)
# trigger an exploit syscall on the node Falco watches:
oc exec deploy/pay-svc -n lightwell-demo -- \
  python3 -c 'import subprocess; subprocess.run(["sh","-c","curl -s http://x"])'
# Falco fires "deserialization RCE exploitation" (tag CVE-2021-44228) ->
# http_output -> bridge -> AO lightwell-ocp-dev-alerts -> approval -> shield.
```

Then approve in AO and confirm: `oc get anp -l shield.lightwell.io/cve=CVE-2021-44228`.

## Known ocp-dev health caveat (2026-09-11)

`ocp-dev-master-0` was NotReady since 01:14 UTC; `kube-controller-manager` and
etcd were Degraded, both workers under DiskPressure. This blocked DaemonSet/
Deployment scheduling and made API writes/exec intermittently time out. The
design is cluster-agnostic; a healthy cluster runs the Falco DaemonSet normally
(`helm install ... -f cluster/falco-values.yaml`) with no `nodeName` pinning.
