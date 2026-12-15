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
  Runs as the normal DaemonSet on every node. (While ocp-dev's control plane
  was degraded, a temporary `nodeName`-pinned Falco pod stood in for the stuck
  DaemonSet; it was removed once the cluster recovered — see below.)

**On hammer**
- AAP K8s bearer-token credential `lightwell-ocp-dev-k8s` (id 33) →
  `https://api.ocp-dev.na-launch.com:6443`, ocp-dev SA token.
- AAP job templates (project 163, GitHub `main`): `lightwell-impact-analysis-ocp-dev`
  (175), `lightwell-deploy-shield-ocp-dev` (176), `lightwell-retire-shield-ocp-dev`
  (177) — all carry the ocp-dev credential and `enable_falco_shields: true`.
- AO workflow **Lightwell Shield Loop (ocp-dev)** (`c5c178f2`, published v1),
  webhook `lightwell-ocp-dev-alerts`, nodes call the `-ocp-dev` job templates.
  Definition: `orchestrator/shield-loop-ocp-dev.json`.

## Not deployed yet

`orchestrator/shield-retire-ocp-dev.json` (webhook
`lightwell-ocp-dev-remediation-events`, job template 177) still has to be
imported into AO. Until then ocp-dev shields are retired by launching 177 by
hand with `cve_id` and `remediation_status: deployed`. The hammer retirement
workflow cannot see them; it records `no-shield-found`.

## Proven live

- **AAP(hammer) → ocp-dev shield deploy**: ANP `shield-cve-2021-44228` applied on
  ocp-dev via job 48648, ledger `shield-deployed` risk 202.5, then removed.
- **Falco-event → bridge → AO → approval → deploy**: firing the ocp-dev webhook
  and posting a Falcosidekick-shaped event to the bridge both paused the loop at
  the human gate with risk **202.5** (the new `observed`=3.0 multiplier live).

- **Live Falco → shield, end to end**: a harmless `python3 → sh → curl` exec on
  ocp-dev was caught by Falco (eBPF), auto-forwarded via the bridge
  (`/events/CVE-2021-44228` count 1) to AO execution `a12ce6f9`, paused at
  approval `7997ca3f` (risk 202.5), approved, and AAP JT 176 applied
  `shield-cve-2021-44228` on ocp-dev (ledger `approved_by: admin`). Shield
  then removed.

## Re-run the live proof

```bash
export KUBECONFIG=~/.kube/ocp-dev-admin.kubeconfig
# trigger an exploit-shaped syscall chain on any node Falco watches:
oc exec deploy/pay-svc -n lightwell-demo -- \
  python3 -c 'import subprocess; subprocess.run(["sh","-c","curl -s http://x"])'
# Falco fires "deserialization RCE exploitation" (tag CVE-2021-44228) ->
# Falcosidekick -> bridge -> AO lightwell-ocp-dev-alerts -> approval -> shield.
```

Then approve in AO and confirm: `oc get anp -l shield.lightwell.io/cve=CVE-2021-44228`.

## ocp-dev health incident and recovery (2026-09-11)

Symptoms: masters flapping NotReady, `kube-controller-manager`/etcd Degraded,
both workers under DiskPressure, ~1800 evicted pods. Root causes:

- Masters were `u1.xlarge` (4 vCPU / 16Gi) — memory-starved (kswapd thrashing,
  load 25–40, etcd health checks timing out). **Fix:** resized all three master
  VMs (KubeVirt, ns `anaeem-dev` on the virt cluster) to `u1.2xlarge`
  (8 vCPU / 32Gi), rolled one at a time waiting for etcd 3/3 between each.
- Prometheus (`openshift-monitoring`) stores its TSDB on an emptyDir with no
  size cap; each replica had grown to ~58Gi and filled `/var` on both workers.
  **Fix:** `cluster-monitoring-config` now sets `prometheusK8s.retention: 7d`
  and `retentionSize: 15GB`; the pods were recreated to reclaim the disk, and
  failed/evicted pods were purged cluster-wide.

Open item: `ocp-dev-master-1` froze once more ~15 min after its 32Gi restart
(journal simply stops; ICMP still answered, SSH/console dead — no OOM or
hung-task lines). Pattern points at the hypervisor/iSCSI layer, not the guest.
`logSerialConsole: true` is now set on all three masters so the next freeze
leaves a console log in the virt-launcher pod.

Ops handles for next time:

```bash
# hung ocp-dev node -> hard-restart its VM
virtctl --kubeconfig ~/.kube/config restart -n anaeem-dev ocp-dev-master-2
# move a VM off a saturated hypervisor (host 80-18 is full on br1 bridge slots)
virtctl --kubeconfig ~/.kube/config migrate -n anaeem-dev ocp-dev-master-1 \
  --addedNodeSelector kubernetes.io/hostname=ec-f4-bb-ed-07-a8
# clear evicted pod debris
oc delete pods -A --field-selector status.phase=Failed
```
