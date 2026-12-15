# Virtual patching

A virtual patch stops a vulnerability from being exploited without changing the
vulnerable code. The flaw is still there; the path to it, or the path out of it,
is closed. It buys time for the real fix. It never replaces it.

## Why bother

A CVE becomes public on day 0. The real fix then has to be released, rebuilt
into your images, tested, approved and rolled out. Attackers do not wait for
that. A virtual patch covers the gap:

```
 CVE public          shield up                        fix deployed   shield down
     |-------------------|---------------------------------|--------------|
       exposed (minutes)    contained, still vulnerable       fixed
```

It is worth doing only if it is faster than patching, safer than an emergency
release, and removed afterwards. Each stage of the loop in this repo exists for
one of those three reasons.

## Kinds of virtual patch

| Kind | How it stops the attack | Cost to normal traffic | In this repo |
|---|---|---|---|
| Request filtering (WAF, IPS) | Inspects each request and drops the ones matching the exploit | Near zero if the signature is right | No |
| Network containment | Cuts who can reach the workload, or where it can connect | High: blocks good and bad traffic alike | **Yes** |
| Kernel filtering (eBPF/XDP) | Drops matching packets before the network stack sees them | Low, if the pattern is visible at packet level | Role only; no bytecode exists yet |
| Configuration change | Turns off the vulnerable feature | Depends on the feature | No |

In WAF and IPS products, "virtual patch" usually means the first row. **This repo
does the second.** Its shields never look at a request. They are the same for
every CVE; only the name, labels and target namespaces differ. What the loop adds
is speed, risk-based gating, an audit trail and a defined end.

## The two shields

### `egress-deny`: the workload keeps serving but cannot call out

One OVN-Kubernetes `EgressFirewall` per affected namespace. It allows
`cdn.redhat.com` and `registry.redhat.io` and denies the rest of `0.0.0.0/0`.

- **Stops:** second-stage downloads, reverse shells, command-and-control and
  exfiltration to anywhere outside the cluster.
- **Does not stop:** the exploit request itself, or connections to other pods.
- **Breaks:** every outside dependency, such as payment APIs, SMTP, external
  identity providers and databases, and off-cluster telemetry.
- **Gate:** auto-approved at risk 50 or above, otherwise a human. If your
  internal workloads depend on outside services, take it out of
  `auto_approve_shield_types`.

### `admin-network-policy-isolate`: nothing in the cluster can reach the workload

One cluster-scoped `AdminNetworkPolicy` denying ingress from pods in every
namespace.

- **Stops:** lateral movement to the workload, and attacks that arrive from
  another pod.
- **Does not stop:** anything outbound, or anything already running inside.
- **Breaks:** Routes, where the router is matched by the policy; Prometheus
  scrapes; and traffic between pods *within* the shielded namespaces. Treat it
  as taking the service offline.
- **Check first:** on clusters whose router uses host networking, router traffic
  may not match the policy, so outside requests may still arrive.
- **Gate:** a human, unless you turn on `auto_approve_on_observed_exploit`.

## What each shield does for a class of CVE

| CVE class | Example | `isolate` | `egress-deny` |
|---|---|---|---|
| RCE that calls back out | Log4Shell, CVE-2021-44228 | No effect on the callback | **Contains it**: the callback and exfiltration fail if the target is outside the cluster |
| RCE in a normal request | Spring4Shell, CVE-2022-22965 | Only by taking the service offline | Limits what the attacker can do next |
| Attack from another pod | Unauthenticated internal admin API | **Blocks it** | No effect |
| Protocol-level denial of service | HTTP/2 Rapid Reset, CVE-2023-44487 | Only by taking the service offline | No effect |
| Container escape, kernel bug | runc, CVE-2024-21626 | No effect | No effect |

Nothing here helps with the last row, because no packet is involved. For those,
patch the node or move the workload.

## How the loop picks one, and where that falls short

Selection uses exposure alone:

- any affected workload is external: `admin-network-policy-isolate`
- otherwise: `egress-deny`

**This is the wrong choice for an externally exposed callback CVE.** Log4Shell
on a public service gets `isolate`, which leaves the outbound callback open;
`egress-deny` is the shield that would contain it. Until selection considers how
the CVE is exploited, the approver should check the shield type against the table
above. Rejecting the request and applying an egress policy by hand is a
legitimate answer.

## Life of a shield

1. **Detect.** RHACS reports a CVE, or Falco sees exploit-like behaviour.
2. **Score.** CVSS × exploitability × exposure × tier. Below 20, no shield.
3. **Gate.** A person sees the CVE, score, shield type and affected namespaces.
   No answer in four hours means no.
4. **Apply.** Platform namespaces are always refused. So is a namespace whose
   `EgressFirewall` belongs to someone else, or to another CVE's shield.
5. **Record.** Who approved what, when, for which namespaces.
6. **Retire.** Only after a `deployed` remediation event, and only if RHACS (when
   connected) finds no vulnerable workload and Falco (when enabled) has been
   quiet. All of these checks run before anything is deleted.
7. **Escalate.** A shield older than 30 days is written to the ledger as overdue.
   It is not removed: expiry does not make the workload safe.

## What the ledger proves

A `shield-deployed` entry means the API server accepted the object. It does not
mean traffic was tested. For audit evidence, probe the path and keep the result:

```bash
# egress-deny: should time out
oc -n <namespace> exec deploy/<app> -- curl -sS -m 5 https://example.com
# isolate: should time out
oc -n <another-namespace> exec deploy/<app> -- curl -sS -m 5 http://<service>.<namespace>.svc:<port>
```

`shield-retired` entries carry how the fix was verified. `unverified-no-acs`
means nobody checked beyond the remediation event.

## Not built yet

- Choosing the shield by how the CVE is exploited, or layering both.
- Exemptions in `isolate` for monitoring and same-namespace traffic.
- Reading back policy status or probing traffic after applying.
- Request-level filtering, and any eBPF bytecode.
