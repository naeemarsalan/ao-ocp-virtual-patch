# Falco behavioral shields for Lightwell

Falco is the **runtime eyes** for Shield & Fix. RHACS says "you're vulnerable"
and the risk score guesses at exposure; Falco reports what is *actually
happening* on the workload right now. It closes three gaps in the loop:

1. **Exploitation as a trigger.** When Falco sees exploit behavior (a Java
   process spawning a shell, a web tier reading `/etc/shadow`, unexpected
   outbound egress), the loop fires with `exploit_status: observed` — the
   highest risk multiplier (3.0, above "public exploit exists"). "Patch this
   week" becomes "shield this minute."
2. **Runtime-backed verification.** Falco keeps watching after the shield lands
   and after the fix ships. No exploit events for N days = runtime evidence the
   fix holds (`retire-shield` reads this as a second verifier). Still seeing
   events behind a shield = the shield is ineffective, escalate.
3. **Safe policy-from-CVE generation.** A CWE class maps to a load-tested Falco
   rule *template* (`templates.yml`); the CVE metadata fills the parameters. We
   generate **YAML, not kernel code** — Falco owns the verified eBPF probe.

Falco **detects**; it does not block. Blocking is the network/eBPF shield the
loop deploys in response. That separation is deliberate: detection is cheap and
reversible, blocking is gated and audited.

## Files

- `rules/lightwell-cve-shields.yaml` — the CVE-tagged detection rules. Each rule
  carries its `CVE-…` and `CWE-…` tags; the bridge reads them to set `alert.cve`.
- `templates.yml` — CWE → rule-template map (the generation mechanism).
- `../cluster/falco-values.yaml` — Helm values (modern eBPF, Falcosidekick).
- `../cluster/falco-ao-bridge.yaml` — the token-minting bridge that forwards
  Falco events into the Shield Loop and answers the retirement verifier.

## Why a bridge (and not Falcosidekick straight to AO)

AO webhooks need a service-account bearer token that expires every 900s.
Falcosidekick can only send a static header. The bridge mints and caches the
token, maps the Falco event into the same `alert.*` contract the ACS path uses,
and forwards it — so **no new AO workflow is needed**; Falco reuses the deployed
Shield Loop.

## Install (hammer)

```bash
helm repo add falcosecurity https://falcosecurity.github.io/charts && helm repo update
oc apply -f cluster/falco-ao-bridge.yaml          # bridge + namespace
oc -n lightwell-falco set data secret/falco-ao-bridge-creds \
   AO_URL=... AO_CLIENT_ID=... AO_CLIENT_SECRET=...   # from demo/.env
oc adm policy add-scc-to-user privileged -z falco -n lightwell-falco
helm install falco falcosecurity/falco -n lightwell-falco -f cluster/falco-values.yaml
```

## Try it without installing Falco

The bridge normalizes Falco into the loop's alert contract, so you can exercise
the whole path by firing that normalized shape at the deployed loop:

```bash
source demo/.env
demo/demo.sh exploit CVE-2021-44228   # observed exploitation -> shield
```

## Falco vs RHACS

RHACS Collector is also an eBPF runtime sensor (supported, with baselines).
Falco's edge is the open, community rules language, cosign-signed OCI rule
distribution (`falcoctl artifact follow`), and that many Lightwell Network-tier
customers already run it without RHACS. Both feed the same AO webhook.
