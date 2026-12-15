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
   and after the fix ships. With
   `enable_falco_shields: true`, `retire-shield` refuses to remove a shield if
   Falco saw the exploit within `falco_quiet_hours` (24). Silence is recorded as
   `falco-quiet` only if the bridge has been up that long; its counters live in
   memory and reset on restart.
3. **Rules without kernel code.** Each rule covers a weakness class and is plain
   YAML; Falco owns the eBPF probe. Rules are written by hand today.

Falco **detects**; it does not block. Blocking is the network/eBPF shield the
loop deploys in response. That separation is deliberate: detection is cheap and
reversible, blocking is gated and audited.

## Files

- `rules/lightwell-cve-shields.yaml` — the detection rules. Only a rule with a
  `CVE-…` tag starts the loop; today that is the Log4Shell one. Tag the others
  with a CVE you are exposed to when you want them to.
- `rules/lightwell-shield-tamper.yaml` — reports shields changed by hand. Needs
  the k8saudit plugin, which the Helm values here do not set up.
- `templates.yml` — design sketch of a CWE → rule map. Nothing loads it.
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
BRIDGE_TOKEN=$(openssl rand -hex 32)                 # shared by Falcosidekick and the bridge
helm repo add falcosecurity https://falcosecurity.github.io/charts && helm repo update
oc apply -f cluster/falco-ao-bridge.yaml          # bridge + namespace
oc -n lightwell-falco set data secret/falco-ao-bridge-creds \
   AO_URL=... AO_CLIENT_ID=... AO_CLIENT_SECRET=... BRIDGE_TOKEN="$BRIDGE_TOKEN"
oc -n lightwell-falco rollout restart deploy/falco-ao-bridge
oc adm policy add-scc-to-user privileged -z falco -n lightwell-falco
helm install falco falcosecurity/falco -n lightwell-falco -f cluster/falco-values.yaml \
  --set-file 'customRules.lightwell-cve-shields\.yaml=falco/rules/lightwell-cve-shields.yaml' \
  --set "falcosidekick.config.webhook.customHeaders=X-Bridge-Token:$BRIDGE_TOKEN"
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
