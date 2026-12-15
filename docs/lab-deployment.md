# Lab deployment record

State of the `hammer` lab, verified end to end on 2026-08-31. It predates the
changes that added RHACS stream parsing, namespace checks and break-glass
retirement; those are covered by `tests/`, not yet by a live run. The second
cluster is covered in [ocp-dev-falco-runbook.md](ocp-dev-falco-runbook.md).

Run: test alert → impact analysis (risk 117.6) → approval → ANP
`shield-cve-2026-77777` applied → remediation event → shield removed. Also
checked: a low-risk alert stops at the gate, a rejected approval deploys nothing,
and a sweep with nothing expired touches nothing.

- **AO** project `lightwell-shield` (`1ece68b8`): Shield Loop `40472fcf` (v6),
  Retirement `a0bdbdcc` (v3, with the 6-hour sweep).
- **AAP** (org Default): project `lightwell-shield` (#163, this repo), job
  templates #164, #165 and #166, inventory `lightwell-localhost` (#13),
  Kubernetes credential `lightwell-hammer-k8s`.
- **AO to AAP**: credential `lightwell-aap-admin` (`fdb7657a`), global AAP
  integration `14650de2`.
- **Webhook caller**: service account `lightwell-acs-webhook` (`4626f4c4`),
  `client_credentials` grant, form-encoded, at `POST /api/v1/auth/token`.
- **SSRF allowlist** for the AAP host: `spec.workflowHttpRequestAllowedHosts` on
  the AO CR, plus `APP_INTEGRATION_URL_ALLOWED_HOSTS` on the worker deployment.

## AO workflow syntax

- Expressions: `${trigger.*}` and `${<node_id>.artifacts.*}`.
- Condition edges need `from_port: "true"` or `"false"`; approval edges need
  `from_port: "approved"`.
- The approval node exposes the approver as `decided_by`.
