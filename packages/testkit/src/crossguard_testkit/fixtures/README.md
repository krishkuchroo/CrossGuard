# Fixtures

**Every file here is a hand-written placeholder.** None was produced by the real tool or service.

| Path | Stands in for | To be replaced by |
|---|---|---|
| `sarif/gitleaks.sarif.json` | Gitleaks SARIF output | a recording from the pinned Gitleaks |
| `sarif/semgrep.sarif.json` | Semgrep SARIF output | a recording from the pinned Semgrep and rule set |
| `sarif/bandit.sarif.json` | Bandit SARIF output | a recording from the pinned Bandit |
| `sarif/osv-scanner.sarif.json` | OSV-Scanner SARIF output | a recording from the pinned OSV-Scanner |
| `webhooks/pull_request_opened.json` | a GitHub `pull_request` webhook delivery | a delivery recorded from the demo repository |
| `manifests/security-arch.example.yaml` | a target repository's `security-arch.yaml` | the complete manifest that ships with the demo application |

The SARIF files follow the SARIF 2.1.0 shape but carry only the fields a first adapter needs, and each
is marked with `"placeholder": true` under `runs[0].properties`. Tool versions, rule ids and messages are
illustrative. The secret in the Gitleaks fixture is a made-up string, not a credential.
