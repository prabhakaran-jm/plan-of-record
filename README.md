# Plan of Record

Plan of Record checks that the Terraform plan about to run is the change a Jira
issue actually approved. It is an Atlassian Forge app with a Jira issue panel, plus a
GitHub Actions workflow that reports plan evidence to it.

## The problem

A Jira change ticket says what infrastructure may change. The Terraform plan that
runs later can differ: an extra resource, an unexpected replacement, or a plan that
changed after someone approved it. Nothing normally ties the approval to the plan.

## How it works

1. **Change contract.** On a Jira issue, user A saves a draft contract: the Terraform
   resource addresses that may change, and whether destructive actions are allowed.
2. **Two-person approval.** User B, a different Jira user with Edit issues permission,
   approves that exact contract revision against a plan fingerprint (the SHA-256 of
   the binary Terraform plan file). The app refuses self-approval. The approval is
   stored as `evidenceLevel: PROVISIONAL`, `trusted: false`, because the fingerprint
   is a claim the approver typed in.
3. **CI evidence.** A pinned GitHub Actions workflow plans Terraform, reduces the plan
   to its resource changes, and sends that reduced plan and the fingerprint to a Forge
   web trigger with a GitHub OIDC token minted for exactly that request body.
4. **Verdict.** The app checks the token, then compares the reported plan with the
   approved contract and stores one verdict per workflow run attempt. The panel's
   **Load CI evidence** button shows it.

No AI is involved in any verdict or approval decision.

## Verdicts

| Verdict | Meaning |
|---|---|
| `PASS` | Every changed resource is in scope, no prohibited destroy, and the fingerprint equals the approved one |
| `BLOCKED` | A resource outside the approved scope, or a destroy while destroy is not allowed (a replacement counts as a destroy) |
| `REAPPROVAL_REQUIRED` | In scope, but the fingerprint differs from the approved one |
| `UNKNOWN` | No usable approval, a malformed or unsupported change (for example `forget`), or anything the verifier cannot classify |

A precedence applies: `UNKNOWN`, then `BLOCKED`, then `REAPPROVAL_REQUIRED`, then
`PASS`. The workflow fails on every answer except HTTP 200 `PASS`.

## What a PASS means, and what it does not

A PASS means the pinned workflow, on a protected `main`, reported a reduced plan
within the approved scope whose fingerprint equals the one a second person
provisionally approved.

It does not mean:

- that Forge inspected the binary Terraform plan. Forge never receives it. It checks
  the producer identity, the reported plan summary and the binding to the approval;
- that `extract-plan.py` reduced the plan faithfully, or that `terraform plan` ran on
  the intended configuration;
- that the approval became trusted. A CI PASS never changes the approval, which stays
  `PROVISIONAL` and `trusted: false`.

The evidence is only as good as the workflow file on `main`, the GitHub-hosted runner
and its tools, the protection of `main`, and GitHub's OIDC signing keys. Anyone who
can change the workflow on `main` can make it report any fingerprint. The panel says:
"Evidence produced by the pinned workflow, not independently verified from the
binary plan."

## Demo scenarios and real evidence

The panel has two separate verdict displays:

- **Demo scenarios** run the verifier on three built-in synthetic plans against a
  built-in contract. They are labelled "Demo verdict" and are illustrative only.
- **CI plan evidence** shows the stored verdict from an authenticated workflow run,
  with evidence authenticity `AUTHENTICATED_OIDC` and approval origin `PROVISIONAL`
  as separate fields.

## Architecture

| Part | Role |
|---|---|
| Jira issue panel (Forge UI Kit) | Draft contract, two-person approval, demo scenarios, CI evidence view |
| Forge resolvers | `loadDraftContract`, `saveDraftContract`, `approveContract`, `loadPlanEvidence`, `verifyDemoScenario` |
| Forge static web trigger | Receives CI evidence. Static, so it can only answer with nine fixed responses and cannot send data out |
| Forge Custom Entity Store | `change-contract`, `approval` (write-once) and `plan-evidence` (write-once per run attempt) |
| GitHub Actions `plan-evidence.yml` | Plans once, prints the fingerprint, waits a fixed 10 minutes for approval, then submits |
| GitHub OIDC | Signs a token whose audience is the SHA-256 of the exact request body |
| Pinned producer config | Forge variable `POR_TRUSTED_PRODUCERS`: repository id, owner id, workflow path, `main`, `push`, GitHub-hosted runner, and GitHub's published signing keys |

The app makes no outbound network calls. GitHub's signing keys are pinned in the
configuration, not fetched; an unknown key is rejected. Re-pinning is described in
[docs/runbook-jwks-repin.md](docs/runbook-jwks-repin.md).

## Security model

- **Authentication.** RS256 only, against a pinned key. Issuer, audience, time limits
  (300 s age, 360 s lifetime, 60 s skew) and every producer claim must match exactly:
  repository and owner id, workflow path, `refs/heads/main`, event `push`, a
  GitHub-hosted runner, and `ref_protected` equal to the string `"true"`. Pull
  requests, forks and other events are rejected.
- **Binding.** The token audience is `por:v1:sha256:` plus the digest of the canonical
  request body, so a token cannot be reused for a different body.
- **Storage.** Nothing is read or written before authentication passes. Each run
  attempt gets one write-once record; an identical retry returns the stored verdict,
  a different body for the same attempt is a replay conflict. A verdict is answered
  only after it is stored.
- **Separation.** The evidence path only reads the contract and approval records. It
  never writes them.
- **Logs.** Fixed labels and allowlisted codes only. No token, claim, id, fingerprint,
  address or URL is logged.
- **Secrets.** The CI workflow holds no secret key. The trigger URL is a GitHub
  repository secret so it is masked in logs. No Terraform plan, plan JSON or state
  is uploaded, cached or committed.
- **Permissions.** Forge scopes are `storage:app` and `read:jira-work` only. The
  workflow has `contents: read` and `id-token: write` only.

## Repository layout

| Path | Contents |
|---|---|
| `forge-app/` | The Forge app: manifest, resolvers, policy and storage modules, UI Kit panel, tests |
| `forge-app/config/trusted-producers.example.json` | Placeholder shape of `POR_TRUSTED_PRODUCERS` (never read at run time) |
| `.github/workflows/plan-evidence.yml` | The pinned evidence producer |
| `scripts/extract-plan.py` | Reduces a Terraform plan and computes its fingerprint |
| `scripts/build-evidence-envelope.py` | Builds the canonical evidence body and the token audience |
| `tests/` | Python tests, the shared golden vector, and workflow context checks |
| `examples/terraform/basic/` | The one-resource Terraform configuration the workflow plans |
| `docs/runbook-jwks-repin.md` | Signing-key check and re-pin procedure |

## Development setup

Requirements: Node.js 24, Python 3, Terraform 1.17.3 (only for planning locally), the
Forge CLI, and a Jira Cloud site where you can install a development app.

```
cd forge-app
npm install
forge deploy -e development
forge install -e development --site <your-site>.atlassian.net --product jira
```

Deploying under your own Forge account requires registering your own app id
(`forge register`). The evidence path also needs: the `POR_TRUSTED_PRODUCERS`
variable (`forge variables set`, then redeploy), a web trigger URL
(`forge webtrigger create`), and in GitHub the `POR_EVIDENCE_URL` secret and the
`POR_ISSUE_ID`, `POR_CONTRACT_REVISION` and `POR_SUBMIT_EVIDENCE` variables.

## Running the tests

```
cd forge-app && npm install && node --test "tests/*.test.mjs"
cd forge-app && npm run lint && forge lint
python3 -m pytest tests/ -q        # from the repository root
```

The JavaScript tests use an in-memory storage mock and locally generated RSA keys.
They need no network, Jira site or GitHub token.

## Computing a plan fingerprint

```
terraform plan -out=plan.tfplan
terraform show -json plan.tfplan > plan.tfplan.json
python3 scripts/extract-plan.py --plan plan.tfplan --json plan.tfplan.json --output reduced-plan.json
```

`planFingerprint` in `reduced-plan.json` is the SHA-256 of the binary plan file.
Terraform writes the creation time into every plan file, so each plan has its own
fingerprint; that is why the workflow plans once and holds the plan during the
approval window. Plan files, JSON plans and reduced output are ignored by Git.

See [JUDGING.md](JUDGING.md) for the review walkthrough and
[forge-app/README.md](forge-app/README.md) for the app's internals.
