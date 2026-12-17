# Reviewing Plan of Record

Plan of Record ties a Jira change approval to the Terraform plan that CI is about to
run. It is for teams that approve infrastructure changes in Jira and run Terraform in
GitHub Actions. See the [README](README.md) for the design and the security model.

## Access

- The Jira site `one-atlas-hpzd.atlassian.net` and issue **POR-3** are on a private
  development site. They need an account invited by the owner. Anonymous requests
  return 404.
- The GitHub repository `prabhakaran-jm/plan-of-record` is **private**. The workflow
  run below is visible only to people the owner grants access.
- If you have no access, use [Option B](#option-b-local-review-no-access-needed). It
  runs the full verification code locally, with no Jira site, GitHub token or network.

## Option A: live demonstration on POR-3 (authorised access)

This shows a real authenticated CI result that is already stored. It changes nothing.

1. Sign in to `https://one-atlas-hpzd.atlassian.net` with the account the owner gave
   you, and open issue **POR-3**.
2. Find the **plan-of-record** panel on the issue (on the right side or under the
   issue's apps area). Wait for it to load.
3. Under **CI plan evidence**, read the notice: the evidence is authenticated using the
   pinned GitHub Actions workflow, and Forge does not independently inspect the binary
   Terraform plan.
4. Click **Load CI evidence**. Expect:

| Field | Expected |
|---|---|
| Verdict | `PASS` |
| Evidence authenticity | `AUTHENTICATED_OIDC` |
| Approval origin | `PROVISIONAL (a human claim about a plan fingerprint)` |
| Assurance | Authenticated CI evidence against a provisional approval |
| Contract revision | `1` |
| Run id / Run attempt | `50101532092` / `2` |
| Commit | `34e4bfb32164a7cccb158ec3e42a9e5cb32266f7` |
| Findings | No findings reported |

   The panel also shows the residual-trust sentence and that a PASS does not mean the
   plan is safe.

5. Optional, with repository access: the run is
   `https://github.com/prabhakaran-jm/plan-of-record/actions/runs/50101532092`
   (attempt 2). Its log shows the fingerprint, the 10-minute approval window,
   `PLAN_UNCHANGED=true`, a `CLAIM_CHECK` line and
   `EVIDENCE_RESPONSE: status=200 body={"verdict":"PASS"}`.

Do not click **Save Draft** or **Approve** on POR-3. Its contract is approved and
cannot be changed; saving is refused.

### How POR-3 got its PASS

1. User A created POR-3 and clicked **Save Draft**: scope
   `terraform_data.approved_change`, destroy not allowed, revision 1.
2. The owner set the GitHub variables for issue id 66434 and revision 1 and enabled
   submission.
3. The workflow planned the example once and printed the fingerprint, then waited ten
   minutes.
4. User B, a different account, pasted that fingerprint and clicked **Approve
   (provisional)** within the window. The app refuses approval by user A.
5. The workflow re-hashed the same saved plan, built the evidence body, requested a
   GitHub OIDC token for that body, and sent it. Forge checked the token, compared the
   plan with the approval, stored PASS and answered HTTP 200.
6. Submission was then disabled again (`POR_SUBMIT_EVIDENCE` deleted).

## Demo scenarios (any issue with the app)

The **Demo scenarios** buttons run the verifier on built-in synthetic plans against a
built-in contract. They do not read your contract or any CI evidence, and the result is
labelled **Demo verdict**.

| Button | Demo verdict |
|---|---|
| Approved update | `PASS` |
| Unexpected replacement | `BLOCKED` (out of scope and destructive) |
| Changed plan | `REAPPROVAL_REQUIRED` |

A demo verdict is illustrative. It is shown in the demo section only and is never a CI
verdict.

## Other CI verdicts

These are produced by the same evidence path and covered by tests (Option B). Only
PASS was run live.

| Situation | CI verdict | Workflow result |
|---|---|---|
| A resource outside the approved scope, or a destroy (including a replacement) while not allowed | `BLOCKED` | fails |
| In scope, but the approved fingerprint is from a different plan | `REAPPROVAL_REQUIRED` | fails |
| No approval for that revision, or an action such as `forget` | `UNKNOWN` | fails |
| Token not signed by a pinned GitHub key | `unauthenticated` (HTTP 401) | fails |
| Pull request, other branch, unprotected branch or other repository | `wrong-producer` (HTTP 403) | fails |

## Option B: local review (no access needed)

Requirements: Node.js 24 and Python 3. Terraform is not needed.

```
cd forge-app
npm install
node --test "tests/*.test.mjs"     # 460 tests
npm run lint
cd ..
python3 -m pytest tests/ -q          # 61 tests
```

What to look at:

| Test file | Shows |
|---|---|
| `forge-app/tests/evidenceTrigger.test.mjs` | Every handler answer: PASS, BLOCKED, REAPPROVAL_REQUIRED, UNKNOWN, unauthenticated, wrong-producer, malformed, replay, storage failure |
| `forge-app/tests/evidenceProperties.test.mjs` | Randomised properties: no storage before authentication, replay safety, PASS only after a stored record, the approval never elevated |
| `forge-app/tests/jwtObservedShape.test.mjs` | A synthetic token with the exact header and claims GitHub was observed to send |
| `forge-app/tests/approve.test.mjs` | Two-person approval and self-approval refusal |
| `forge-app/tests/panelCopy.test.mjs`, `evidenceUi.test.mjs` | Panel wording; demo verdicts are kept apart from CI verdicts |
| `tests/test_build_evidence_envelope.py` | The Python builder and the JS validator agree on one shared golden vector |
| `tests/test_workflow_contexts.py` | Workflow expressions use only contexts GitHub allows |

All tests use locally generated RSA keys and an in-memory store. No real token or URL
is included anywhere in the repository.

## Architecture and security boundaries

- **Forge app:** issue panel, resolvers, a static web trigger and three Custom
  Entities. Scopes `storage:app` and `read:jira-work`. No outbound network access.
- **GitHub Actions:** one workflow on `push` to `main`, `contents: read` and
  `id-token: write`, actions pinned by commit, a GitHub-hosted runner. No artifacts or
  cache.
- **Trust boundary:** Forge accepts evidence only from the pinned repository, workflow
  path, branch, event and runner, signed by a pinned GitHub key. It trusts that
  workflow's report of the plan. It does not inspect the binary plan, and the approval
  stays `PROVISIONAL`.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| Panel shows "No CI evidence has been received for this issue revision yet." | Wrong issue, or the contract revision has no evidence |
| "Evidence could not be loaded." | A storage error or an inconsistent record. The panel never shows a verdict in that case |
| "You do not have permission to view this issue." | Your account cannot view the issue |
| The panel is missing | The app is not installed on that site, or the page needs a reload |
| An old "DEMO MODE" banner appears | The browser has a cached panel from before version 3.8.0. Reload |
| `npm install` fails | Use Node.js 24 |
| `forge lint` is unavailable | It needs the Forge CLI; the unit tests do not |
