# Reviewing Plan of Record

Plan of Record ties a Jira change approval to the Terraform plan that CI is about to
run. It is for teams that approve infrastructure changes in Jira and run Terraform in
GitHub Actions. See the [README](README.md) for the design and the security model.

## What you can check, and how

| What | How | Access needed |
|---|---|---|
| Demo verdicts, drafts, self-approval refusal, "no CI evidence" | [Install on your own Jira site](#install-on-your-own-jira-site) | A Jira Cloud site where you are an admin |
| Two-person provisional approval | Same install, with a second user | Two Jira users on that site |
| A real authenticated CI PASS | The [recorded demonstration](#recorded-demonstration-por-3) (video and the details below) | None. The live site and repository are private |
| All verification logic, including every CI verdict | [Local tests](#option-b-local-review-no-access-needed) | Node.js 24 and Python 3 |

An authenticated CI PASS cannot be produced on a fresh installation. It needs the
developer's pinned GitHub producer configuration, a trigger URL created for that
installation, and a CI run bound to an issue on that site. Production installations
have no producer configuration, so the CI evidence section shows that no evidence has
been received.

Support and privacy: <https://github.com/prabhakaran-jm/plan-of-record-support>
([SUPPORT.md](https://github.com/prabhakaran-jm/plan-of-record-support/blob/master/SUPPORT.md),
[PRIVACY.md](https://github.com/prabhakaran-jm/plan-of-record-support/blob/master/PRIVACY.md)).

## Install on your own Jira site

Installation link (production, version 2.0.0):

<https://developer.atlassian.com/console/install/9f42587b-ad27-4434-8ddb-3d97db3a01b5?signature=AYABeM8xWYlKGoUMCau%2BnKHeKYAAAAADAAdhd3Mta21zAEthcm46YXdzOmttczp1cy13ZXN0LTI6NzA5NTg3ODM1MjQzOmtleS83MDVlZDY3MC1mNTdjLTQxYjUtOWY5Yi1lM2YyZGNjMTQ2ZTcAuAECAQB4CxqLTo9l4lqXuFjNim1xJM%2Bp%2F3TVP9xHS2BrU5DRRucBmQZeqYOkuO%2FtKc8DFc8%2BVAAAAH4wfAYJKoZIhvcNAQcGoG8wbQIBADBoBgkqhkiG9w0BBwEwHgYJYIZIAWUDBAEuMBEEDIKZOxZh8OVHsF0x7QIBEIA7lDGnWkwN6fjkpcQWKR3fkLaScEkacUXFUCGYVD3vKdSv3yyAzMUZmDdyVHSH%2FTTGbfKWYxY5QGLvZScAB2F3cy1rbXMAS2Fybjphd3M6a21zOmV1LXdlc3QtMTo3MDk1ODc4MzUyNDM6a2V5LzQ2MzBjZTZiLTAwYzMtNGRlMi04NzdiLTYyN2UyMDYwZTVjYwC4AQICAHi9bVMAkme4qVQX1fQHo6ePw3H40A7cGfz7yrmSfBWMXgHN4mTsr2XE65xSf5l0CNCVAAAAfjB8BgkqhkiG9w0BBwagbzBtAgEAMGgGCSqGSIb3DQEHATAeBglghkgBZQMEAS4wEQQMh2ShN1rT2piTInA2AgEQgDuDE4C4j%2FA8XtLrNiIeAtXQLgr33r36LylYozsq1lY%2BwzsPZKJGNgf5fxJeERirDquAozivaCqXwDhEJQAHYXdzLWttcwBLYXJuOmF3czprbXM6dXMtZWFzdC0xOjcwOTU4NzgzNTI0MzprZXkvNmMxMjBiYTAtNGNkNS00OTg1LWI4MmUtNDBhMDQ5NTJjYzU3ALgBAgIAeDYASx0XCjkny4iLV6vz%2BKtEGSGT6kdt0QRpkn6D%2FlVEAStEQ%2F815onCW%2BKmiMBChCAAAAB%2BMHwGCSqGSIb3DQEHBqBvMG0CAQAwaAYJKoZIhvcNAQcBMB4GCWCGSAFlAwQBLjARBAwUFg9b5fgrqtvuLUACARCAO1fDoI8LIwSMr4SnkTDOQjM%2FQj0a4i%2BTUXSAMvqqAlXAig7PWJw%2B5cRjyknc8lBbJ0KCCQ3%2BgjXNl88VAgAAAAAMAAAQAAAAAAAAAAAAAAAAANq%2Bw57%2BA8e24cilyPcT%2Buf%2F%2F%2F%2F%2FAAAAAQAAAAAAAAAAAAAAAQAAADISdAA6dw1cAp167NzXidi6NOl0kKNXv89PMrTkaTg0Qj2JfD0oP%2Bd%2FBSgzY7wALIVqv6ysSf8sN0L3FeOqtTqIyiA%3D&product=jira>

1. Sign in as a **site admin** of a Jira Cloud site you control.
2. Open the installation link. The page shows Plan of Record by Prabhakaran Jayaraman
   Masani and the permissions it requests:
   - `storage:app`: store contracts, approvals and evidence in the app's own storage;
   - `read:jira-work`: check, as the current user, that they can view the issue.
   The app requests no other scope and makes no outbound network calls.
3. Choose your site, select Jira, and click **Install**.
4. Create a disposable issue in any project (for example "Plan of Record review").
5. Open the issue. The **plan-of-record** panel appears on the issue. The first load
   can take a few seconds.

### Tests on a fresh installation

These are the checks the owner ran on a fresh site
(`plan-of-record-judge-test.atlassian.net`, issue KAN-1) with production 2.0.0. All
seven passed.

| # | Do this | Expect |
|---|---|---|
| 1 | Install from the link as site admin | Consent shows only `storage:app` and `read:jira-work`; installation succeeds |
| 2 | Open the disposable issue | The **plan-of-record** panel appears with no error |
| 3 | Under **Demo scenarios**, click each button | **Demo verdict**: Approved update `PASS`, Unexpected replacement `BLOCKED`, Changed plan `REAPPROVAL_REQUIRED` |
| 4 | Under **Draft contract**, click **Save Draft**, then **Load Draft** | Stored status `DRAFT`, Revision 1, destructive operations not allowed, scope `terraform_data.approved_change` |
| 5 | Paste any 64-character lowercase hex value and click **Approve (provisional)** as the same user | Refused: *Not permitted to approve this change* |
| 6 | Under **CI plan evidence**, click **Load CI evidence** | *No CI evidence has been received for this issue revision yet.* |
| 7 | Check that no verdict appears in the CI evidence section | No PASS or any other CI verdict; the demo verdict stays in the demo section |

A 64-character value for test 5: `printf 'review-plan' | sha256sum | cut -d' ' -f1`.

### Two-person approval (needs a second user)

1. Invite a second user who can edit issues in the project.
2. As that second user, open the same issue, click **Load Draft**, paste the same
   fingerprint and click **Approve (provisional)**.
3. Expect `APPROVED`, `PROVISIONAL`, Bound revision 1, the fingerprint, and
   **Trusted: false**. **Approve** is then disabled.
4. **Save Draft** is now refused: an approved contract cannot be edited.

The approval stays `PROVISIONAL` and `trusted: false` whatever happens later. A CI
PASS never changes it.

## Recorded demonstration (POR-3)

The authenticated CI PASS was produced on the developer's private development site.
The site and the GitHub repository are not public, so this section describes the
result; the demonstration video shows it.

## Option A: live demonstration on POR-3 (authorised access)

Only for people the owner has invited to `one-atlas-hpzd.atlassian.net` (anonymous
requests return 404) and, for the run log, to the private repository
`prabhakaran-jm/plan-of-record`.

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

### What the two demonstrations prove

| | Fresh installation (you) | Recorded POR-3 demonstration |
|---|---|---|
| Panel, demo verdicts, drafts | Yes | Yes |
| Self-approval refused, two-person approval | Yes (second user for the approval) | Yes |
| Authenticated CI evidence (`AUTHENTICATED_OIDC`) | No: no producer is configured | Yes: run 50101532092 attempt 2, HTTP 200 PASS |
| Approval stays `PROVISIONAL` after a CI PASS | Not applicable | Yes |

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
| The installation link says you cannot install | You must be a site admin of the target site |
| The consent screen lists other scopes | Stop and report it: the app requests only `storage:app` and `read:jira-work` |
| `forge lint` is unavailable | It needs the Forge CLI; the unit tests do not |
