# Plan of Record: Forge app

A Jira issue panel (UI Kit, `nodejs24.x`) with four backend resolvers, one demo
resolver and one static web trigger. See the [repository README](../README.md) for
the overview and [JUDGING.md](../JUDGING.md) for the review walkthrough.

## Resolvers

| Resolver | What it does |
|---|---|
| `loadDraftContract` | Reads the contract for the current issue. Never writes. |
| `saveDraftContract` | Creates or updates the DRAFT contract for the current issue |
| `approveContract` | Approves the current DRAFT revision, binding a fingerprint claim |
| `loadPlanEvidence` | Reads the latest stored CI evidence for the current issue revision. Never writes. |
| `verifyDemoScenario` | Runs the deterministic verifier on three built-in synthetic plans |

## Evidence web trigger

`plan-evidence-trigger` is a static web trigger handled by `index.evidenceHandler`
(`src/resolvers/evidenceTrigger.mjs`). It authenticates the GitHub OIDC token against
the pinned `POR_TRUSTED_PRODUCERS` configuration before any storage access, then
stores one write-once `plan-evidence` record per run attempt and answers with one of
nine fixed outputs. It reads the `change-contract` and `approval` records and never
writes them.

The issue id and the acting user always come from the trusted Forge context. The
client never supplies an issue id, account id, status, verdict or storage key.

## Approval rules

All of these are enforced in the backend:

- The approver needs the Jira **Edit issues** permission on the issue, checked
  as the current user. This is an application approval policy; Jira does not
  itself designate the user as a change approver.
- The approver must be a **different person** from the draft's author.
  Self-approval is always refused.
- The approver must send the exact DRAFT revision they reviewed. A revision that
  changed in the meantime is refused.
- The fingerprint must be a 64-character lowercase hex SHA-256 digest.
- A revision can be approved only once. After approval the contract cannot be
  edited.

The panel disables **Approve** once a contract is approved. That is a convenience
only; the backend refuses a repeat approval regardless.

## Storage and concurrency

Data lives in three Forge Custom Entities, declared in `manifest.yml`:

- `change-contract`, keyed by issue id: the draft scope, policy, revision,
  author, last editor and, once approved, a pointer to the approval.
- `approval`, keyed by issue id and revision: the immutable approval record.
- `plan-evidence`: one write-once record per CI run attempt, plus a latest pointer
  per issue revision for the panel.

Every write is a conditional transaction:

- **Create** succeeds only if no contract exists yet.
- **Update** succeeds only if the stored revision and `DRAFT` status still match.
- **Approve** writes the draft update and the approval record in one atomic
  transaction. It succeeds only if the draft is still that exact `DRAFT`
  revision and no approval record exists for it.

A failed condition returns `CONDITIONAL_CHECK_FAILED` (HTTP 400). The app reports
it as `STALE_REVISION`, `CONFLICT` or `ALREADY_APPROVED`. Any other storage error
is reported as `STORAGE_ERROR` and is never treated as a conflict.

Custom Entity attributes cannot be removed or retyped after deployment.
`tests/schemaConsistency.test.mjs` checks that every persisted field is declared
with a matching type.

## Legacy drafts

Drafts saved before M3.3 used the plain key-value store and have no recorded
author. They are shown read-only and cannot be approved. Saving one again
migrates it: the new record is read back and compared before the old one is
removed, and the person who saved it becomes its author. No historical author is
ever inferred.

## Development

```
npm install
node --test tests/*.test.mjs     # unit tests (in-memory storage mock)
npm run lint                      # ESLint
forge lint                        # manifest and Forge checks
forge deploy -e development       # deploy to the development environment
```

The storage mock models the transaction behaviour observed on the Forge
development environment. Passing unit tests do not replace a live check after a
schema change.
