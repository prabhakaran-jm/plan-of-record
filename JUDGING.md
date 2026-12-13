# Reviewing Plan of Record

This walkthrough matches the two-user acceptance test run on the Jira development
site at milestone M3.3. It takes about ten minutes.

## Before you start

- The Plan of Record app installed on a Jira Cloud site.
- **Two Jira users** (A and B) who both have the **Edit issues** permission on a
  test issue. You need two people because the app never lets someone approve
  their own draft.
- A test issue with no Plan of Record data yet. Don't use an issue that holds a
  real contract.
- A 64-character lowercase hex SHA-256 value. To compute one from a real plan,
  see "Computing a plan fingerprint" in the [README](README.md). For a quick try,
  any well-formed value works, for example:
  ```
  printf 'review-plan' | sha256sum | cut -d' ' -f1
  ```

## 1. Save a draft (user A)

1. Open the test issue as user A and find the **plan-of-record** panel.
2. Click **Save Draft**, then **Load Draft**.
3. Expect stored status `DRAFT`, effective approval status `DRAFT`,
   **Revision 1**, destructive operations **not allowed**, and resource scope
   `terraform_data.approved_change`.

## 2. Try to self-approve (user A)

1. Paste the fingerprint and click **Approve (provisional)**.
2. Expect an approval error: *Not permitted to approve this change*. User A wrote
   the draft, so user A cannot approve it.

## 3. Approve (user B)

1. Open the same issue as user B and click **Load Draft**. It shows the same
   revision 1.
2. Paste the fingerprint and click **Approve (provisional)**.
3. Expect `APPROVED`, `PROVISIONAL`, **Bound revision 1**, the fingerprint you
   entered, and **Trusted: false**.
4. The **Approve** button is now disabled, with a note that the contract is
   already approved.

## 4. Check the approval is final

1. Click **Load Draft** again. Effective approval status is `APPROVED`, and
   **Approve** stays disabled.
2. As user A, click **Save Draft**. Expect *Cannot modify this record*: an
   approved contract cannot be edited.
3. The backend also refuses a repeat approval directly (*Contract is not an
   editable draft*). This was verified before the button was disabled, and the
   backend rule is unchanged.

## 5. Refresh

Reload the browser page and click **Load Draft**. Revision 1, `APPROVED`, the
resource scope and destructive operations **not allowed** are all still there.

## 6. Deterministic verifier demo (optional)

The three scenario buttons run the verifier on built-in synthetic plans against a
built-in demo contract:

| Button | Expected verdict |
|---|---|
| Approved update | `PASS` |
| Unexpected replacement | `BLOCKED` (out of scope and destructive) |
| Changed plan | `REAPPROVAL_REQUIRED` |

These demo scenarios do not read the contract you just approved. Connecting the
verifier to stored approvals and trusted evidence is planned for M4.

## What M3.3 does not do yet

- **The fingerprint is not verified evidence.** The approver supplies it, and the
  app checks only that it is a well-formed SHA-256 digest. Approvals are labelled
  `PROVISIONAL` and `trusted: false` everywhere for that reason. Ingesting plan
  evidence from a trusted CI system is planned for M4.
- **The verifier does not yet use stored approvals.** In M3.3 the panel's verifier
  runs only the synthetic demo above.
- **The draft scope is fixed in the panel.** Save Draft stores a single preset
  resource address. The backend accepts and validates any list of up to 100
  addresses, but the panel has no editor for it yet.
