// Application-level approval policy (M3.3, Decisions D1 + D2).
//
// WHO MAY APPROVE: a user holding the Jira EDIT_ISSUES permission on the issue,
// evaluated as the current user (no asApp escalation). This is an application
// policy — it does NOT claim Jira designated the user as an official change
// approver.
//
// SELF-APPROVAL: strictly disallowed. The approver must differ from the draft
// author. There is no flag to permit self-approval.
//
// FAIL CLOSED: returns a strict boolean; any missing/malformed author, any
// self-approval, or any non-`true` permission result denies.

/**
 * @param {object} args
 * @param {string} args.issueId canonical issue id
 * @param {string} args.approverAccountId trusted approver identity (from context)
 * @param {unknown} args.draftAuthorAccountId author stored on the draft
 * @param {{ assertCanEditIssue: (issueId: string) => Promise<boolean> }} args.access
 * @returns {Promise<boolean>} true only when all conditions hold
 */
export async function assertCanApprove({
  issueId,
  approverAccountId,
  draftAuthorAccountId,
  access
}) {
  // Author must be a well-formed, established identity. A missing/malformed
  // author (e.g. an un-migrated legacy draft) is never approvable.
  if (typeof draftAuthorAccountId !== 'string' || draftAuthorAccountId.length === 0) {
    return false;
  }

  // Approver identity must itself be well-formed.
  if (typeof approverAccountId !== 'string' || approverAccountId.length === 0) {
    return false;
  }

  // Strictly disallow self-approval: author and approver must differ.
  if (approverAccountId === draftAuthorAccountId) {
    return false;
  }

  // D1 permission: EDIT_ISSUES as the current user; strict === true.
  const permitted = await access.assertCanEditIssue(issueId);
  return permitted === true;
}
