// Pure UI rules for the Approve control. Kept framework-free so they can be
// unit-tested without rendering UI Kit.
//
// This is a CONVENIENCE for the user, not a security control. The backend still
// enforces every approval rule (EDIT_ISSUES, no self-approval, revision and
// status conditions, write-once approval record) regardless of what the UI shows.

/**
 * True when the loaded contract is already approved, as far as the panel knows.
 * Any one signal is enough:
 *  - effectiveStatus derived by the backend from the authoritative approval record,
 *  - the stored draft status,
 *  - an approval just returned by approveContract in this session (the panel
 *    does not reload after approving, so effectiveStatus can lag behind).
 *
 * @param {{ effectiveStatus?: string, storedStatus?: string } | null | undefined} meta
 * @param {{ status?: string } | null | undefined} [approval]
 */
export function isApproved(meta, approval) {
  return meta?.effectiveStatus === 'APPROVED' ||
    meta?.storedStatus === 'APPROVED' ||
    approval?.status === 'APPROVED';
}

/**
 * Whether the Approve button must be disabled.
 *
 * @param {object} state
 * @param {object|null} state.draft     loaded contract, or null
 * @param {object|null} state.meta      { effectiveStatus, storedStatus, legacy, approvable }
 * @param {object|null} [state.approval] approval returned in this session
 * @param {boolean} [state.busy]         an approve call is in flight
 */
export function approveDisabled({ draft, meta, approval, busy }) {
  if (busy === true) return true;
  if (!draft) return true;
  return isApproved(meta, approval);
}
