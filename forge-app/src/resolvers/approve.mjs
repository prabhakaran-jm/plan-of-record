// approveContract handler (M3.3). Dependency-injected and framework-free so the
// full state machine is unit-testable without a live Forge runtime.
//
// Flow (see design.md "approve.mjs"):
//   identity -> fingerprint -> expectedRevision -> readContract
//   -> NOT_APPROVABLE (absent / non-DRAFT / missing author / legacy)
//   -> early staleness -> assertCanApprove (=== true)
//   -> build PROVISIONAL/trusted:false record
//   -> contractStore.approveContract atomic conditional transaction.
//
// Security: approver identity and draft author come only from trusted context /
// stored state; the fingerprint is a CLAIM (PROVISIONAL, trusted:false); no
// client-supplied status/verdict is accepted.

import { canonicalKey, approvalKey, InvalidIssueIdentity } from '../policy/contract.mjs';
import { approverFromContext } from '../policy/identity.mjs';
import { validateFingerprint } from '../policy/fingerprint.mjs';
import { assertCanApprove } from '../policy/approvalPolicy.mjs';

function issueIdFromContext(context) {
  const id = context?.extension?.issue?.id;
  if (typeof id === 'number' && Number.isInteger(id)) return String(id);
  if (typeof id === 'string') return id;
  throw new InvalidIssueIdentity();
}

function isPositiveInteger(v) {
  return typeof v === 'number' && Number.isInteger(v) && v >= 1;
}

/**
 * @param {object} deps
 * @param {object} deps.context  Forge resolver context (trusted)
 * @param {object} deps.payload  { fingerprint, expectedRevision } (claims)
 * @param {{ assertCanEditIssue: Function }} deps.access
 * @param {object} deps.contractStore  from makeContractStore()
 * @param {() => string} deps.now  ISO timestamp provider
 */
export async function approveContract({ context, payload, access, contractStore, now }) {
  // 1. Trusted issue identity.
  let issueId;
  try {
    issueId = issueIdFromContext(context);
    canonicalKey(issueId); // strict validation (throws on bad id)
  } catch {
    return { ok: false, code: 'INVALID_IDENTITY', error: 'Invalid issue identity' };
  }

  // 2. Trusted approver identity.
  let approverAccountId;
  try {
    approverAccountId = approverFromContext(context);
  } catch {
    return { ok: false, code: 'NO_IDENTITY', error: 'Missing trusted approver identity' };
  }

  // 3. Fingerprint claim (strict SHA-256).
  const fp = validateFingerprint(payload?.fingerprint);
  if (!fp.ok) {
    return { ok: false, code: 'INVALID_EVIDENCE', error: fp.error };
  }

  // 4. expectedRevision must be a positive integer (replay/staleness evidence).
  const expectedRevision = payload?.expectedRevision;
  if (!isPositiveInteger(expectedRevision)) {
    return { ok: false, code: 'INVALID_EVIDENCE', error: 'Invalid expected revision' };
  }

  // 5. Read current contract (side-effect-free).
  let read;
  try {
    read = await contractStore.readContract(issueId);
  } catch {
    return { ok: false, code: 'STORAGE_ERROR', error: 'Storage unavailable' };
  }

  if (!read.found) {
    return { ok: false, code: 'NOT_APPROVABLE', error: 'No draft to approve' };
  }
  const draft = read.contract;

  // Legacy (un-migrated) drafts and non-DRAFT records are not approvable.
  if (read.legacy) {
    return { ok: false, code: 'NOT_APPROVABLE', error: 'Legacy draft must be re-saved before approval' };
  }
  if (draft.status !== 'DRAFT') {
    return { ok: false, code: 'NOT_APPROVABLE', error: 'Contract is not an editable draft' };
  }

  // Missing/malformed author => not approvable (authorship must be established).
  if (typeof draft.authorAccountId !== 'string' || draft.authorAccountId.length === 0) {
    return { ok: false, code: 'NOT_APPROVABLE', error: 'Draft has no established author' };
  }

  // 6. Early staleness fast-fail (authoritative guard is the transaction).
  if (draft.revision !== expectedRevision) {
    return { ok: false, code: 'STALE_REVISION', error: 'Draft revision changed' };
  }

  // 7. Authorization + self-approval policy (strict === true, fail closed).
  const canApprove = await assertCanApprove({
    issueId,
    approverAccountId,
    draftAuthorAccountId: draft.authorAccountId,
    access
  });
  if (canApprove !== true) {
    return { ok: false, code: 'FORBIDDEN', error: 'Not permitted to approve this change' };
  }

  // 8. Build the immutable, PROVISIONAL approval record. A user-supplied
  //    fingerprint is a CLAIM, not verified CI evidence: trusted:false.
  const approvedAt = now();
  const approvalRecord = {
    schemaVersion: 1,
    status: 'APPROVED',
    evidenceLevel: 'PROVISIONAL',
    trusted: false,
    issueId,
    contractRevision: draft.revision,
    allowedAddresses: draft.allowedAddresses,
    allowDestroy: draft.allowDestroy,
    planFingerprint: fp.value,
    approverAccountId,
    // Recorded for audit; the approver is guaranteed != author by policy.
    authorAccountId: draft.authorAccountId,
    approvedAt,
    // Stable identifier used by the write-once `notExists` guard.
    approvalId: `${issueId}:${draft.revision}`
  };

  const storageKey = approvalKey(issueId, draft.revision);
  const nextDraft = {
    ...draft,
    status: 'APPROVED',
    approvalRef: storageKey,
    updatedAt: approvedAt
  };

  // 9. Atomic conditional transaction: flip draft + create write-once approval.
  let result;
  try {
    result = await contractStore.approveContract({
      issueId,
      expectedRevision: draft.revision,
      approvalStorageKey: storageKey,
      approvalRecord,
      nextDraft
    });
  } catch {
    return { ok: false, code: 'STORAGE_ERROR', error: 'Storage unavailable' };
  }

  if (!result.ok) {
    return { ok: false, code: result.code, error: result.error };
  }

  // 10. Success envelope — explicitly PROVISIONAL / not trusted.
  return {
    ok: true,
    trusted: false,
    evidenceLevel: 'PROVISIONAL',
    approval: approvalRecord
  };
}
