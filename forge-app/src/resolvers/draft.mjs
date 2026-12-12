// Draft-contract resolver logic, written as dependency-injected pure handlers so
// they can be unit-tested without a live Forge runtime. The real resolver in
// index.js wires these to the actual access module and @forge/kvs client.
//
// Both handlers:
//  - derive issue identity ONLY from trusted resolver context,
//  - gate access on a STRICT `=== true` permission result (fail closed),
//  - never leak storage internals on error.

import { validateDraftContract, canonicalKey, InvalidIssueIdentity } from '../policy/contract.mjs';

// Statuses that a save is allowed to overwrite. Allow-list, not deny-list:
// only a clean DRAFT (or an absent record) may be replaced. APPROVED, unknown,
// or malformed/missing statuses are refused.
function isOverwritableDraft(existing) {
  return existing === undefined || existing === null || existing.status === 'DRAFT';
}

// Pull the trusted issue id from resolver context. Returns a string or throws.
function issueIdFromContext(context) {
  const id = context?.extension?.issue?.id;
  // canonicalKey enforces the positive-integer rule; coerce only the numeric
  // Jira id (which Forge provides as number or string) to string WITHOUT
  // trimming/padding, then let canonicalKey validate it strictly.
  if (typeof id === 'number' && Number.isInteger(id)) {
    return String(id);
  }
  if (typeof id === 'string') {
    return id;
  }
  throw new InvalidIssueIdentity();
}

/**
 * loadDraftContract handler.
 *
 * @param {object} deps { context, access, kvs }
 *   - access.assertCanViewIssue(issueId): Promise<boolean>
 *   - kvs.get(key): Promise<record | undefined>
 * @returns an envelope describing the result. Never throws for expected flows;
 *   returns a structured error envelope instead.
 */
export async function loadDraftContract({ context, access, kvs }) {
  let key;
  let issueId;
  try {
    issueId = issueIdFromContext(context);
    key = canonicalKey(issueId);
  } catch {
    return { ok: false, code: 'INVALID_IDENTITY', error: 'Invalid issue identity' };
  }

  // STRICT true gate (fail closed).
  const canView = await access.assertCanViewIssue(issueId);
  if (canView !== true) {
    return { ok: false, code: 'FORBIDDEN', error: 'Not permitted to view this issue' };
  }

  let record;
  try {
    record = await kvs.get(key);
  } catch {
    return { ok: false, code: 'STORAGE_ERROR', error: 'Storage unavailable' };
  }

  if (record === undefined || record === null) {
    return { ok: true, exists: false, trusted: false };
  }

  // Return the stored record with its status PRESERVED exactly (no APPROVED->DRAFT
  // conversion). Retrieval is not verification: trusted is always false.
  return { ok: true, exists: true, trusted: false, contract: record };
}

/**
 * saveDraftContract handler.
 *
 * @param {object} deps { context, payload, access, kvs, now }
 *   - access.assertCanEditIssue(issueId): Promise<boolean>
 *   - kvs.get(key): Promise<record | undefined>
 *   - kvs.set(key, record): Promise<void>
 *   - now(): ISO timestamp string (injectable for deterministic tests)
 */
export async function saveDraftContract({ context, payload, access, kvs, now }) {
  let key;
  let issueId;
  try {
    issueId = issueIdFromContext(context);
    key = canonicalKey(issueId);
  } catch {
    return { ok: false, code: 'INVALID_IDENTITY', error: 'Invalid issue identity' };
  }

  // STRICT true gate (fail closed) BEFORE any validation or storage access.
  const canEdit = await access.assertCanEditIssue(issueId);
  if (canEdit !== true) {
    return { ok: false, code: 'FORBIDDEN', error: 'Not permitted to edit this issue' };
  }

  // Validate the client contract (rejects forged server-controlled fields).
  const validation = validateDraftContract(payload?.contract);
  if (!validation.ok) {
    return { ok: false, code: 'INVALID_CONTRACT', error: validation.error };
  }

  // Read existing record to apply the status guard.
  let existing;
  try {
    existing = await kvs.get(key);
  } catch {
    return { ok: false, code: 'STORAGE_ERROR', error: 'Storage unavailable' };
  }

  if (!isOverwritableDraft(existing)) {
    return { ok: false, code: 'NOT_OVERWRITABLE', error: 'Cannot modify this record' };
  }

  // Build the server-controlled record. revision is informational only
  // (last-write-wins; no concurrency control in M3.2).
  const previousRevision =
    existing && Number.isInteger(existing.revision) ? existing.revision : 0;

  const record = {
    schemaVersion: 1,
    status: 'DRAFT',
    allowDestroy: validation.value.allowDestroy,
    allowedAddresses: validation.value.allowedAddresses,
    revision: previousRevision + 1,
    updatedAt: now()
  };

  try {
    await kvs.set(key, record);
  } catch {
    return { ok: false, code: 'STORAGE_ERROR', error: 'Storage unavailable' };
  }

  return { ok: true, trusted: false, contract: record };
}
