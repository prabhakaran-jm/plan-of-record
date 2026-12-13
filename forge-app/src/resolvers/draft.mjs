// Draft-contract resolver logic, written as dependency-injected pure handlers so
// they can be unit-tested without a live Forge runtime. The real resolver in
// index.js wires these to the actual access module and @forge/kvs client.
//
// Both handlers:
//  - derive issue identity ONLY from trusted resolver context,
//  - gate access on a STRICT `=== true` permission result (fail closed),
//  - never leak storage internals on error.

import { validateDraftContract, canonicalKey, InvalidIssueIdentity } from '../policy/contract.mjs';
import { authorFromContext } from '../policy/identity.mjs';

// Largest value the declared 32-bit signed `revision` attribute can hold.
const MAX_REVISION = 2147483647;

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
export async function loadDraftContract({ context, access, kvs, contractStore }) {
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

  // M3.3 path: read via the entity-backed store, side-effect-free (D4).
  if (contractStore) {
    let read;
    try {
      read = await contractStore.readContract(issueId);
    } catch {
      return { ok: false, code: 'STORAGE_ERROR', error: 'Storage unavailable' };
    }

    if (!read.found) {
      return { ok: true, exists: false, trusted: false };
    }

    const contract = read.contract;
    // Derive effective approval status read-only from the authoritative
    // approval record; NEVER repair or mutate the draft during a read.
    let effectiveStatus = 'DRAFT';
    if (!read.legacy && Number.isInteger(contract.revision)) {
      let approval;
      try {
        approval = await contractStore.readApproval(issueId, contract.revision);
      } catch {
        approval = undefined;
      }
      if (approval !== undefined && approval !== null) {
        effectiveStatus = 'APPROVED';
      }
    }

    return {
      ok: true,
      exists: true,
      trusted: false,
      legacy: Boolean(read.legacy),
      approvable: read.legacy ? false : Boolean(contract.authorAccountId),
      storedStatus: contract.status,
      effectiveStatus,
      contract
    };
  }

  // M3.2 fallback path (used by existing tests): plain KVS key, status preserved.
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
export async function saveDraftContract({ context, payload, access, kvs, now, contractStore }) {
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

  // Validate the client contract (rejects forged server-controlled fields,
  // including authorAccountId / lastEditedByAccountId).
  const validation = validateDraftContract(payload?.contract);
  if (!validation.ok) {
    return { ok: false, code: 'INVALID_CONTRACT', error: validation.error };
  }

  // M3.3 path: entity-backed store with CAS + authorship.
  if (contractStore) {
    // Authorship is derived ONLY from trusted context (M3.3, D2).
    let actorAccountId;
    try {
      actorAccountId = authorFromContext(context);
    } catch {
      return { ok: false, code: 'NO_IDENTITY', error: 'Missing trusted identity' };
    }

    let read;
    try {
      read = await contractStore.readContract(issueId);
    } catch {
      return { ok: false, code: 'STORAGE_ERROR', error: 'Storage unavailable' };
    }

    const existingEntity = read.found && !read.legacy ? read.contract : undefined;

    // Status guard: only an absent record or a clean DRAFT may be written.
    if (existingEntity && existingEntity.status !== 'DRAFT') {
      return { ok: false, code: 'NOT_OVERWRITABLE', error: 'Cannot modify this record' };
    }

    // Preserve the ORIGINAL author on subsequent saves; stamp it on first save
    // (including when migrating a legacy draft, where the actor becomes author).
    const authorAccountId =
      existingEntity && typeof existingEntity.authorAccountId === 'string' &&
      existingEntity.authorAccountId.length > 0
        ? existingEntity.authorAccountId
        : actorAccountId;

    const previousRevision =
      existingEntity && Number.isInteger(existingEntity.revision)
        ? existingEntity.revision
        : (read.legacy && Number.isInteger(read.contract.revision)
            ? read.contract.revision
            : 0);

    // `revision` is a declared 32-bit signed integer attribute. A value that
    // would leave that range (or a non-positive result) can never be stored, so
    // refuse it up front with a specific code instead of a service 422.
    if (!(previousRevision >= 0 && previousRevision < MAX_REVISION)) {
      return { ok: false, code: 'REVISION_OUT_OF_RANGE', error: 'Draft revision cannot be advanced' };
    }

    const next = {
      schemaVersion: 1,
      status: 'DRAFT',
      allowDestroy: validation.value.allowDestroy,
      allowedAddresses: validation.value.allowedAddresses,
      revision: previousRevision + 1,
      authorAccountId,
      // Last editor is a SEPARATE identity; never conflated with the author.
      lastEditedByAccountId: actorAccountId,
      updatedAt: now()
    };

    // First creation (no entity yet) vs. update of an existing DRAFT entity.
    let result;
    let migration;
    if (!existingEntity) {
      result = await contractStore.createFirstDraft({ issueId, draft: next });
      // Migrating from a legacy KVS draft: read the new entity back and compare
      // it with what was written. The legacy key is deleted ONLY if that
      // verification passes; otherwise it is preserved. A cleanup failure is
      // reported as CLEANUP_PENDING and never touches the new entity.
      if (result.ok && read.legacy) {
        const completion = await contractStore.completeMigration({
          issueId,
          expected: next
        });
        migration = completion.ok ? completion.migration : completion.code;
      }
    } else {
      result = await contractStore.saveContract({
        issueId,
        expectedRevision: existingEntity.revision,
        next
      });
    }

    if (!result.ok) {
      return { ok: false, code: result.code, error: result.error };
    }
    const response = { ok: true, trusted: false, contract: next };
    if (migration !== undefined) {
      // COMPLETE | CLEANUP_PENDING | MIGRATION_UNVERIFIED
      response.migration = migration;
    }
    return response;
  }

  // M3.2 fallback path (used by existing tests): plain KVS key.
  let existing;
  try {
    existing = await kvs.get(key);
  } catch {
    return { ok: false, code: 'STORAGE_ERROR', error: 'Storage unavailable' };
  }

  if (!isOverwritableDraft(existing)) {
    return { ok: false, code: 'NOT_OVERWRITABLE', error: 'Cannot modify this record' };
  }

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
