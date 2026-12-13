// Concurrency-controlled storage boundary for M3.3 (Decision D3).
//
// All draft and approval mutations go through this single module so they share
// one consistency protocol. The draft lives in a `change-contract` Custom
// Entity (keyed by issue id) carrying a monotonic `revision`; the immutable
// approval lives in an `approval` Custom Entity (keyed by issueId:revision).
//
// Concurrency uses CONDITIONAL TRANSACTION SETS:
//   - each transaction references a key at most once, as a conditional `set`;
//   - NO `check()`+`set()` of the same key;
//   - NO `keyPolicy: FAIL_IF_EXISTS` (unavailable inside transactions) —
//     write-once is a `notExists` filter condition instead.
//
// Error handling (Fix 3): only an explicit allowlist of service error CODES is
// treated as a condition/conflict failure. Message text is never inspected.
// Anything else is a STORAGE_ERROR (fail safe: no approval is ever assumed).
//
// Logging (Fix 3): diagnostics use fixed operation labels and allowlisted
// codes/statuses only. They never include account ids, issue ids, fingerprints,
// contract data, stored values, exception messages or credentials.
//
// The `kvs` client is dependency-injected so the protocol is unit-testable. A
// mock proves OUR handling of the documented API shape; it does not prove the
// live service behaves the same way.

import {
  canonicalKey,
  approvalKey as buildApprovalKey
} from '../policy/contract.mjs';

export const CONTRACT_ENTITY = 'change-contract';
export const APPROVAL_ENTITY = 'approval';

// Service error codes that mean "a conditional write's condition was not met".
// CONDITIONAL_CHECK_FAILED is documented in the Forge storage REST reference and
// was OBSERVED on the development environment for failed `notExists` and
// `equalTo` transaction conditions (HTTP 400). KEY_CONFLICT is the documented
// standalone FAIL_IF_EXISTS conflict; it is kept for that path only.
// UNPROCESSABLE_ENTITY (HTTP 422, a semantic/schema error) is deliberately NOT a
// condition failure and maps to STORAGE_ERROR. Any unrecognised code does too.
export const CONDITION_FAILURE_CODES = Object.freeze([
  'CONDITIONAL_CHECK_FAILED',
  'KEY_CONFLICT'
]);

// Codes safe to write to logs by exact match.
const LOGGABLE_CODES = Object.freeze([
  ...CONDITION_FAILURE_CODES,
  'RATE_LIMIT_EXCEEDED',
  'TOO_MANY_REQUESTS'
]);

// Fixed label sets. Anything else is logged as 'unknown'.
const OPERATIONS = Object.freeze([
  'readContract',
  'readApproval',
  'createFirstDraft',
  'saveContract',
  'approveContract',
  'approveContract.disambiguate',
  'verifyMigration',
  'deleteLegacy'
]);
const OUTCOMES = Object.freeze([
  'CONDITION_FAILED',
  'STORAGE_ERROR',
  'READBACK_FAILED',
  'READBACK_MISMATCH',
  'CLEANUP_FAILED',
  'MIGRATION_COMPLETE'
]);

/**
 * Reduce an error to { code, status } using only allowlisted values.
 * @param {unknown} err
 */
export function sanitizeError(err) {
  const rawCode = typeof err?.code === 'string' ? err.code : undefined;
  let code = 'UNRECOGNISED';
  if (rawCode !== undefined) {
    if (LOGGABLE_CODES.includes(rawCode)) {
      code = rawCode;
    }
  }
  const rawStatus = err?.responseDetails?.status;
  const status =
    Number.isInteger(rawStatus) && rawStatus >= 100 && rawStatus <= 599
      ? rawStatus
      : null;
  return { code, status };
}

/**
 * A failed conditional write is recognised ONLY by an exact, case-sensitive
 * match on an allowlisted error code. Message text is never examined.
 */
export function isConditionFailure(err) {
  return typeof err?.code === 'string' && CONDITION_FAILURE_CODES.includes(err.code);
}

/**
 * Compare the fields that define a migrated draft. Used for the read-back
 * verification: updatedAt / lastEditedByAccountId are deliberately excluded.
 */
export function sameContractShape(a, b) {
  if (!a || !b) return false;
  if (
    a.revision !== b.revision ||
    a.allowDestroy !== b.allowDestroy ||
    a.schemaVersion !== b.schemaVersion ||
    a.status !== b.status ||
    a.authorAccountId !== b.authorAccountId
  ) {
    return false;
  }
  const x = a.allowedAddresses;
  const y = b.allowedAddresses;
  return (
    Array.isArray(x) &&
    Array.isArray(y) &&
    x.length === y.length &&
    x.every((value, index) => value === y[index])
  );
}

// Default (real) key namespace. Every id is validated before use.
export const defaultKeys = Object.freeze({
  contractKey(issueId) {
    canonicalKey(issueId); // throws InvalidIssueIdentity on a bad id
    return `change-contract:${issueId}`;
  },
  approvalKey(issueId, revision) {
    return buildApprovalKey(issueId, revision);
  },
  // Legacy M3.2 draft key (plain KVS). Read-only until verified migration.
  legacyKey(issueId) {
    return canonicalKey(issueId);
  }
});

const defaultLogger = (entry) => {
  console.warn(`por-store ${JSON.stringify(entry)}`);
};

// Structured outcomes (no exceptions across the boundary for expected flows).
const OK = (extra) => ({ ok: true, ...extra });
const ERR = (code, error, diagnostic) =>
  diagnostic ? { ok: false, code, error, diagnostic } : { ok: false, code, error };

/**
 * Build a contractStore.
 * @param {object} deps
 * @param {object} deps.kvs  @forge/kvs client (or a mock)
 * @param {Function} deps.Filter  FilterBuilder constructor
 * @param {object} deps.FilterConditions  { equalTo, notExists, ... }
 * @param {object} [deps.keys]  key builders (default: the real namespace)
 * @param {(entry: object) => void} [deps.logger]  sanitised diagnostic sink
 */
export function makeContractStore({
  kvs,
  Filter,
  FilterConditions,
  keys = defaultKeys,
  logger = defaultLogger
}) {
  // Diagnostic logging: fixed labels + allowlisted code/status only.
  function log(operation, outcome, err) {
    const entry = {
      op: OPERATIONS.includes(operation) ? operation : 'unknown',
      outcome: OUTCOMES.includes(outcome) ? outcome : 'unknown'
    };
    if (err !== undefined) {
      Object.assign(entry, sanitizeError(err));
    }
    try {
      logger(entry);
    } catch {
      // Logging must never change storage behaviour.
    }
  }

  const diag = (err) => sanitizeError(err);

  const guardRevisionDraft = (revision) =>
    new Filter()
      .and('revision', FilterConditions.equalTo(revision))
      .and('status', FilterConditions.equalTo('DRAFT'));

  const guardNotExistsEntity = () =>
    new Filter().and('revision', FilterConditions.notExists());

  const guardApprovalNotExists = () =>
    new Filter().and('approvalId', FilterConditions.notExists());

  /**
   * Side-effect-free read. Returns the current contract entity if present;
   * otherwise, if a legacy KVS draft exists, surfaces it read-only and marked
   * not approvable. Never writes.
   */
  async function readContract(issueId) {
    try {
      const entity = await kvs.entity(CONTRACT_ENTITY).get(keys.contractKey(issueId));
      if (entity !== undefined && entity !== null) {
        return { found: true, legacy: false, contract: entity };
      }
      const legacy = await kvs.get(keys.legacyKey(issueId));
      if (legacy !== undefined && legacy !== null) {
        return { found: true, legacy: true, approvable: false, contract: legacy };
      }
      return { found: false };
    } catch (err) {
      log('readContract', 'STORAGE_ERROR', err);
      throw err;
    }
  }

  /**
   * Read the immutable approval record for a revision, if any. Side-effect-free.
   */
  async function readApproval(issueId, revision) {
    try {
      return await kvs.entity(APPROVAL_ENTITY).get(keys.approvalKey(issueId, revision));
    } catch (err) {
      log('readApproval', 'STORAGE_ERROR', err);
      throw err;
    }
  }

  /**
   * Create the very first draft for an issue (one conditional set, guarded by
   * `revision notExists` so concurrent first saves cannot both succeed).
   */
  async function createFirstDraft({ issueId, draft }) {
    try {
      await kvs
        .transact()
        .set(keys.contractKey(issueId), draft, {
          entityName: CONTRACT_ENTITY,
          conditions: guardNotExistsEntity()
        })
        .execute();
      return OK({ contract: draft });
    } catch (err) {
      if (isConditionFailure(err)) {
        log('createFirstDraft', 'CONDITION_FAILED', err);
        return ERR('CONFLICT', 'Draft already exists', diag(err));
      }
      log('createFirstDraft', 'STORAGE_ERROR', err);
      return ERR('STORAGE_ERROR', 'Storage unavailable', diag(err));
    }
  }

  /**
   * Update an existing DRAFT (revision N -> N+1), guarded on revision + status.
   */
  async function saveContract({ issueId, expectedRevision, next }) {
    try {
      await kvs
        .transact()
        .set(keys.contractKey(issueId), next, {
          entityName: CONTRACT_ENTITY,
          conditions: guardRevisionDraft(expectedRevision)
        })
        .execute();
      return OK({ contract: next });
    } catch (err) {
      if (isConditionFailure(err)) {
        log('saveContract', 'CONDITION_FAILED', err);
        return ERR('STALE_REVISION', 'Draft changed concurrently', diag(err));
      }
      log('saveContract', 'STORAGE_ERROR', err);
      return ERR('STORAGE_ERROR', 'Storage unavailable', diag(err));
    }
  }

  /**
   * Atomically flip the draft DRAFT->APPROVED and create the write-once approval
   * record: ONE transaction, TWO distinct conditional sets.
   */
  async function approveContract({
    issueId,
    expectedRevision,
    approvalStorageKey,
    approvalRecord,
    nextDraft
  }) {
    try {
      await kvs
        .transact()
        // (a) flip draft iff still exactly revision N and still DRAFT
        .set(keys.contractKey(issueId), nextDraft, {
          entityName: CONTRACT_ENTITY,
          conditions: guardRevisionDraft(expectedRevision)
        })
        // (b) create approval iff it does not already exist (write-once)
        .set(approvalStorageKey, approvalRecord, {
          entityName: APPROVAL_ENTITY,
          conditions: guardApprovalNotExists()
        })
        .execute();
      return OK({ approval: approvalRecord });
    } catch (err) {
      if (!isConditionFailure(err)) {
        log('approveContract', 'STORAGE_ERROR', err);
        return ERR('STORAGE_ERROR', 'Storage unavailable', diag(err));
      }
      log('approveContract', 'CONDITION_FAILED', err);
      // A condition failed. Disambiguate with a side-effect-free read. If the
      // read itself fails we cannot say why, so report a storage error.
      try {
        const existing = await readApproval(issueId, expectedRevision);
        if (existing !== undefined && existing !== null) {
          return ERR('ALREADY_APPROVED', 'Approval already exists', diag(err));
        }
        return ERR('STALE_REVISION', 'Draft changed concurrently', diag(err));
      } catch (readErr) {
        log('approveContract.disambiguate', 'STORAGE_ERROR', readErr);
        return ERR('STORAGE_ERROR', 'Storage unavailable', diag(readErr));
      }
    }
  }

  /**
   * Delete the legacy KVS draft. Never touches the new entity. Callers must
   * only use this through completeMigration (after read-back verification).
   */
  async function deleteLegacy(issueId) {
    try {
      await kvs.delete(keys.legacyKey(issueId));
      return OK({});
    } catch (err) {
      log('deleteLegacy', 'CLEANUP_FAILED', err);
      return ERR('CLEANUP_FAILED', 'Legacy cleanup failed', diag(err));
    }
  }

  /**
   * Finish a legacy migration AFTER the entity was created (Fix 1):
   *   1. read the entity back;
   *   2. compare revision, allowedAddresses, allowDestroy, schemaVersion, status
   *      and authorAccountId with what was written;
   *   3. only if identical, delete the legacy key.
   * If the read-back fails or differs the legacy record is preserved and
   * MIGRATION_UNVERIFIED is returned. If only the cleanup fails, the result is
   * ok with migration CLEANUP_PENDING; the new entity is never deleted or
   * overwritten here.
   */
  async function completeMigration({ issueId, expected }) {
    let stored;
    try {
      stored = await kvs.entity(CONTRACT_ENTITY).get(keys.contractKey(issueId));
    } catch (err) {
      log('verifyMigration', 'READBACK_FAILED', err);
      return {
        ...ERR('MIGRATION_UNVERIFIED', 'Migrated draft could not be verified', diag(err)),
        legacyPreserved: true
      };
    }

    if (!sameContractShape(stored, expected)) {
      log('verifyMigration', 'READBACK_MISMATCH');
      return {
        ...ERR('MIGRATION_UNVERIFIED', 'Migrated draft could not be verified'),
        legacyPreserved: true
      };
    }

    const cleanup = await deleteLegacy(issueId);
    if (!cleanup.ok) {
      return OK({ migration: 'CLEANUP_PENDING' });
    }
    log('verifyMigration', 'MIGRATION_COMPLETE');
    return OK({ migration: 'COMPLETE' });
  }

  return {
    readContract,
    readApproval,
    createFirstDraft,
    saveContract,
    approveContract,
    completeMigration,
    contractEntityKey: keys.contractKey,
    legacyKey: keys.legacyKey
  };
}
