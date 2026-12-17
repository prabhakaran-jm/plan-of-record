// Storage boundary for authenticated plan evidence (M4.2, OFFLINE).
//
// The `plan-evidence` Custom Entity is NOT declared in the manifest yet, so
// nothing here has run against a real Forge store. The `kvs` client is injected
// and tested only against the in-memory mock. A mock proves OUR handling of the
// documented API shape; it does not prove the live service behaves the same way.
//
// Write protocol: ONE transaction, TWO distinct keys, each used once:
//   (a) the RUN row (write-once): conditional set, `evidenceId notExists`;
//   (b) the LATEST pointer (display only, last write wins): unconditional set.
// No `check()` of the same key, no `keyPolicy: FAIL_IF_EXISTS` (unavailable in
// transactions). Same rules as contractStore.mjs.
//
// Error handling: only an exact, case-sensitive allowlist of service error CODES
// counts as a condition failure. Message text is never inspected. A 422
// (UNPROCESSABLE_ENTITY, a schema error) is NOT a condition failure.
//
// Logging: fixed labels and allowlisted codes/statuses only. Never an issue id,
// run id, fingerprint, address, claim value, stored value, message or credential.

export const EVIDENCE_ENTITY = 'plan-evidence';

// The ONLY attributes this store ever writes. This list is a PROPOSAL: the
// entity schema is not authorised yet (decision E3). Deployed attributes can
// never be removed or retyped, so no schema is declared in this change.
export const PLAN_EVIDENCE_ATTRIBUTES = Object.freeze([
  'evidenceId',
  'schemaVersion',
  'kind',
  'issueId',
  'contractRevision',
  'planFingerprint',
  'approvalFingerprint',
  'verdict',
  'verdictCode',
  'violations',
  'evidenceAuthenticity',
  'approvalEvidenceLevel',
  'approvalTrusted',
  'repositoryId',
  'workflowRef',
  'commitSha',
  'runId',
  'runAttempt',
  'tokenJti',
  'envelopeDigest',
  'resourceChanges',
  'resourceCount',
  'receivedAt',
  'latestEvidenceId',
  'workflowSha',
  'jobWorkflowRef',
  'eventName',
  'refName',
  'repositoryOwnerId'
]);

export const MAX_RECORD_BYTES = 163840; // design budget; platform limit is 240 KiB
export const MAX_VIOLATIONS = 25;
export const MAX_VIOLATION_CHARS = 600;
export const MAX_ENTITY_ATTRIBUTES = 50;
export const MAX_ATTRIBUTE_NAME_LENGTH = 30;

// Service error codes meaning "a conditional write's condition was not met".
// CONDITIONAL_CHECK_FAILED was OBSERVED live on the contract/approval entities
// (HTTP 400). UNPROCESSABLE_ENTITY (422) is deliberately NOT a condition failure.
export const CONDITION_FAILURE_CODES = Object.freeze(['CONDITIONAL_CHECK_FAILED', 'KEY_CONFLICT']);
const LOGGABLE_CODES = Object.freeze([
  ...CONDITION_FAILURE_CODES,
  'RATE_LIMIT_EXCEEDED',
  'TOO_MANY_REQUESTS',
  'UNPROCESSABLE_ENTITY'
]);

// The complete set of `code` values a storage log entry may carry (requirement
// 9.1: EVIDENCE_CODES or the storage allowlist). UNRECOGNISED stands for any
// service code that is not on the allowlist; the raw code is never logged.
export const STORAGE_LOG_CODES = Object.freeze([...LOGGABLE_CODES, 'UNRECOGNISED']);

export const LOG_OPERATIONS = Object.freeze([
  'verifyEvidence',
  'parseToken',
  'checkClaims',
  'readContract',
  'readApproval',
  'readEvidence',
  'recordEvidence',
  'loadEvidence'
]);
export const LOG_OUTCOMES = Object.freeze([
  'ACCEPTED',
  'IDEMPOTENT',
  'REJECTED',
  'REPLAY_CONFLICT',
  'STORAGE_ERROR',
  'CONFIG_ERROR',
  'KEY_NOT_PINNED',
  'INTERNAL'
]);

const DIGITS = /^[1-9][0-9]{0,19}$/;
const ATTRIBUTE_NAME = /^[_A-Za-z][_0-9A-Za-z]*$/;

/**
 * Reduce an error to { code, status } using only allowlisted values.
 * @param {unknown} err
 */
export function sanitizeError(err) {
  const rawCode = typeof err?.code === 'string' ? err.code : undefined;
  const code = rawCode !== undefined && LOGGABLE_CODES.includes(rawCode) ? rawCode : 'UNRECOGNISED';
  const rawStatus = err?.responseDetails?.status;
  const status =
    Number.isInteger(rawStatus) && rawStatus >= 100 && rawStatus <= 599 ? rawStatus : null;
  return { code, status };
}

export function isConditionFailure(err) {
  return typeof err?.code === 'string' && CONDITION_FAILURE_CODES.includes(err.code);
}

/** Key builders. Digit-only segments, validated before use, under 500 chars. */
export const evidenceKeys = Object.freeze({
  runKey(issueId, revision, runId, runAttempt) {
    if (
      typeof issueId !== 'string' || !DIGITS.test(issueId) ||
      !Number.isInteger(revision) || revision < 1 || revision > 2147483647 ||
      typeof runId !== 'string' || !DIGITS.test(runId) ||
      typeof runAttempt !== 'string' || !/^[1-9][0-9]{0,3}$/.test(runAttempt)
    ) {
      throw new TypeError('INVALID_EVIDENCE_KEY');
    }
    return `evidence:v1:${issueId}:${revision}:${runId}:${runAttempt}`;
  },
  latestKey(issueId, revision) {
    if (
      typeof issueId !== 'string' || !DIGITS.test(issueId) ||
      !Number.isInteger(revision) || revision < 1 || revision > 2147483647
    ) {
      throw new TypeError('INVALID_EVIDENCE_KEY');
    }
    return `evidence-latest:v1:${issueId}:${revision}`;
  },
  evidenceId(issueId, revision, runId, runAttempt) {
    // Same validation as runKey, then the unprefixed id used by the notExists guard.
    evidenceKeys.runKey(issueId, revision, runId, runAttempt);
    return `${issueId}:${revision}:${runId}:${runAttempt}`;
  }
});

const defaultLogger = (entry) => {
  console.warn(`por-evidence ${JSON.stringify(entry)}`);
};

const OK = (extra) => ({ ok: true, ...extra });
const ERR = (code, extra) => ({ ok: false, code, ...extra });

/** Structural validation of a record before ANY storage call. */
function validateRecord(record) {
  if (typeof record !== 'object' || record === null || Array.isArray(record)) return false;
  for (const key of Object.keys(record)) {
    if (!PLAN_EVIDENCE_ATTRIBUTES.includes(key)) return false; // allowlist only
  }
  if (record.evidenceAuthenticity !== 'AUTHENTICATED_OIDC') return false;
  if (record.approvalEvidenceLevel !== 'PROVISIONAL') return false;
  if (record.approvalTrusted !== false) return false; // never elevate a provisional approval
  if (!['PASS', 'BLOCKED', 'REAPPROVAL_REQUIRED', 'UNKNOWN'].includes(record.verdict)) return false;
  if (record.kind !== 'RUN') return false;
  if (typeof record.evidenceId !== 'string' || typeof record.envelopeDigest !== 'string') return false;
  if (Array.isArray(record.violations)) {
    if (record.violations.length > MAX_VIOLATIONS) return false;
    if (record.violations.some((v) => typeof v !== 'string' || v.length > MAX_VIOLATION_CHARS)) return false;
  } else {
    return false;
  }
  return Buffer.byteLength(JSON.stringify(record), 'utf8') <= MAX_RECORD_BYTES;
}

/**
 * Build the evidence store.
 * @param {object} deps
 * @param {object} deps.kvs  @forge/kvs client (or a mock)
 * @param {Function} deps.Filter  FilterBuilder constructor
 * @param {object} deps.FilterConditions  { notExists, ... }
 * @param {(entry: object) => void} [deps.logger]
 */
export function makeEvidenceStore({ kvs, Filter, FilterConditions, logger = defaultLogger }) {
  function log(op, outcome, err) {
    const entry = {
      op: LOG_OPERATIONS.includes(op) ? op : 'unknown',
      outcome: LOG_OUTCOMES.includes(outcome) ? outcome : 'unknown'
    };
    if (err !== undefined) Object.assign(entry, sanitizeError(err));
    try {
      logger(entry);
    } catch {
      // Logging must never change storage behaviour.
    }
  }

  const guardNotExists = () => new Filter().and('evidenceId', FilterConditions.notExists());

  /** Side-effect-free read of one run row. Throws on a storage error. */
  async function readEvidence(runKey) {
    try {
      const value = await kvs.entity(EVIDENCE_ENTITY).get(runKey);
      return value === undefined || value === null ? null : value;
    } catch (err) {
      log('readEvidence', 'STORAGE_ERROR', err);
      throw err;
    }
  }

  /** Side-effect-free read of the display pointer. Throws on a storage error. */
  async function readLatest(issueId, revision) {
    try {
      const value = await kvs.entity(EVIDENCE_ENTITY).get(evidenceKeys.latestKey(issueId, revision));
      return value === undefined || value === null ? null : value;
    } catch (err) {
      log('loadEvidence', 'STORAGE_ERROR', err);
      throw err;
    }
  }

  /**
   * Write the run row and the latest pointer in ONE transaction.
   * @returns {{ok:true} | {ok:false, code:'EXISTS'|'STORAGE_ERROR'|'MALFORMED'}}
   */
  async function recordEvidence({ runKey, record, latestKey, latestPointer }) {
    // Reject anything malformed or oversized BEFORE any storage call.
    if (
      typeof runKey !== 'string' || typeof latestKey !== 'string' ||
      runKey === latestKey || !validateRecord(record) ||
      typeof latestPointer !== 'object' || latestPointer === null ||
      !Object.keys(latestPointer).every((k) => PLAN_EVIDENCE_ATTRIBUTES.includes(k)) ||
      latestPointer.kind !== 'LATEST'
    ) {
      return ERR('MALFORMED');
    }
    try {
      await kvs
        .transact()
        // (a) write-once run row
        .set(runKey, record, { entityName: EVIDENCE_ENTITY, conditions: guardNotExists() })
        // (b) display pointer, a DISTINCT key in the same atomic transaction
        .set(latestKey, latestPointer, { entityName: EVIDENCE_ENTITY })
        .execute();
      return OK({});
    } catch (err) {
      if (isConditionFailure(err)) {
        log('recordEvidence', 'REPLAY_CONFLICT', err);
        return ERR('EXISTS');
      }
      log('recordEvidence', 'STORAGE_ERROR', err);
      return ERR('STORAGE_ERROR');
    }
  }

  return { readEvidence, readLatest, recordEvidence, log };
}
