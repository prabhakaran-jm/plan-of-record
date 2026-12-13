// Pure, I/O-free validation and key-derivation for draft change contracts.
//
// This module is the single source of truth for what a "valid draft contract"
// is and how a Jira issue id maps to a stable KVS storage key. It performs no
// storage or network access so it can be unit-tested deterministically.
//
// Security notes (see design.md):
//  - Server-controlled fields are REJECTED (never silently stripped) if a client
//    includes them. The server alone sets status/revision/updatedAt.
//  - Issue ids must be positive decimal integers; we never trim or coerce input.

// Upper bounds that guard against oversized / abusive input.
export const MAX_ADDRESSES = 100;
export const MAX_ADDRESS_LENGTH = 512;
// Total-size guard. Kept below the worst case of MAX_ADDRESSES * MAX_ADDRESS_LENGTH
// (~51 KB) so it is an independent bound, not a dead limit.
export const MAX_CONTRACT_BYTES = 32 * 1024; // 32 KB serialized

// Fields that only the server may set. Their presence in a client payload makes
// the whole contract invalid. This is an allow-list posture: anything that is
// not an expected client field is suspicious, and these specific names are the
// known server-controlled ones we explicitly reject.
export const SERVER_CONTROLLED_FIELDS = Object.freeze([
  'status',
  'verdict',
  'revision',
  'updatedAt',
  'issueKey',
  'issueId',
  'approvedPlanFingerprint',
  // M3.3: authorship is stamped from trusted context, never from the client.
  // Both identities are server-controlled so the frontend can never set them.
  'authorAccountId',
  'lastEditedByAccountId'
]);

// A canonical Jira issue id is a positive decimal integer with no leading zero,
// no sign, no whitespace. Examples: "10001" (valid), "0"/"01"/" 5 "/"abc" (invalid).
const ISSUE_ID_PATTERN = /^[1-9][0-9]*$/;

// Thrown when an issue id cannot be turned into a canonical storage key.
export class InvalidIssueIdentity extends Error {
  constructor(message = 'Invalid Jira issue identity') {
    super(message);
    this.name = 'InvalidIssueIdentity';
  }
}

// Helper: a plain (non-array, non-null) object.
function isPlainObject(value) {
  return (
    typeof value === 'object' &&
    value !== null &&
    !Array.isArray(value)
  );
}

// Helper: a non-empty string once trimmed.
function isNonEmptyString(value) {
  return typeof value === 'string' && value.trim().length > 0;
}

// Build a rejection result with a human-readable reason.
function reject(error) {
  return { ok: false, error };
}

/**
 * Validate a client-supplied draft contract.
 *
 * Returns { ok: true, value } with a normalized contract on success, or
 * { ok: false, error } on failure. Pure: no side effects.
 *
 * The normalized value contains ONLY the permitted fields plus a server-set
 * status of 'DRAFT'. We never copy unknown or server-controlled fields through.
 */
export function validateDraftContract(input) {
  // 1. Must be a plain object.
  if (!isPlainObject(input)) {
    return reject('Contract must be an object');
  }

  // 2. Reject (do not strip) any server-controlled field the client sent.
  for (const field of SERVER_CONTROLLED_FIELDS) {
    if (Object.hasOwn(input, field)) {
      return reject(`Field "${field}" is server-controlled and not allowed`);
    }
  }

  // 3. schemaVersion, if present, must be exactly 1.
  if (Object.hasOwn(input, 'schemaVersion') && input.schemaVersion !== 1) {
    return reject('Unsupported schemaVersion');
  }

  // 4. allowDestroy must be a strict boolean.
  if (typeof input.allowDestroy !== 'boolean') {
    return reject('allowDestroy must be a boolean');
  }

  // 5. allowedAddresses must be a non-empty, size-bounded array of strings.
  const { allowedAddresses } = input;
  if (!Array.isArray(allowedAddresses) || allowedAddresses.length === 0) {
    return reject('allowedAddresses must be a non-empty array');
  }
  if (allowedAddresses.length > MAX_ADDRESSES) {
    return reject('Too many addresses');
  }

  // 6. Each address must be a non-empty, length-bounded string.
  //    We trim for comparison and storage but reject blanks.
  const trimmed = [];
  for (const address of allowedAddresses) {
    if (!isNonEmptyString(address)) {
      return reject('Each address must be a non-empty string');
    }
    const value = address.trim();
    if (value.length > MAX_ADDRESS_LENGTH) {
      return reject('Address exceeds maximum length');
    }
    trimmed.push(value);
  }

  // 7. No duplicate addresses (compared after trimming).
  if (new Set(trimmed).size !== trimmed.length) {
    return reject('Duplicate addresses are not allowed');
  }

  // Build the normalized value. Deterministic: same permitted input always
  // yields the same output. status is set by the server here, not the client.
  const value = {
    schemaVersion: 1,
    status: 'DRAFT',
    allowDestroy: input.allowDestroy,
    allowedAddresses: trimmed
  };

  // 8. Oversized-input guard on the serialized normalized contract.
  if (Buffer.byteLength(JSON.stringify(value), 'utf8') > MAX_CONTRACT_BYTES) {
    return reject('Contract is too large');
  }

  return { ok: true, value };
}

/**
 * Derive the stable KVS key for a Jira issue id.
 *
 * The id MUST be a positive decimal integer string. We do NOT trim, strip, or
 * coerce: any non-conforming value throws InvalidIssueIdentity. This guarantees
 * the storage key is a deterministic function of trusted server context only.
 */
export function canonicalKey(issueId) {
  if (typeof issueId !== 'string' || !ISSUE_ID_PATTERN.test(issueId)) {
    throw new InvalidIssueIdentity();
  }
  return `por:contract:v1:${issueId}`;
}

// M3.3: a positive integer revision (>= 1), no coercion.
function isPositiveInteger(value) {
  return typeof value === 'number' && Number.isInteger(value) && value >= 1;
}

/**
 * Derive the stable key for an immutable approval record bound to a specific
 * (issueId, revision). The issueId is validated with the same strict rule as
 * canonicalKey; the revision must be a positive integer.
 *
 * @param {string} issueId canonical positive-integer issue id (string)
 * @param {number} revision positive integer contract revision
 * @returns {string} e.g. "por:approval:v1:10001:3"
 * @throws {InvalidIssueIdentity} on a bad issue id or revision
 */
export function approvalKey(issueId, revision) {
  if (typeof issueId !== 'string' || !ISSUE_ID_PATTERN.test(issueId)) {
    throw new InvalidIssueIdentity();
  }
  if (!isPositiveInteger(revision)) {
    throw new InvalidIssueIdentity('Invalid contract revision');
  }
  return `por:approval:v1:${issueId}:${revision}`;
}
