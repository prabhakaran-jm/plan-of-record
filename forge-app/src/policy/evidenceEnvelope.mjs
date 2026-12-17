// Pure evidence envelope validation, canonicalisation and digest (M4).
//
// The CI job sends a reduced plan envelope. The token audience carries the
// digest of its canonical bytes, so the signature covers every byte. The body
// must EQUAL the canonical bytes, so there is exactly one valid text form.
//
// The Python CI step (scripts/build-evidence-envelope.py) implements the same
// rules; tests/fixtures/evidence-golden.json keeps both in agreement.
//
// No I/O, no logging, never throws on bad input.

import { createHash } from 'node:crypto';
import { validateFingerprint } from './fingerprint.mjs';
import { hasDuplicateKeys } from './jwt.mjs';
import { safeEqualStrings } from './producerClaims.mjs';

export const MAX_BODY_BYTES = 163840; // 160 KiB, enforced by the handler too
export const MAX_RESOURCES = 500;
export const MAX_ADDRESS_LENGTH = 512;
export const MAX_DEPTH = 6;
export const MAX_RESOURCE_BYTES = 122880; // canonical resource_changes cap
export const AUDIENCE_PREFIX = 'por:v1:';
export const DIGEST_PREFIX = 'sha256:';

const TOP_KEYS = Object.freeze([
  'commitSha',
  'contractRevision',
  'formatVersion',
  'issueId',
  'planFingerprint',
  'resource_changes',
  'schemaVersion',
  'terraformVersion'
]);

const ISSUE_ID = /^[1-9][0-9]{0,19}$/;
const SHA40 = /^[0-9a-f]{40}$/;
const TF_VERSION = /^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]{1,16})?$/;
const FORMAT_VERSION = /^[0-9]+\.[0-9]+$/;
const ADDRESS = /^[A-Za-z0-9_.\-[\]"/:=,]{1,512}$/;
const PRINTABLE_ASCII = /^[\x20-\x7e]*$/;
const MAX_REVISION = 2147483647;

// Terraform emits `forget`; the envelope accepts it as well-formed and the
// unchanged verifier then returns UNKNOWN for it (design decision E13).
const ALLOWED_SEQUENCES = Object.freeze([
  ['no-op'],
  ['create'],
  ['read'],
  ['update'],
  ['delete'],
  ['forget'],
  ['delete', 'create'],
  ['create', 'delete']
]);

// Keys that must never appear anywhere in a request (sensitive Terraform data).
const SENSITIVE_KEYS = Object.freeze([
  'before',
  'after',
  'after_unknown',
  'before_sensitive',
  'after_sensitive',
  'values',
  'planned_values',
  'prior_state',
  'output_changes'
]);

const MALFORMED = Object.freeze({ ok: false, code: 'MALFORMED' });

const isPlain = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);

/** Byte-order comparison (strings here are printable ASCII). */
function compareBytes(a, b) {
  return Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
}

function jsonString(s) {
  // Printable ASCII only (validated earlier), so only \" and \\ need escaping.
  return `"${s.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

function sequenceAllowed(actions) {
  return (
    Array.isArray(actions) &&
    ALLOWED_SEQUENCES.some(
      (s) => s.length === actions.length && s.every((a, i) => a === actions[i])
    )
  );
}

/**
 * Canonical JSON bytes of an already-validated envelope value.
 * Keys sorted (top level fixed order), no whitespace, resources sorted by address,
 * `actions` order preserved. The caller must have validated the value.
 * @param {object} e
 * @returns {string}
 */
export function canonicalize(e) {
  const resources = [...e.resource_changes]
    .sort((a, b) => compareBytes(a.address, b.address))
    .map(
      (r) =>
        `{"address":${jsonString(r.address)},"change":{"actions":[${r.change.actions
          .map(jsonString)
          .join(',')}]}}`
    );
  return (
    '{' +
    `"commitSha":${jsonString(e.commitSha)},` +
    `"contractRevision":${e.contractRevision},` +
    `"formatVersion":${jsonString(e.formatVersion)},` +
    `"issueId":${jsonString(e.issueId)},` +
    `"planFingerprint":${jsonString(e.planFingerprint)},` +
    `"resource_changes":[${resources.join(',')}],` +
    `"schemaVersion":${e.schemaVersion},` +
    `"terraformVersion":${jsonString(e.terraformVersion)}` +
    '}'
  );
}

/** `sha256:` + lowercase hex SHA-256 of the canonical bytes (71 characters). */
export function envelopeDigest(envelope) {
  const hex = createHash('sha256').update(canonicalize(envelope), 'utf8').digest('hex');
  return `${DIGEST_PREFIX}${hex}`;
}

/** `por:v1:sha256:<64 hex>` (78 characters). */
export function expectedAudience(envelope, prefix = AUDIENCE_PREFIX) {
  return `${prefix}${envelopeDigest(envelope)}`;
}

/** Constant-time check that `aud` is exactly the audience for this envelope. */
export function audienceMatches(aud, envelope) {
  return typeof aud === 'string' && aud.length === 78 && safeEqualStrings(aud, expectedAudience(envelope));
}

function depthOf(value, depth = 1) {
  if (depth > MAX_DEPTH) return depth;
  if (Array.isArray(value)) {
    let max = depth;
    for (const item of value) max = Math.max(max, depthOf(item, depth + 1));
    return max;
  }
  if (isPlain(value)) {
    let max = depth;
    for (const item of Object.values(value)) max = Math.max(max, depthOf(item, depth + 1));
    return max;
  }
  return depth;
}

function containsSensitiveKey(value) {
  if (Array.isArray(value)) return value.some(containsSensitiveKey);
  if (!isPlain(value)) return false;
  for (const [k, v] of Object.entries(value)) {
    if (SENSITIVE_KEYS.includes(k)) return true;
    if (containsSensitiveKey(v)) return true;
  }
  return false;
}

/**
 * Validate the raw request body string. Strict allowlist; the body must be
 * byte-equal to its canonical form. Never throws.
 * @param {unknown} rawBody
 * @returns {{ok:true, value:object, canonical:string, digest:string, audience:string}
 *          | {ok:false, code:'MALFORMED'}}
 */
export function validateEnvelope(rawBody) {
  try {
    if (typeof rawBody !== 'string' || rawBody.length === 0) return MALFORMED;
    // Byte cap first, on the raw text, before any JSON.parse.
    if (Buffer.byteLength(rawBody, 'utf8') > MAX_BODY_BYTES) return MALFORMED;
    if (!PRINTABLE_ASCII.test(rawBody)) return MALFORMED; // no non-ASCII, no control chars

    let e;
    try {
      e = JSON.parse(rawBody);
    } catch {
      return MALFORMED;
    }
    if (!isPlain(e)) return MALFORMED;
    if (hasDuplicateKeys(rawBody)) return MALFORMED;
    if (depthOf(e) > MAX_DEPTH) return MALFORMED;
    if (containsSensitiveKey(e)) return MALFORMED;

    // Exact top-level allowlist.
    const keys = Object.keys(e);
    if (keys.length !== TOP_KEYS.length || !TOP_KEYS.every((k) => Object.hasOwn(e, k))) {
      return MALFORMED;
    }

    if (e.schemaVersion !== 1) return MALFORMED;
    if (typeof e.issueId !== 'string' || !ISSUE_ID.test(e.issueId)) return MALFORMED;
    if (
      typeof e.contractRevision !== 'number' ||
      !Number.isInteger(e.contractRevision) ||
      e.contractRevision < 1 ||
      e.contractRevision > MAX_REVISION
    ) {
      return MALFORMED;
    }
    if (!validateFingerprint(e.planFingerprint).ok) return MALFORMED;
    if (typeof e.commitSha !== 'string' || !SHA40.test(e.commitSha)) return MALFORMED;
    if (
      typeof e.terraformVersion !== 'string' ||
      e.terraformVersion.length > 32 ||
      !TF_VERSION.test(e.terraformVersion)
    ) {
      return MALFORMED;
    }
    if (
      typeof e.formatVersion !== 'string' ||
      e.formatVersion.length > 16 ||
      !FORMAT_VERSION.test(e.formatVersion)
    ) {
      return MALFORMED;
    }

    const rc = e.resource_changes;
    if (!Array.isArray(rc) || rc.length < 1 || rc.length > MAX_RESOURCES) return MALFORMED;
    let previous = null;
    for (const item of rc) {
      if (!isPlain(item)) return MALFORMED;
      const itemKeys = Object.keys(item);
      if (itemKeys.length !== 2 || !itemKeys.includes('address') || !itemKeys.includes('change')) {
        return MALFORMED;
      }
      if (
        typeof item.address !== 'string' ||
        item.address.length > MAX_ADDRESS_LENGTH ||
        !ADDRESS.test(item.address)
      ) {
        return MALFORMED;
      }
      if (!isPlain(item.change)) return MALFORMED;
      const changeKeys = Object.keys(item.change);
      if (changeKeys.length !== 1 || changeKeys[0] !== 'actions') return MALFORMED;
      if (!sequenceAllowed(item.change.actions)) return MALFORMED;
      // Strictly ascending byte order: also rejects duplicates and unsorted lists.
      if (previous !== null && compareBytes(previous, item.address) >= 0) return MALFORMED;
      previous = item.address;
    }

    const canonical = canonicalize(e);
    if (canonical !== rawBody) return MALFORMED; // body must equal canonical bytes
    // Storage cap on the canonical resource list.
    const resourceBytes = Buffer.byteLength(JSON.stringify(rc), 'utf8');
    if (resourceBytes > MAX_RESOURCE_BYTES) return MALFORMED;

    const digest = envelopeDigest(e);
    return {
      ok: true,
      value: e,
      canonical,
      digest,
      audience: `${AUDIENCE_PREFIX}${digest}`
    };
  } catch {
    return MALFORMED;
  }
}
