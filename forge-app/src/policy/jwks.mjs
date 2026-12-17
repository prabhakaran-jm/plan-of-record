// Pinned producer configuration and key lookup (M4 trusted plan evidence).
//
// The configuration is owner-supplied (Forge variable POR_TRUSTED_PRODUCERS) and
// is public data. This module only validates it. It performs NO network access
// and has NO fallback: an invalid config throws ConfigError (answered
// `unavailable` by the handler), an unknown `kid` returns undefined (answered
// `unauthenticated`). Never fetch a live JWKS.

import { decodeBase64urlStrict, hasDuplicateKeys, modulusBits } from './jwt.mjs';

export const MAX_CONFIG_BYTES = 3072;
export const MAX_KEYS = 4;
export const GITHUB_ISSUER = 'https://token.actions.githubusercontent.com';
export const AUDIENCE_PREFIX = 'por:v1:';

const TOP_LEVEL_KEYS = new Set([
  'schemaVersion',
  'pinnedAt',
  'issuer',
  'audiencePrefix',
  'keySetVersion',
  'repositoryId',
  'repositoryOwnerId',
  'repository',
  'workflowRefs',
  'refs',
  'jobWorkflowRefs',
  'eventNames',
  'requireRefProtected',
  'runnerEnvironment',
  'clockSkewSeconds',
  'maxTokenAgeSeconds',
  'maxTokenLifetimeSeconds',
  'keys'
]);

const REQUIRED_KEYS = [...TOP_LEVEL_KEYS].filter((k) => k !== 'repository');
const KEY_MEMBERS = new Set(['kty', 'kid', 'n', 'e', 'notAfter']);
const NUMERIC_ID = /^[1-9][0-9]{0,19}$/;
const KID = /^[A-Za-z0-9._-]{1,64}$/;
const DATE = /^\d{4}-\d{2}-\d{2}$/;
const PRINTABLE = /^[\x21-\x7e]{1,300}$/;
const REPOSITORY = /^[A-Za-z0-9._-]{1,100}\/[A-Za-z0-9._-]{1,100}$/;

// Upper bounds. A config may tighten these but never loosen them.
export const MAX_SKEW_SECONDS = 60;
export const MAX_TOKEN_AGE_SECONDS = 300; // observed exp - iat
export const MAX_TOKEN_LIFETIME_SECONDS = 360; // observed 300 + 60 skew

export class ConfigError extends Error {
  /** @param {string} reason fixed label, never derived from input */
  constructor(reason) {
    super('CONFIG_ERROR');
    this.name = 'ConfigError';
    this.code = 'CONFIG_ERROR';
    this.reason = reason;
  }
}

const isPlain = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);
const isInt = (v) => typeof v === 'number' && Number.isInteger(v);

function fail(reason) {
  throw new ConfigError(reason);
}

function stringArray(value, reason, { min = 1, max = 4 } = {}) {
  if (!Array.isArray(value) || value.length < min || value.length > max) fail(reason);
  for (const item of value) {
    if (typeof item !== 'string' || !PRINTABLE.test(item)) fail(reason);
  }
  if (new Set(value).size !== value.length) fail(reason);
  return Object.freeze([...value]);
}

function validateKey(key) {
  if (!isPlain(key)) fail('KEY_SHAPE');
  for (const member of Object.keys(key)) {
    if (!KEY_MEMBERS.has(member)) fail('KEY_MEMBER');
  }
  if (key.kty !== 'RSA') fail('KEY_KTY');
  if (typeof key.kid !== 'string' || !KID.test(key.kid)) fail('KEY_KID');
  if (key.e !== 'AQAB') fail('KEY_EXPONENT');
  if (typeof key.n !== 'string' || decodeBase64urlStrict(key.n) === null) fail('KEY_MODULUS');
  if (modulusBits(key.n) < 2048) fail('KEY_BITS');
  if (Object.hasOwn(key, 'notAfter')) {
    if (typeof key.notAfter !== 'string' || !DATE.test(key.notAfter)) fail('KEY_NOT_AFTER');
    const t = Date.parse(`${key.notAfter}T00:00:00Z`);
    if (Number.isNaN(t) || new Date(t).toISOString().slice(0, 10) !== key.notAfter) {
      fail('KEY_NOT_AFTER');
    }
  }
  const out = { kty: 'RSA', kid: key.kid, n: key.n, e: key.e };
  if (Object.hasOwn(key, 'notAfter')) out.notAfter = key.notAfter;
  return Object.freeze(out);
}

/**
 * Parse and validate the pinned producer configuration.
 * @param {unknown} raw the Forge variable value (a JSON string)
 * @returns {Readonly<object>} frozen, validated config
 * @throws {ConfigError} on anything missing, malformed or too loose
 */
export function loadTrustedProducers(raw) {
  if (typeof raw !== 'string' || raw.length === 0) fail('MISSING');
  if (Buffer.byteLength(raw, 'utf8') > MAX_CONFIG_BYTES) fail('TOO_LARGE');
  let c;
  try {
    c = JSON.parse(raw);
  } catch {
    fail('JSON');
  }
  if (!isPlain(c)) fail('SHAPE');
  if (hasDuplicateKeys(raw)) fail('DUPLICATE_KEY');
  for (const key of Object.keys(c)) {
    if (!TOP_LEVEL_KEYS.has(key)) fail('UNKNOWN_KEY');
  }
  for (const key of REQUIRED_KEYS) {
    if (!Object.hasOwn(c, key)) fail('MISSING_KEY');
  }

  if (c.schemaVersion !== 1) fail('SCHEMA_VERSION');
  if (typeof c.pinnedAt !== 'string' || !DATE.test(c.pinnedAt)) fail('PINNED_AT');
  if (c.issuer !== GITHUB_ISSUER) fail('ISSUER');
  if (c.audiencePrefix !== AUDIENCE_PREFIX) fail('AUDIENCE_PREFIX');
  if (!isInt(c.keySetVersion) || c.keySetVersion < 1) fail('KEY_SET_VERSION');
  if (typeof c.repositoryId !== 'string' || !NUMERIC_ID.test(c.repositoryId)) fail('REPOSITORY_ID');
  if (typeof c.repositoryOwnerId !== 'string' || !NUMERIC_ID.test(c.repositoryOwnerId)) {
    fail('OWNER_ID');
  }
  if (Object.hasOwn(c, 'repository')) {
    if (typeof c.repository !== 'string' || !REPOSITORY.test(c.repository)) fail('REPOSITORY');
  }

  const workflowRefs = stringArray(c.workflowRefs, 'WORKFLOW_REFS', { max: 2 });
  const jobWorkflowRefs = stringArray(c.jobWorkflowRefs, 'JOB_WORKFLOW_REFS', { max: 2 });
  // Non-reusable workflow: every job_workflow_ref pin must be a pinned workflow_ref.
  for (const ref of jobWorkflowRefs) {
    if (!workflowRefs.includes(ref)) fail('JOB_WORKFLOW_REFS');
  }

  if (!Array.isArray(c.refs) || c.refs.length !== 1 || c.refs[0] !== 'refs/heads/main') {
    fail('REFS');
  }
  // Initial production policy: ONLY `push`. workflow_dispatch is deferred.
  if (
    !Array.isArray(c.eventNames) ||
    c.eventNames.length !== 1 ||
    c.eventNames[0] !== 'push'
  ) {
    fail('EVENT_NAMES');
  }
  if (c.requireRefProtected !== true) fail('REQUIRE_REF_PROTECTED');
  if (c.runnerEnvironment !== 'github-hosted') fail('RUNNER_ENVIRONMENT');

  if (!isInt(c.clockSkewSeconds) || c.clockSkewSeconds < 0 || c.clockSkewSeconds > MAX_SKEW_SECONDS) {
    fail('CLOCK_SKEW');
  }
  if (
    !isInt(c.maxTokenAgeSeconds) ||
    c.maxTokenAgeSeconds < 1 ||
    c.maxTokenAgeSeconds > MAX_TOKEN_AGE_SECONDS
  ) {
    fail('TOKEN_AGE');
  }
  if (
    !isInt(c.maxTokenLifetimeSeconds) ||
    c.maxTokenLifetimeSeconds < 1 ||
    c.maxTokenLifetimeSeconds > MAX_TOKEN_LIFETIME_SECONDS
  ) {
    fail('TOKEN_LIFETIME');
  }

  if (!Array.isArray(c.keys) || c.keys.length < 1 || c.keys.length > MAX_KEYS) fail('KEYS');
  const keys = c.keys.map(validateKey);
  if (new Set(keys.map((k) => k.kid)).size !== keys.length) fail('KEY_DUPLICATE');

  const config = {
    schemaVersion: 1,
    pinnedAt: c.pinnedAt,
    issuer: c.issuer,
    audiencePrefix: c.audiencePrefix,
    keySetVersion: c.keySetVersion,
    repositoryId: c.repositoryId,
    repositoryOwnerId: c.repositoryOwnerId,
    workflowRefs,
    refs: Object.freeze([...c.refs]),
    jobWorkflowRefs,
    eventNames: Object.freeze([...c.eventNames]),
    requireRefProtected: true,
    runnerEnvironment: c.runnerEnvironment,
    clockSkewSeconds: c.clockSkewSeconds,
    maxTokenAgeSeconds: c.maxTokenAgeSeconds,
    maxTokenLifetimeSeconds: c.maxTokenLifetimeSeconds,
    keys: Object.freeze(keys)
  };
  if (Object.hasOwn(c, 'repository')) config.repository = c.repository;
  return Object.freeze(config);
}

/**
 * Look up a pinned key by `kid` ONLY. A key past its `notAfter` date is not
 * pinned (valid through the end of the notAfter day, UTC). Fails closed:
 * returns undefined for an unknown kid, an expired key or an invalid clock.
 * Never consults any other header member (such as x5t).
 * @param {object} config validated config
 * @param {unknown} kid
 * @param {number} nowSeconds whole seconds since the epoch
 * @returns {object | undefined}
 */
export function keyForKid(config, kid, nowSeconds) {
  if (!config || !Array.isArray(config.keys)) return undefined;
  if (typeof kid !== 'string' || !isInt(nowSeconds)) return undefined;
  const key = config.keys.find((k) => k.kid === kid);
  if (!key) return undefined;
  if (key.notAfter !== undefined) {
    const endOfDay = Date.parse(`${key.notAfter}T00:00:00Z`) / 1000 + 86400;
    if (nowSeconds >= endOfDay) return undefined;
  }
  return key;
}
