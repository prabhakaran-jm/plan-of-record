import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  loadTrustedProducers,
  keyForKid,
  ConfigError,
  MAX_CONFIG_BYTES,
  MAX_KEYS
} from '../src/policy/jwks.mjs';
import { makeKeyPair, makeConfigJson, FIX } from './_evidenceFixtures.mjs';

const k1 = makeKeyPair(2048, 'kid-one');
const k2 = makeKeyPair(2048, 'kid-two');
const parse = (o) => JSON.parse(makeConfigJson([k1], o));
const load = (obj) => loadTrustedProducers(JSON.stringify(obj));
const rejects = (raw, reason) =>
  assert.throws(
    () => loadTrustedProducers(raw),
    (e) => e instanceof ConfigError && e.code === 'CONFIG_ERROR' && (reason === undefined || e.reason === reason)
  );

test('a valid configuration loads and is frozen', () => {
  const c = loadTrustedProducers(makeConfigJson([k1, k2]));
  assert.equal(c.repositoryId, FIX.repositoryId);
  assert.deepEqual([...c.eventNames], ['push']);
  assert.equal(c.keys.length, 2);
  assert.ok(Object.isFrozen(c) && Object.isFrozen(c.keys) && Object.isFrozen(c.keys[0]));
});

test('missing, empty and non-string values are CONFIG_ERROR', () => {
  for (const raw of [undefined, null, '', 5, {}, []]) rejects(raw);
  rejects('not json', 'JSON');
  rejects('[]', 'SHAPE');
  rejects('"x"', 'SHAPE');
});

test('size cap: 3,072 bytes accepted shape, 3,073 rejected', () => {
  const big = makeConfigJson([k1]);
  assert.ok(Buffer.byteLength(big) < MAX_CONFIG_BYTES);
  // pad with whitespace to land exactly on the limit and one over
  const at = big + ' '.repeat(MAX_CONFIG_BYTES - Buffer.byteLength(big));
  assert.equal(Buffer.byteLength(at), MAX_CONFIG_BYTES);
  assert.doesNotThrow(() => loadTrustedProducers(at));
  rejects(`${at} `, 'TOO_LARGE');
});

test('all four published-size keys plus policy fit in the 3,072-byte variable', () => {
  const keys = [k1, k2, makeKeyPair(2048, 'kid-three'), makeKeyPair(2048, 'kid-four')];
  const raw = makeConfigJson(keys);
  assert.ok(Buffer.byteLength(raw) <= MAX_CONFIG_BYTES, String(Buffer.byteLength(raw)));
  assert.equal(loadTrustedProducers(raw).keys.length, MAX_KEYS);
});

test('more than four keys is rejected', () => {
  const keys = [k1, k2, makeKeyPair(2048, 'k3'), makeKeyPair(2048, 'k4'), makeKeyPair(2048, 'k5')];
  const c = parse();
  c.keys = keys.map((k) => ({ kty: 'RSA', kid: k.kid, n: k.jwk.n, e: k.jwk.e }));
  const raw = JSON.stringify(c);
  // either the size cap or the key cap fires; both are CONFIG_ERROR
  rejects(raw);
});

test('unknown top-level key is rejected', () => {
  rejects(JSON.stringify({ ...parse(), extra: 1 }), 'UNKNOWN_KEY');
});

test('every required key is required', () => {
  for (const key of Object.keys(parse())) {
    if (key === 'repository') continue;
    const c = parse();
    delete c[key];
    rejects(JSON.stringify(c), 'MISSING_KEY');
  }
});

test('repositoryId is required: no default value is substituted', () => {
  const c = parse();
  delete c.repositoryId;
  rejects(JSON.stringify(c), 'MISSING_KEY');
  rejects(JSON.stringify(parse({ repositoryId: '' })), 'REPOSITORY_ID');
  rejects(JSON.stringify(parse({ repositoryId: 1489095680 })), 'REPOSITORY_ID');
  rejects(JSON.stringify(parse({ repositoryId: '0123' })), 'REPOSITORY_ID');
});

test('eventNames must be exactly ["push"]: workflow_dispatch and PR events are not representable', () => {
  for (const eventNames of [
    ['push', 'workflow_dispatch'],
    ['workflow_dispatch'],
    ['pull_request'],
    ['pull_request_target'],
    ['push', 'pull_request'],
    [],
    ['push', 'push'],
    'push',
    ['Push']
  ]) {
    rejects(JSON.stringify(parse({ eventNames })), 'EVENT_NAMES');
  }
  assert.doesNotThrow(() => loadTrustedProducers(JSON.stringify(parse({ eventNames: ['push'] }))));
});

test('jobWorkflowRefs is required, non-empty and must be pinned workflow refs', () => {
  const c = parse();
  delete c.jobWorkflowRefs;
  rejects(JSON.stringify(c), 'MISSING_KEY');
  rejects(JSON.stringify(parse({ jobWorkflowRefs: [] })), 'JOB_WORKFLOW_REFS');
  rejects(JSON.stringify(parse({ jobWorkflowRefs: ['other/repo/.github/workflows/x.yml@refs/heads/main'] })), 'JOB_WORKFLOW_REFS');
  rejects(JSON.stringify(parse({ jobWorkflowRefs: 'x' })), 'JOB_WORKFLOW_REFS');
});

test('requireRefProtected must be boolean true', () => {
  for (const v of [false, 'true', 1, null, undefined]) {
    rejects(JSON.stringify(parse({ requireRefProtected: v })), v === undefined ? 'MISSING_KEY' : 'REQUIRE_REF_PROTECTED');
  }
});

test('refs must be exactly refs/heads/main; runner must be github-hosted; issuer fixed', () => {
  rejects(JSON.stringify(parse({ refs: ['refs/heads/dev'] })), 'REFS');
  rejects(JSON.stringify(parse({ refs: ['refs/heads/main', 'refs/heads/dev'] })), 'REFS');
  rejects(JSON.stringify(parse({ runnerEnvironment: 'self-hosted' })), 'RUNNER_ENVIRONMENT');
  rejects(JSON.stringify(parse({ issuer: 'https://evil.example' })), 'ISSUER');
  rejects(JSON.stringify(parse({ audiencePrefix: 'x:' })), 'AUDIENCE_PREFIX');
});

test('time limits can be tightened but never loosened past the observed values', () => {
  assert.doesNotThrow(() => load(parse({ maxTokenLifetimeSeconds: 300, maxTokenAgeSeconds: 240, clockSkewSeconds: 30 })));
  rejects(JSON.stringify(parse({ maxTokenLifetimeSeconds: 361 })), 'TOKEN_LIFETIME');
  rejects(JSON.stringify(parse({ maxTokenAgeSeconds: 301 })), 'TOKEN_AGE');
  rejects(JSON.stringify(parse({ clockSkewSeconds: 61 })), 'CLOCK_SKEW');
  rejects(JSON.stringify(parse({ clockSkewSeconds: -1 })), 'CLOCK_SKEW');
  rejects(JSON.stringify(parse({ maxTokenAgeSeconds: 0 })), 'TOKEN_AGE');
  rejects(JSON.stringify(parse({ maxTokenLifetimeSeconds: 300.5 })), 'TOKEN_LIFETIME');
  rejects(JSON.stringify(parse({ maxTokenLifetimeSeconds: '360' })), 'TOKEN_LIFETIME');
});

test('keys: empty array, duplicate kid, non-RSA, weak, bad exponent, extra member', () => {
  const withKeys = (keys) => JSON.stringify({ ...parse(), keys });
  const good = { kty: 'RSA', kid: k1.kid, n: k1.jwk.n, e: 'AQAB' };
  rejects(withKeys([]), 'KEYS');
  rejects(withKeys([good, { ...good }]), 'KEY_DUPLICATE');
  rejects(withKeys([{ ...good, kty: 'EC' }]), 'KEY_KTY');
  rejects(withKeys([{ ...good, e: 'AAEAAQ' }]), 'KEY_EXPONENT');
  rejects(withKeys([{ ...good, alg: 'RS256' }]), 'KEY_MEMBER');
  rejects(withKeys([{ ...good, x5c: ['AA'] }]), 'KEY_MEMBER');
  rejects(withKeys([{ ...good, kid: 'bad kid!' }]), 'KEY_KID');
  rejects(withKeys([{ ...good, n: '!!' }]), 'KEY_MODULUS');
  const weak = makeKeyPair(1024, 'weak');
  rejects(withKeys([{ kty: 'RSA', kid: 'weak', n: weak.jwk.n, e: weak.jwk.e }]), 'KEY_BITS');
  rejects(withKeys('x'), 'KEYS');
});

test('notAfter must be a real calendar date', () => {
  const withNotAfter = (notAfter) =>
    JSON.stringify({ ...parse(), keys: [{ kty: 'RSA', kid: k1.kid, n: k1.jwk.n, e: 'AQAB', notAfter }] });
  assert.doesNotThrow(() => loadTrustedProducers(withNotAfter('2027-09-11')));
  for (const bad of ['2027-02-30', '2027-13-01', '27-09-11', '2027-09-11T00:00:00Z', 20270911, '']) {
    rejects(withNotAfter(bad), 'KEY_NOT_AFTER');
  }
});

test('duplicate JSON keys in the config are rejected', () => {
  const raw = makeConfigJson([k1]).replace('"schemaVersion":1', '"schemaVersion":1,"schemaVersion":1');
  rejects(raw, 'DUPLICATE_KEY');
});

test('keyForKid selects by kid only and returns undefined for an unknown kid', () => {
  const c = loadTrustedProducers(makeConfigJson([k1, k2]));
  assert.equal(keyForKid(c, 'kid-one', 1_800_000_000).kid, 'kid-one');
  assert.equal(keyForKid(c, 'kid-two', 1_800_000_000).kid, 'kid-two');
  assert.equal(keyForKid(c, 'kid-three', 1_800_000_000), undefined);
  assert.equal(keyForKid(c, undefined, 1_800_000_000), undefined);
  assert.equal(keyForKid(c, 5, 1_800_000_000), undefined);
  assert.equal(keyForKid(c, 'KID-ONE', 1_800_000_000), undefined);
  assert.equal(keyForKid(null, 'kid-one', 1_800_000_000), undefined);
  assert.equal(keyForKid(c, 'kid-one', 'now'), undefined);
});

test('a key past its notAfter date is not pinned (valid through the end of that UTC day)', () => {
  const raw = JSON.stringify({
    ...parse(),
    keys: [{ kty: 'RSA', kid: k1.kid, n: k1.jwk.n, e: 'AQAB', notAfter: '2027-01-01' }]
  });
  const c = loadTrustedProducers(raw);
  const endOfDay = Date.parse('2027-01-02T00:00:00Z') / 1000;
  assert.ok(keyForKid(c, 'kid-one', endOfDay - 1));
  assert.equal(keyForKid(c, 'kid-one', endOfDay), undefined);
  assert.equal(keyForKid(c, 'kid-one', endOfDay + 1000), undefined);
});

test('all keys expired: nothing verifies (every lookup is undefined)', () => {
  const raw = JSON.stringify({
    ...parse(),
    keys: [{ kty: 'RSA', kid: k1.kid, n: k1.jwk.n, e: 'AQAB', notAfter: '2020-01-01' }]
  });
  const c = loadTrustedProducers(raw);
  assert.equal(keyForKid(c, 'kid-one', 1_800_000_000), undefined);
});

test('jwks.mjs has no network access and no live-fetch fallback', async () => {
  const { readFileSync } = await import('node:fs');
  const src = readFileSync(new URL('../src/policy/jwks.mjs', import.meta.url), 'utf8');
  assert.doesNotMatch(src, /\bfetch\s*\(|node:https?|node:net|node:dns|@forge\/api|\.well-known|XMLHttpRequest/);
});
