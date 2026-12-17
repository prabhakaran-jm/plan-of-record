import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import {
  validateEnvelope,
  canonicalize,
  envelopeDigest,
  expectedAudience,
  audienceMatches,
  MAX_BODY_BYTES,
  MAX_RESOURCES
} from '../src/policy/evidenceEnvelope.mjs';
import { makeEnvelope, bodyOf, FIX } from './_evidenceFixtures.mjs';

const rawWith = (mutate) => {
  const e = JSON.parse(bodyOf(makeEnvelope()));
  mutate(e);
  return JSON.stringify(e);
};
const bad = (raw) => {
  const r = validateEnvelope(raw);
  assert.equal(r.ok, false);
  assert.equal(r.code, 'MALFORMED');
};
const resource = (address, actions = ['create']) => ({ address, change: { actions } });
const body = (resource_changes) => bodyOf(makeEnvelope({ resource_changes }));

test('a valid canonical body is accepted and yields digest and audience', () => {
  const raw = bodyOf(makeEnvelope());
  const r = validateEnvelope(raw);
  assert.equal(r.ok, true);
  assert.equal(r.canonical, raw);
  assert.match(r.digest, /^sha256:[0-9a-f]{64}$/);
  assert.equal(r.digest.length, 71);
  assert.equal(r.audience.length, 78);
  assert.equal(r.audience, `por:v1:${r.digest}`);
  assert.equal(r.audience, expectedAudience(r.value));
});

test('digest is the sha256 of the canonical bytes', () => {
  const e = makeEnvelope();
  const hex = createHash('sha256').update(canonicalize(e), 'utf8').digest('hex');
  assert.equal(envelopeDigest(e), `sha256:${hex}`);
});

test('canonical form: sorted keys, no whitespace, fixed top-level order', () => {
  const c = canonicalize(makeEnvelope());
  assert.equal(c.includes(' '), false);
  assert.equal(c.includes('\n'), false);
  const order = ['commitSha', 'contractRevision', 'formatVersion', 'issueId', 'planFingerprint', 'resource_changes', 'schemaVersion', 'terraformVersion'];
  let at = -1;
  for (const k of order) {
    const i = c.indexOf(`"${k}":`);
    assert.ok(i > at, k);
    at = i;
  }
});

test('canonical bytes do not depend on input key order', () => {
  const a = makeEnvelope();
  const b = {
    terraformVersion: a.terraformVersion,
    resource_changes: a.resource_changes.map((r) => ({ change: r.change, address: r.address })),
    schemaVersion: a.schemaVersion,
    planFingerprint: a.planFingerprint,
    issueId: a.issueId,
    formatVersion: a.formatVersion,
    contractRevision: a.contractRevision,
    commitSha: a.commitSha
  };
  assert.equal(canonicalize(a), canonicalize(b));
  assert.equal(envelopeDigest(a), envelopeDigest(b));
});

test('canonicalize sorts resources by address (byte order) and keeps action order', () => {
  const e = makeEnvelope({ resource_changes: [resource('b.x', ['delete', 'create']), resource('a.x', ['create', 'delete'])] });
  const c = canonicalize(e);
  assert.ok(c.indexOf('"a.x"') < c.indexOf('"b.x"'));
  assert.ok(c.includes('["delete","create"]'));
  assert.ok(c.includes('["create","delete"]'));
});

test('round trip: parsing the canonical bytes and canonicalising again is identical', () => {
  const raw = bodyOf(makeEnvelope());
  assert.equal(canonicalize(JSON.parse(raw)), raw);
});

test('a non-canonical body is MALFORMED even when semantically equal', () => {
  const raw = bodyOf(makeEnvelope());
  bad(` ${raw}`);
  bad(`${raw}\n`);
  bad(JSON.stringify(JSON.parse(raw), null, 2));
  // same data, different key order
  const e = JSON.parse(raw);
  bad(JSON.stringify({ schemaVersion: e.schemaVersion, ...e }));
});

test('size cap is checked on the raw string: 163,840 bytes boundary', () => {
  assert.equal(MAX_BODY_BYTES, 163840);
  bad('x'.repeat(MAX_BODY_BYTES + 1));
  bad(`{"a":"${'x'.repeat(MAX_BODY_BYTES)}"}`);
  assert.equal(validateEnvelope('x'.repeat(MAX_BODY_BYTES)).ok, false); // also not valid JSON
});

test('non-string, empty and non-JSON bodies are MALFORMED', () => {
  for (const raw of [undefined, null, '', 5, {}, [], 'not json', '[]', '"x"', '5', 'null', 'true']) bad(raw);
});

test('exact top-level allowlist: missing and extra keys are MALFORMED', () => {
  for (const key of Object.keys(makeEnvelope())) bad(rawWith((e) => delete e[key]));
  bad(rawWith((e) => (e.extra = 1)));
  bad(rawWith((e) => (e.approvedPlanFingerprint = FIX.fingerprint)));
});

test('every sensitive Terraform key is rejected at every level', () => {
  const keys = ['before', 'after', 'after_unknown', 'before_sensitive', 'after_sensitive', 'values', 'planned_values', 'prior_state', 'output_changes'];
  for (const k of keys) {
    bad(rawWith((e) => (e[k] = {})));
    bad(rawWith((e) => (e.resource_changes[0][k] = {})));
    bad(rawWith((e) => (e.resource_changes[0].change[k] = { password: 'hunter2' })));
  }
});

test('previous_address, deposed and importing are rejected (moves and imports)', () => {
  bad(rawWith((e) => (e.resource_changes[0].previous_address = 'a.b')));
  bad(rawWith((e) => (e.resource_changes[0].deposed = 'x')));
  bad(rawWith((e) => (e.resource_changes[0].change.importing = { id: 'x' })));
  bad(rawWith((e) => (e.resource_changes[0].mode = 'managed')));
  bad(rawWith((e) => (e.resource_changes[0].type = 'x')));
});

test('field validation: schemaVersion, issueId, contractRevision, hashes, versions', () => {
  bad(rawWith((e) => (e.schemaVersion = 2)));
  bad(rawWith((e) => (e.schemaVersion = '1')));
  for (const issueId of ['', '0', '01', 'abc', '1'.repeat(21), 10001, ' 10001']) bad(rawWith((e) => (e.issueId = issueId)));
  for (const contractRevision of [0, -1, 1.5, '3', 2147483648, null, NaN]) bad(rawWith((e) => (e.contractRevision = contractRevision)));
  assert.equal(validateEnvelope(bodyOf(makeEnvelope({ contractRevision: 2147483647 }))).ok, true);
  for (const planFingerprint of ['', 'C'.repeat(64), 'c'.repeat(63), 'c'.repeat(65), 5]) bad(rawWith((e) => (e.planFingerprint = planFingerprint)));
  for (const commitSha of ['', 'A'.repeat(40), 'a'.repeat(39), 'a'.repeat(41), 5]) bad(rawWith((e) => (e.commitSha = commitSha)));
  for (const terraformVersion of ['', '1.9', 'v1.9.8', '1.9.8-' + 'a'.repeat(17), '1'.repeat(33), 5]) bad(rawWith((e) => (e.terraformVersion = terraformVersion)));
  assert.equal(validateEnvelope(bodyOf(makeEnvelope({ terraformVersion: '1.17.3-rc.1' }))).ok, true);
  for (const formatVersion of ['', '1', '1.2.3', 'v1.2', 5]) bad(rawWith((e) => (e.formatVersion = formatVersion)));
});

test('resource_changes: empty, wrong type, too many', () => {
  bad(rawWith((e) => (e.resource_changes = [])));
  bad(rawWith((e) => (e.resource_changes = {})));
  bad(rawWith((e) => (e.resource_changes = null)));
  const many = (n) => Array.from({ length: n }, (_, i) => resource(`r.n${String(i).padStart(4, '0')}`));
  assert.equal(validateEnvelope(body(many(MAX_RESOURCES))).ok, true);
  bad(body(many(MAX_RESOURCES + 1)));
});

test('address format and length', () => {
  assert.equal(validateEnvelope(body([resource('module.a.aws_s3_bucket.b["key"]')])).ok, true);
  assert.equal(validateEnvelope(body([resource('a'.repeat(512))])).ok, true);
  bad(body([resource('a'.repeat(513))]));
  for (const address of ['', ' a', 'a b', 'a\tb', 'a;b', 'a$b', "a'b", 'a\\b', 'a<b', 'ünï', 'a\u0000b']) {
    bad(JSON.stringify({ ...makeEnvelope(), resource_changes: [resource(address)] }));
  }
});

test('action sequences: allowlist only, order preserved', () => {
  for (const actions of [['no-op'], ['create'], ['read'], ['update'], ['delete'], ['forget'], ['delete', 'create'], ['create', 'delete']]) {
    assert.equal(validateEnvelope(body([resource('a.b', actions)])).ok, true, actions.join());
  }
  for (const actions of [[], ['destroy'], ['replace'], ['update', 'create'], ['create', 'update'], ['create', 'create'], ['delete', 'delete'], ['no-op', 'create'], ['CREATE'], 'create', ['create', 'delete', 'create'], [1]]) {
    bad(JSON.stringify({ ...makeEnvelope(), resource_changes: [{ address: 'a.b', change: { actions } }] }));
  }
});

test('duplicate addresses and unsorted lists are MALFORMED (never silently re-sorted)', () => {
  bad(body([resource('a.b'), resource('a.b')]));
  bad(JSON.stringify({ ...makeEnvelope(), resource_changes: [resource('b.x'), resource('a.x')] }));
  assert.equal(validateEnvelope(body([resource('a.x'), resource('b.x')])).ok, true);
});

test('byte order, not locale order: uppercase sorts before lowercase', () => {
  assert.equal(validateEnvelope(body([resource('A.x'), resource('a.x')])).ok, true);
  bad(JSON.stringify({ ...makeEnvelope(), resource_changes: [resource('a.x'), resource('A.x')] }));
});

test('floats, null, booleans and exponent numbers are rejected', () => {
  bad(bodyOf(makeEnvelope()).replace('"contractRevision":3', '"contractRevision":3.0'));
  bad(bodyOf(makeEnvelope()).replace('"contractRevision":3', '"contractRevision":3e0'));
  bad(bodyOf(makeEnvelope()).replace('"contractRevision":3', '"contractRevision":03'));
  bad(bodyOf(makeEnvelope()).replace('"contractRevision":3', '"contractRevision":null'));
  bad(bodyOf(makeEnvelope()).replace('"schemaVersion":1', '"schemaVersion":true'));
});

test('duplicate JSON keys are rejected, including nested', () => {
  const raw = bodyOf(makeEnvelope());
  bad(raw.replace('"schemaVersion":1', '"schemaVersion":1,"schemaVersion":1'));
  bad(raw.replace('"change":{"actions":["update"]}', '"change":{"actions":["update"],"actions":["delete"]}'));
});

test('non-ASCII and control characters are rejected without normalisation', () => {
  bad(raw('ünï'));
  bad(`${bodyOf(makeEnvelope())}\u0000`);
  bad(bodyOf(makeEnvelope()).replace('terraform_data', 'terraform\u200b_data'));
  function raw(addr) {
    return bodyOf(makeEnvelope({ resource_changes: [resource(addr)] }));
  }
});

test('JSON depth is bounded', () => {
  let nested = '"x"';
  for (let i = 0; i < 10; i += 1) nested = `{"a":${nested}}`;
  bad(`{"commitSha":"${FIX.sha}","deep":${nested}}`);
});

test('canonical resource_changes storage cap (122,880 bytes) is enforced', () => {
  // 500 resources of ~250-char addresses is ~140 KB canonical: over the storage cap.
  const addrs = Array.from({ length: 500 }, (_, i) => `r.${String(i).padStart(3, '0')}${'a'.repeat(246)}`);
  const raw = body(addrs.map((a) => resource(a)));
  assert.ok(Buffer.byteLength(raw) <= MAX_BODY_BYTES);
  bad(raw);
});

test('body-swap protection: any field change changes the digest and the audience', () => {
  const base = envelopeDigest(makeEnvelope());
  for (const o of [
    { issueId: '10002' },
    { contractRevision: 4 },
    { planFingerprint: FIX.otherFingerprint },
    { commitSha: FIX.otherSha },
    { terraformVersion: '1.9.9' },
    { formatVersion: '1.3' },
    { resource_changes: [resource('terraform_data.approved_change', ['delete'])] },
    { resource_changes: [resource('terraform_data.other')] }
  ]) {
    assert.notEqual(envelopeDigest(makeEnvelope(o)), base, JSON.stringify(Object.keys(o)));
  }
  // delete,create is not create,delete
  assert.notEqual(
    envelopeDigest(makeEnvelope({ resource_changes: [resource('a.b', ['delete', 'create'])] })),
    envelopeDigest(makeEnvelope({ resource_changes: [resource('a.b', ['create', 'delete'])] }))
  );
});

test('audienceMatches: exact string only, constant length, no array', () => {
  const e = makeEnvelope();
  const aud = expectedAudience(e);
  assert.equal(audienceMatches(aud, e), true);
  assert.equal(audienceMatches(`${aud} `, e), false);
  assert.equal(audienceMatches(aud.toUpperCase(), e), false);
  assert.equal(audienceMatches([aud], e), false);
  assert.equal(audienceMatches(undefined, e), false);
  assert.equal(audienceMatches(expectedAudience(makeEnvelope({ issueId: '10002' })), e), false);
});

test('GOLDEN VECTOR: JS reproduces the shared canonical bytes, digest and audience', () => {
  const g = JSON.parse(readFileSync(new URL('../../tests/fixtures/evidence-golden.json', import.meta.url), 'utf8'));
  assert.equal(canonicalize(g.envelope), g.canonical);
  assert.equal(envelopeDigest(g.envelope), g.digest);
  assert.equal(expectedAudience(g.envelope), g.audience);
  assert.equal(g.audience.length, 78);
  assert.equal(validateEnvelope(g.canonical).ok, true);
  // the same data in a shuffled order produces the same bytes
  assert.equal(canonicalize(g.shuffled), g.canonical);
});

test('GOLDEN VECTOR is independent of this module: recompute the digest by hand', () => {
  const g = JSON.parse(readFileSync(new URL('../../tests/fixtures/evidence-golden.json', import.meta.url), 'utf8'));
  const hex = createHash('sha256').update(g.canonical, 'utf8').digest('hex');
  assert.equal(g.digest, `sha256:${hex}`);
  assert.equal(g.audience, `por:v1:sha256:${hex}`);
});

test('validateEnvelope never throws on hostile input', () => {
  for (const raw of [Symbol('x'), () => 1, new Uint8Array(3), { toString() { throw new Error('boom'); } }]) {
    assert.equal(validateEnvelope(raw).ok, false);
  }
});

test('evidenceEnvelope.mjs has no network or Forge imports', () => {
  const src = readFileSync(new URL('../src/policy/evidenceEnvelope.mjs', import.meta.url), 'utf8');
  assert.doesNotMatch(src, /\bfetch\s*\(|node:https?|node:net|node:dns|@forge\//);
});
