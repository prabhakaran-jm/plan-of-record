import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { Filter, FilterConditions } from '@forge/kvs';
import {
  makeEvidenceStore,
  evidenceKeys,
  sanitizeError,
  isConditionFailure,
  PLAN_EVIDENCE_ATTRIBUTES,
  EVIDENCE_ENTITY,
  MAX_RECORD_BYTES,
  MAX_ENTITY_ATTRIBUTES,
  MAX_ATTRIBUTE_NAME_LENGTH,
  CONDITION_FAILURE_CODES
} from '../src/storage/evidenceStore.mjs';
import { makeKvsMock, StorageFailure, ConditionFailure } from './_kvsMock.mjs';
import { FIX } from './_evidenceFixtures.mjs';

const ENTITY = EVIDENCE_ENTITY;
const RUN = evidenceKeys.runKey(FIX.issueId, FIX.revision, '5555555555', '1');
const LATEST = evidenceKeys.latestKey(FIX.issueId, FIX.revision);

const makeRecord = (o = {}) => ({
  evidenceId: `${FIX.issueId}:${FIX.revision}:5555555555:1`,
  schemaVersion: 1,
  kind: 'RUN',
  issueId: FIX.issueId,
  contractRevision: FIX.revision,
  planFingerprint: FIX.fingerprint,
  approvalFingerprint: FIX.fingerprint,
  verdict: 'PASS',
  verdictCode: 'NONE',
  violations: [],
  evidenceAuthenticity: 'AUTHENTICATED_OIDC',
  approvalEvidenceLevel: 'PROVISIONAL',
  approvalTrusted: false,
  envelopeDigest: `sha256:${'e'.repeat(64)}`,
  resourceChanges: [{ address: 'a.b', actions: ['update'] }],
  resourceCount: 1,
  receivedAt: '2026-12-16T00:00:00.000Z',
  ...o
});
const makePointer = (o = {}) => ({
  schemaVersion: 1,
  kind: 'LATEST',
  issueId: FIX.issueId,
  contractRevision: FIX.revision,
  verdict: 'PASS',
  latestEvidenceId: `${FIX.issueId}:${FIX.revision}:5555555555:1`,
  ...o
});

function setup(seed) {
  const kvs = makeKvsMock(seed);
  const logs = [];
  const store = makeEvidenceStore({ kvs, Filter, FilterConditions, logger: (e) => logs.push(e) });
  return { kvs, store, logs };
}
const write = (store, o = {}) =>
  store.recordEvidence({ runKey: RUN, record: makeRecord(), latestKey: LATEST, latestPointer: makePointer(), ...o });

test('keys: digit-only segments, fixed prefixes, validated before use', () => {
  assert.equal(RUN, 'evidence:v1:10001:3:5555555555:1');
  assert.equal(LATEST, 'evidence-latest:v1:10001:3');
  assert.equal(evidenceKeys.evidenceId('10001', 3, '5555555555', '1'), '10001:3:5555555555:1');
  assert.notEqual(RUN, LATEST);
  assert.ok(RUN.length < 500 && LATEST.length < 500);
  for (const bad of [
    ['', 3, '1', '1'], ['0', 3, '1', '1'], ['1a', 3, '1', '1'], ['10001', 0, '1', '1'],
    ['10001', 1.5, '1', '1'], ['10001', 2147483648, '1', '1'], ['10001', 3, '', '1'],
    ['10001', 3, 'x', '1'], ['10001', 3, '1', ''], ['10001', 3, '1', '12345'], ['10001', '3', '1', '1'],
    [10001, 3, '1', '1'], ['10001:3', 3, '1', '1']
  ]) {
    assert.throws(() => evidenceKeys.runKey(...bad), TypeError, JSON.stringify(bad));
  }
  assert.throws(() => evidenceKeys.latestKey('x', 3), TypeError);
  assert.throws(() => evidenceKeys.latestKey('10001', 0), TypeError);
});

test('transaction shape: ONE transaction, TWO distinct keys, conditional run row, unconditional pointer', async () => {
  const { kvs, store } = setup();
  const seen = [];
  kvs.addFault(({ kind, ops }) => {
    seen.push({ kind, ops });
    return undefined;
  });
  assert.deepEqual(await write(store), { ok: true });
  assert.equal(seen.length, 1);
  assert.equal(seen[0].kind, 'transact');
  const [run, latest] = seen[0].ops;
  assert.equal(seen[0].ops.length, 2);
  assert.notEqual(run.key, latest.key);
  assert.equal(run.key, RUN);
  assert.equal(latest.key, LATEST);
  assert.equal(run.entityName, ENTITY);
  assert.equal(latest.entityName, ENTITY);
  // the run row carries exactly one condition: evidenceId notExists
  assert.deepEqual(run.conditions, [{ property: 'evidenceId', condition: 'NOT_EXISTS', values: [] }].map((c) => ({ ...c, values: run.conditions[0].values })));
  assert.equal(run.conditions.length, 1);
  assert.equal(run.conditions[0].property, 'evidenceId');
  assert.equal(run.conditions[0].condition, 'NOT_EXISTS');
  // the pointer is unconditional (display only, last write wins)
  assert.equal(latest.conditions.length, 0);
  // both rows were committed together
  assert.equal(kvs.size(ENTITY), 2);
  assert.deepEqual(kvs._writes.map((w) => w.key), [RUN, LATEST]);
});

test('no check(), no FAIL_IF_EXISTS, no deletes, no plain-kvs writes in the source', () => {
  // Comments are stripped: the header explains what is avoided, the CODE must not use it.
  const src = readFileSync(new URL('../src/storage/evidenceStore.mjs', import.meta.url), 'utf8')
    .split('\n')
    .filter((line) => !line.trim().startsWith('//'))
    .join('\n');
  assert.doesNotMatch(src, /\.check\(|FAIL_IF_EXISTS|keyPolicy|\.delete\(|kvs\.set\(|kvs\.get\(|\.entity\([^)]*\)\.set\(/);
  assert.doesNotMatch(src, /\bfetch\s*\(|node:https?|@forge\/api/);
});

test('write-once: a second write to the same run key is EXISTS and the stored row is unchanged', async () => {
  const { kvs, store } = setup();
  await write(store);
  const before = JSON.stringify(kvs.snapshot());
  const r = await write(store, { record: makeRecord({ verdict: 'BLOCKED', verdictCode: 'OUT_OF_SCOPE', violations: ['x'] }) });
  assert.deepEqual(r, { ok: false, code: 'EXISTS' });
  assert.equal(JSON.stringify(kvs.snapshot()), before);
  assert.equal((await store.readEvidence(RUN)).verdict, 'PASS');
});

test('atomic: when the run-row condition fails the pointer is NOT written either', async () => {
  const { kvs, store } = setup({ entities: { [ENTITY]: { [RUN]: makeRecord() } } });
  const before = JSON.stringify(kvs.snapshot());
  const r = await write(store);
  assert.equal(r.code, 'EXISTS');
  assert.equal(JSON.stringify(kvs.snapshot()), before); // no pointer appeared
  assert.equal(await store.readLatest(FIX.issueId, FIX.revision), null);
});

test('concurrent writes: exactly one winner, the rest are EXISTS, one row, one pointer', async () => {
  const { kvs, store } = setup();
  const results = await Promise.all(Array.from({ length: 12 }, () => write(store)));
  assert.equal(results.filter((r) => r.ok).length, 1);
  assert.equal(results.filter((r) => !r.ok && r.code === 'EXISTS').length, 11);
  assert.equal(kvs.size(ENTITY), 2);
  assert.equal(kvs._writes.filter((w) => w.key === RUN).length, 1);
});

test('concurrent writes with DIFFERENT bodies: the loser never overwrites the winner', async () => {
  const { store } = setup();
  const a = write(store, { record: makeRecord({ envelopeDigest: `sha256:${'a'.repeat(64)}` }) });
  const b = write(store, { record: makeRecord({ envelopeDigest: `sha256:${'b'.repeat(64)}` }) });
  const [ra, rb] = await Promise.all([a, b]);
  assert.equal([ra, rb].filter((r) => r.ok).length, 1);
  const stored = await store.readEvidence(RUN);
  assert.equal(stored.envelopeDigest, ra.ok ? `sha256:${'a'.repeat(64)}` : `sha256:${'b'.repeat(64)}`);
});

test('error mapping: only CONDITIONAL_CHECK_FAILED and KEY_CONFLICT are EXISTS', async () => {
  assert.deepEqual([...CONDITION_FAILURE_CODES], ['CONDITIONAL_CHECK_FAILED', 'KEY_CONFLICT']);
  for (const code of ['CONDITIONAL_CHECK_FAILED', 'KEY_CONFLICT']) {
    const { kvs, store } = setup();
    kvs.addFault(() => new StorageFailure(code, 400));
    assert.deepEqual(await write(store), { ok: false, code: 'EXISTS' }, code);
  }
});

test('error mapping: 422 UNPROCESSABLE_ENTITY is a STORAGE_ERROR, never a condition failure', async () => {
  const { kvs, store, logs } = setup();
  kvs.addFault(() => new StorageFailure('UNPROCESSABLE_ENTITY', 422));
  assert.deepEqual(await write(store), { ok: false, code: 'STORAGE_ERROR' });
  assert.equal(kvs.size(ENTITY), 0);
  assert.deepEqual(logs[0], { op: 'recordEvidence', outcome: 'STORAGE_ERROR', code: 'UNPROCESSABLE_ENTITY', status: 422 });
});

test('error mapping: every other or odd code is STORAGE_ERROR, matched case-sensitively and exactly', async () => {
  for (const code of ['INTERNAL_ERROR', 'RATE_LIMIT_EXCEEDED', 'conditional_check_failed', 'CONDITIONAL_CHECK_FAILED ', 'X', '', undefined, null, 5]) {
    const { kvs, store } = setup();
    kvs.addFault(() => Object.assign(new Error('CONDITIONAL_CHECK_FAILED in message text'), { code, responseDetails: { status: 500 } }));
    assert.deepEqual(await write(store), { ok: false, code: 'STORAGE_ERROR' }, String(code));
  }
  // message text is never inspected
  assert.equal(isConditionFailure(new Error('CONDITIONAL_CHECK_FAILED')), false);
  assert.equal(isConditionFailure(undefined), false);
});

test('a failed transaction leaves storage untouched (fail closed)', async () => {
  const { kvs, store } = setup();
  kvs.setThrowOn({ transact: true });
  assert.equal((await write(store)).code, 'STORAGE_ERROR');
  assert.equal(kvs.size(ENTITY), 0);
  assert.equal(kvs._writes.length, 0);
});

test('read errors propagate (the handler answers unavailable) and are logged by label only', async () => {
  const { kvs, store, logs } = setup();
  kvs.setThrowOn({ entityGet: true });
  await assert.rejects(store.readEvidence(RUN));
  await assert.rejects(store.readLatest(FIX.issueId, FIX.revision));
  assert.deepEqual(logs.map((l) => [l.op, l.outcome]), [['readEvidence', 'STORAGE_ERROR'], ['loadEvidence', 'STORAGE_ERROR']]);
});

test('reads are side-effect free and return null when absent', async () => {
  const { kvs, store } = setup();
  assert.equal(await store.readEvidence(RUN), null);
  assert.equal(await store.readLatest(FIX.issueId, FIX.revision), null);
  assert.equal(kvs._writes.length, 0);
});

test('MALFORMED is returned BEFORE any storage call: oversize, unknown attribute, bad provenance', async () => {
  const bad = [
    makeRecord({ extra: 1 }),
    makeRecord({ before: { password: 'x' } }),
    makeRecord({ evidenceAuthenticity: 'TRUSTED' }),
    makeRecord({ approvalEvidenceLevel: 'TRUSTED' }),
    makeRecord({ approvalTrusted: true }),
    makeRecord({ approvalTrusted: undefined }),
    makeRecord({ verdict: 'MAYBE' }),
    makeRecord({ kind: 'LATEST' }),
    makeRecord({ violations: 'x' }),
    makeRecord({ violations: Array.from({ length: 26 }, () => 'v') }),
    makeRecord({ violations: ['x'.repeat(601)] }),
    makeRecord({ violations: [5] }),
    makeRecord({ resourceChanges: [{ address: 'a'.repeat(MAX_RECORD_BYTES), actions: ['create'] }] }),
    null, undefined, 'x', [], 5
  ];
  for (const record of bad) {
    const { kvs, store } = setup();
    let called = false;
    kvs.addFault(() => { called = true; });
    assert.deepEqual(await write(store, { record }), { ok: false, code: 'MALFORMED' });
    assert.equal(called, false);
    assert.equal(kvs._writes.length, 0);
  }
});

test('MALFORMED: pointer must be LATEST and allowlisted; keys must be distinct strings', async () => {
  const { kvs, store } = setup();
  for (const args of [
    { latestPointer: makePointer({ kind: 'RUN' }) },
    { latestPointer: makePointer({ secret: 'x' }) },
    { latestPointer: null },
    { latestKey: RUN }, // same key twice would break the transaction rule
    { runKey: 5 },
    { latestKey: undefined }
  ]) {
    assert.deepEqual(await write(store, args), { ok: false, code: 'MALFORMED' });
  }
  assert.equal(kvs._writes.length, 0);
});

test('a record exactly at the size limit is accepted, one byte over is rejected', async () => {
  const { store } = setup();
  const base = makeRecord({ resourceChanges: [{ address: '', actions: [] }] });
  const room = MAX_RECORD_BYTES - Buffer.byteLength(JSON.stringify(base), 'utf8');
  const make = (n) => makeRecord({ resourceChanges: [{ address: 'a'.repeat(n), actions: [] }] });
  assert.equal((await write(store, { record: make(room) })).ok, true);
  const { store: s2 } = setup();
  assert.equal((await write(s2, { record: make(room + 1) })).code, 'MALFORMED');
});

test('attribute list stays within Forge limits (50 attributes, 30-char names, valid names)', () => {
  assert.ok(PLAN_EVIDENCE_ATTRIBUTES.length <= MAX_ENTITY_ATTRIBUTES);
  assert.equal(PLAN_EVIDENCE_ATTRIBUTES.length, 29);
  assert.equal(new Set(PLAN_EVIDENCE_ATTRIBUTES).size, PLAN_EVIDENCE_ATTRIBUTES.length);
  for (const name of PLAN_EVIDENCE_ATTRIBUTES) {
    assert.ok(name.length <= MAX_ATTRIBUTE_NAME_LENGTH, name);
    assert.match(name, /^[_A-Za-z][_0-9A-Za-z]*$/);
  }
  assert.equal(Math.max(...PLAN_EVIDENCE_ATTRIBUTES.map((n) => n.length)), 21);
  assert.ok(Object.isFrozen(PLAN_EVIDENCE_ATTRIBUTES));
});

test('every attribute the store writes (run row and pointer) is in the proposed list', async () => {
  const { kvs, store } = setup();
  await write(store);
  for (const rec of kvs._records) {
    for (const key of Object.keys(rec.value)) assert.ok(PLAN_EVIDENCE_ATTRIBUTES.includes(key), key);
  }
});

test('the manifest declares the plan-evidence entity with exactly the store attribute list', () => {
  const manifest = readFileSync(new URL('../manifest.yml', import.meta.url), 'utf8');
  assert.match(manifest, /- name: plan-evidence\n/);
  assert.doesNotMatch(manifest, /\n\s+indexes:/);
  const block = manifest.slice(manifest.indexOf('- name: plan-evidence'), manifest.indexOf('\npermissions:'));
  const names = [...block.matchAll(/^ {10}(\w+):\s*$/gm)].map((m) => m[1]);
  assert.deepEqual([...names].sort(), [...PLAN_EVIDENCE_ATTRIBUTES].sort());
});

test('sanitizeError allowlists codes and statuses', () => {
  assert.deepEqual(sanitizeError(new ConditionFailure()), { code: 'CONDITIONAL_CHECK_FAILED', status: 400 });
  assert.deepEqual(sanitizeError(new StorageFailure('SECRET-CODE-123', 500)), { code: 'UNRECOGNISED', status: 500 });
  assert.deepEqual(sanitizeError(new StorageFailure('INTERNAL_ERROR', 99999)), { code: 'UNRECOGNISED', status: null });
  assert.deepEqual(sanitizeError(undefined), { code: 'UNRECOGNISED', status: null });
  assert.deepEqual(sanitizeError('x'), { code: 'UNRECOGNISED', status: null });
});

test('logs: only fixed labels, allowlisted codes and statuses (never message text or values)', async () => {
  const { kvs, store, logs } = setup();
  kvs.addFault(() => new StorageFailure('INTERNAL_ERROR', 500));
  await write(store);
  kvs.clearFaults();
  await write(store);
  await write(store);
  const text = JSON.stringify(logs);
  assert.doesNotMatch(text, /raw storage message|10001|5555555555|evidence:v1|sha256|terraform|a\.b/);
  for (const entry of logs) {
    assert.deepEqual(Object.keys(entry).filter((k) => !['op', 'outcome', 'code', 'status'].includes(k)), []);
  }
});

test('a throwing logger never changes storage behaviour', async () => {
  const kvs = makeKvsMock();
  const store = makeEvidenceStore({ kvs, Filter, FilterConditions, logger: () => { throw new Error('boom'); } });
  assert.equal((await write(store)).ok, true);
  assert.equal((await write(store)).code, 'EXISTS');
});
