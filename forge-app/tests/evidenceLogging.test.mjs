import { test } from 'node:test';
import assert from 'node:assert/strict';
import { evidenceTrigger } from '../src/resolvers/evidenceTrigger.mjs';
import { LOG_OPERATIONS, LOG_OUTCOMES, STORAGE_LOG_CODES } from '../src/storage/evidenceStore.mjs';
import { EVIDENCE_CODES } from '../src/policy/evidenceVerdict.mjs';
import { StorageFailure } from './_kvsMock.mjs';
import { makeWorld, approvedSeed, makeApproval, makeContract, NOW, FIX, RESOURCE } from './_evidenceHarness.mjs';

const ALLOWED_KEYS = ['op', 'outcome', 'code', 'status'];
const res = (address, actions = ['update']) => ({ address, change: { actions } });

// Values that must NEVER appear in a log line.
const FORBIDDEN = [
  FIX.issueId, '5555555555', FIX.repositoryId, FIX.repositoryOwnerId, FIX.repository, 'example-owner',
  FIX.workflowRef, 'plan-evidence.yml', FIX.sha, FIX.otherSha, FIX.fingerprint, FIX.otherFingerprint,
  RESOURCE, 'terraform_data', 'synthetic-jti', 'sha256:', 'por:v1:', 'Bearer', 'eyJ', 'acct-approver',
  'acct-author', 'kid-1', 'kid-2', 'raw storage message', 'boom', 'refs/heads', '1.9.8'
];

function assertClean(logs, label) {
  const text = JSON.stringify(logs);
  for (const bad of FORBIDDEN) assert.equal(text.includes(bad), false, `${label}: log leaked "${bad}"`);
  for (const entry of logs) {
    assert.deepEqual(Object.keys(entry).filter((k) => !ALLOWED_KEYS.includes(k)), [], `${label}: extra keys`);
    assert.ok(LOG_OPERATIONS.includes(entry.op), `${label}: op ${entry.op}`);
    assert.ok(LOG_OUTCOMES.includes(entry.outcome), `${label}: outcome ${entry.outcome}`);
    if (entry.code !== undefined) {
      // requirement 9.1: a code is from EVIDENCE_CODES or the storage allowlist
      const ok = EVIDENCE_CODES.includes(entry.code) || STORAGE_LOG_CODES.includes(entry.code);
      assert.ok(ok, `${label}: code ${entry.code}`);
    }
    if (entry.status !== undefined) assert.ok(Number.isInteger(entry.status) && entry.status >= 100 && entry.status <= 599);
  }
}

async function everyPath() {
  const all = [];
  const run = async (label, setup, opts = {}) => {
    const w = makeWorld(setup?.world);
    setup?.after?.(w);
    const built = w.request(opts);
    await evidenceTrigger({
      request: built.req, configRaw: setup?.config ?? w.configRaw, contractStore: w.contractStore,
      evidenceStore: w.evidenceStore, now: () => NOW * 1000, logger: (e) => all.push({ label, e })
    });
    // second call: idempotent retry or conflict, exercises the stored-row paths
    await evidenceTrigger({
      request: built.req, configRaw: setup?.config ?? w.configRaw, contractStore: w.contractStore,
      evidenceStore: w.evidenceStore, now: () => NOW * 1000, logger: (e) => all.push({ label: `${label}/retry`, e })
    });
    for (const entry of w.logs) all.push({ label: `${label}/store`, e: entry });
  };
  await run('pass');
  await run('blocked', null, { envelopeOverrides: { resource_changes: [res('terraform_data.other')] } });
  await run('reapproval', null, { envelopeOverrides: { planFingerprint: FIX.otherFingerprint } });
  await run('unknown-forget', null, { envelopeOverrides: { resource_changes: [res(RESOURCE, ['forget'])] } });
  await run('method', null, { method: 'GET' });
  await run('malformed', null, { body: '{}' });
  await run('no-auth', null, { headers: {} });
  await run('bad-kid', null, { headerOverrides: { kid: 'kid-9' } });
  await run('bad-aud', null, { claimOverrides: { aud: 'x' } });
  await run('wrong-producer', null, { claimOverrides: { repository_id: '1' } });
  await run('pull-request', null, { claimOverrides: { event_name: 'pull_request' } });
  await run('bad-config', { config: 'not json' });
  await run('no-approval', { world: { seed: approvedSeed({ approval: null }) } });
  await run('trusted-approval', { world: { seed: approvedSeed({ approval: makeApproval({ trusted: true }) }) } });
  await run('wrong-revision', { world: { seed: approvedSeed({ contract: makeContract({ revision: 9 }) }) } });
  await run('storage-write', { after: (w) => w.kvs.addFault(({ kind }) => (kind === 'transact' ? new StorageFailure('INTERNAL_ERROR', 500) : undefined)) });
  await run('storage-422', { after: (w) => w.kvs.addFault(({ kind }) => (kind === 'transact' ? new StorageFailure('UNPROCESSABLE_ENTITY', 422) : undefined)) });
  await run('storage-read', { after: (w) => w.kvs.setThrowOn({ entityGet: true }) });
  return all;
}

test('across EVERY handler path logs contain only the allowed keys, labels, codes and statuses', async () => {
  const all = await everyPath();
  assert.ok(all.length > 20, `expected many log entries, got ${all.length}`);
  for (const { label, e } of all) assertClean([e], label);
});

test('no log line contains a token, claim value, id, fingerprint, address, config or key', async () => {
  const all = await everyPath();
  assertClean(all.map((x) => x.e), 'all');
});

test('an unknown signing key logs only the KEY_NOT_PINNED outcome (no key id)', async () => {
  const logs = [];
  const w = makeWorld();
  const built = w.request({ headerOverrides: { kid: 'kid-unknown-777' } });
  await evidenceTrigger({
    request: built.req, configRaw: w.configRaw, contractStore: w.contractStore,
    evidenceStore: w.evidenceStore, now: () => NOW * 1000, logger: (e) => logs.push(e)
  });
  assert.deepEqual(logs, [{ op: 'parseToken', outcome: 'KEY_NOT_PINNED', code: 'UNAUTHENTICATED' }]);
  assert.equal(JSON.stringify(logs).includes('kid-unknown-777'), false);
});

test('a missing config logs only CONFIG_ERROR', async () => {
  const logs = [];
  const w = makeWorld();
  await evidenceTrigger({
    request: w.request().req, configRaw: undefined, contractStore: w.contractStore,
    evidenceStore: w.evidenceStore, now: () => NOW * 1000, logger: (e) => logs.push(e)
  });
  assert.deepEqual(logs, [{ op: 'verifyEvidence', outcome: 'CONFIG_ERROR', code: 'CONFIG_ERROR' }]);
});

test('an idempotent retry and a conflict log fixed labels only', async () => {
  const logs = [];
  const w = makeWorld();
  const a = w.request();
  const b = w.request({ envelopeOverrides: { resource_changes: [res(RESOURCE), res('terraform_data.second')] } });
  const call = (built) => evidenceTrigger({
    request: built.req, configRaw: w.configRaw, contractStore: w.contractStore,
    evidenceStore: w.evidenceStore, now: () => NOW * 1000, logger: (e) => logs.push(e)
  });
  await call(a);
  await call(a);
  await call(b);
  assert.ok(logs.some((l) => l.outcome === 'IDEMPOTENT'));
  assert.ok(logs.some((l) => l.outcome === 'REPLAY_CONFLICT'));
  assertClean(logs, 'retry-conflict');
});

test('storage failures are logged by allowlisted code and status only, never message text', async () => {
  const logs = [];
  const w = makeWorld();
  w.kvs.addFault(({ kind }) => (kind === 'transact' ? new StorageFailure('INTERNAL_ERROR', 500) : undefined));
  const evLogs = [];
  w.evidenceStore = (await import('../src/storage/evidenceStore.mjs')).makeEvidenceStore({
    kvs: w.kvs, Filter: (await import('@forge/kvs')).Filter, FilterConditions: (await import('@forge/kvs')).FilterConditions,
    logger: (e) => evLogs.push(e)
  });
  await evidenceTrigger({
    request: w.request().req, configRaw: w.configRaw, contractStore: w.contractStore,
    evidenceStore: w.evidenceStore, now: () => NOW * 1000, logger: (e) => logs.push(e)
  });
  assert.ok(evLogs.some((l) => l.outcome === 'STORAGE_ERROR' && l.code === 'UNRECOGNISED' && l.status === 500));
  assertClean([...logs, ...evLogs], 'storage');
  assert.equal(JSON.stringify([...logs, ...evLogs]).includes('raw storage message'), false);
});

test('a throwing logger never changes the response', async () => {
  const w = makeWorld();
  const noisy = () => { throw new Error('logger exploded'); };
  const call = (built, extra) => evidenceTrigger({
    request: built.req, configRaw: w.configRaw, contractStore: w.contractStore,
    evidenceStore: w.evidenceStore, now: () => NOW * 1000, logger: noisy, ...extra
  });
  assert.equal((await call(w.request())).outputKey, 'pass');
  assert.equal((await call(w.request())).outputKey, 'pass'); // idempotent path with a throwing logger
  assert.equal((await call(w.request({ claimOverrides: { repository_id: '1' } }))).outputKey, 'wrong-producer');
  assert.equal((await call(w.request({ method: 'GET' }))).outputKey, 'malformed');
});

test('the handler source logs only through the fixed-label function', async () => {
  const { readFileSync } = await import('node:fs');
  const src = readFileSync(new URL('../src/resolvers/evidenceTrigger.mjs', import.meta.url), 'utf8');
  const code = src.split('\n').filter((l) => !l.trim().startsWith('//')).join('\n');
  // console is used exactly once, inside the default logger
  assert.equal((code.match(/console\./g) || []).length, 1);
  // never logs an exception object, message or stack
  assert.doesNotMatch(code, /\.message|\.stack|String\(err|JSON\.stringify\((err|request|claims|envelope|config)/);
  // the only stringify is the default logger's, over the already-sanitised `entry`
  assert.equal((code.match(/JSON\.stringify\(/g) || []).length, 1);
  assert.match(code, /JSON\.stringify\(entry\)/);
});
