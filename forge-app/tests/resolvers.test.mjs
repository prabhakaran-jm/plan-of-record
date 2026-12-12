import test from 'node:test';
import assert from 'node:assert/strict';
import {
  loadDraftContract,
  saveDraftContract
} from '../src/resolvers/draft.mjs';

// --- Test doubles -----------------------------------------------------------

const CONTEXT = { extension: { issue: { id: '10001' } } };

// A controllable in-memory KVS mock. `throwOn` forces get/set to throw.
function makeKvs(initial, throwOn = {}) {
  const store = new Map();
  if (initial !== undefined) store.set('por:contract:v1:10001', initial);
  return {
    sets: [],
    async get(key) {
      if (throwOn.get) throw new Error('boom');
      return store.get(key);
    },
    async set(key, value) {
      if (throwOn.set) throw new Error('boom');
      this.sets.push({ key, value });
      store.set(key, value);
    }
  };
}

// Access doubles with fixed, strict-typed results.
const allowAccess = {
  assertCanViewIssue: async () => true,
  assertCanEditIssue: async () => true
};
const denyAccess = {
  assertCanViewIssue: async () => false,
  assertCanEditIssue: async () => false
};

const fixedNow = () => '2026-12-12T00:00:00.000Z';

function validPayload() {
  return {
    contract: {
      allowedAddresses: ['terraform_data.approved_change'],
      allowDestroy: false
    }
  };
}

// --- loadDraftContract ------------------------------------------------------

test('load returns exists:false when no record', async () => {
  const kvs = makeKvs(undefined);
  const res = await loadDraftContract({ context: CONTEXT, access: allowAccess, kvs });
  assert.deepEqual(res, { ok: true, exists: false, trusted: false });
});

test('load returns stored DRAFT record, trusted:false', async () => {
  const stored = { schemaVersion: 1, status: 'DRAFT', allowDestroy: false, allowedAddresses: ['a.b'], revision: 1 };
  const kvs = makeKvs(stored);
  const res = await loadDraftContract({ context: CONTEXT, access: allowAccess, kvs });
  assert.equal(res.ok, true);
  assert.equal(res.trusted, false);
  assert.deepEqual(res.contract, stored);
});

test('load preserves APPROVED status exactly (no conversion)', async () => {
  const stored = { schemaVersion: 1, status: 'APPROVED', allowDestroy: false, allowedAddresses: ['a.b'], revision: 3 };
  const kvs = makeKvs(stored);
  const res = await loadDraftContract({ context: CONTEXT, access: allowAccess, kvs });
  assert.equal(res.contract.status, 'APPROVED');
  assert.equal(res.trusted, false);
});

test('load denied when view permission not true', async () => {
  const kvs = makeKvs({ status: 'DRAFT' });
  const res = await loadDraftContract({ context: CONTEXT, access: denyAccess, kvs });
  assert.equal(res.ok, false);
  assert.equal(res.code, 'FORBIDDEN');
});

test('load denies on non-boolean truthy view result (strict === true)', async () => {
  const kvs = makeKvs({ status: 'DRAFT' });
  const weird = { assertCanViewIssue: async () => ({}), assertCanEditIssue: async () => true };
  const res = await loadDraftContract({ context: CONTEXT, access: weird, kvs });
  assert.equal(res.code, 'FORBIDDEN');
});

test('load invalid identity rejected without storage access', async () => {
  const kvs = makeKvs({ status: 'DRAFT' });
  const res = await loadDraftContract({
    context: { extension: { issue: { id: '0' } } },
    access: allowAccess,
    kvs
  });
  assert.equal(res.code, 'INVALID_IDENTITY');
});

test('load surfaces generic storage error on kvs.get throw', async () => {
  const kvs = makeKvs(undefined, { get: true });
  const res = await loadDraftContract({ context: CONTEXT, access: allowAccess, kvs });
  assert.equal(res.code, 'STORAGE_ERROR');
  assert.equal(res.error, 'Storage unavailable');
});

// --- saveDraftContract ------------------------------------------------------

test('save writes DRAFT record when absent, trusted:false', async () => {
  const kvs = makeKvs(undefined);
  const res = await saveDraftContract({ context: CONTEXT, payload: validPayload(), access: allowAccess, kvs, now: fixedNow });
  assert.equal(res.ok, true);
  assert.equal(res.trusted, false);
  assert.equal(res.contract.status, 'DRAFT');
  assert.equal(res.contract.revision, 1);
  assert.equal(kvs.sets.length, 1);
});

test('save over existing DRAFT increments revision', async () => {
  const kvs = makeKvs({ status: 'DRAFT', revision: 4, allowedAddresses: ['x'], allowDestroy: false, schemaVersion: 1 });
  const res = await saveDraftContract({ context: CONTEXT, payload: validPayload(), access: allowAccess, kvs, now: fixedNow });
  assert.equal(res.ok, true);
  assert.equal(res.contract.revision, 5);
  assert.equal(kvs.sets.length, 1);
});

test('save refused over APPROVED record, no write', async () => {
  const kvs = makeKvs({ status: 'APPROVED', revision: 2 });
  const res = await saveDraftContract({ context: CONTEXT, payload: validPayload(), access: allowAccess, kvs, now: fixedNow });
  assert.equal(res.code, 'NOT_OVERWRITABLE');
  assert.equal(kvs.sets.length, 0);
});

test('save refused over unknown status, no write', async () => {
  const kvs = makeKvs({ status: 'PENDING', revision: 1 });
  const res = await saveDraftContract({ context: CONTEXT, payload: validPayload(), access: allowAccess, kvs, now: fixedNow });
  assert.equal(res.code, 'NOT_OVERWRITABLE');
  assert.equal(kvs.sets.length, 0);
});

test('save refused over malformed/missing-status record, no write', async () => {
  const kvs = makeKvs({ revision: 1 }); // no status field
  const res = await saveDraftContract({ context: CONTEXT, payload: validPayload(), access: allowAccess, kvs, now: fixedNow });
  assert.equal(res.code, 'NOT_OVERWRITABLE');
  assert.equal(kvs.sets.length, 0);
});

test('save denied when edit permission not true, no write', async () => {
  const kvs = makeKvs(undefined);
  const res = await saveDraftContract({ context: CONTEXT, payload: validPayload(), access: denyAccess, kvs, now: fixedNow });
  assert.equal(res.code, 'FORBIDDEN');
  assert.equal(kvs.sets.length, 0);
});

test('save denies on truthy non-boolean edit result (strict === true), no write', async () => {
  const kvs = makeKvs(undefined);
  const weird = { assertCanViewIssue: async () => true, assertCanEditIssue: async () => 1 };
  const res = await saveDraftContract({ context: CONTEXT, payload: validPayload(), access: weird, kvs, now: fixedNow });
  assert.equal(res.code, 'FORBIDDEN');
  assert.equal(kvs.sets.length, 0);
});

test('save rejects forged server-controlled field, no write', async () => {
  const kvs = makeKvs(undefined);
  const payload = { contract: { allowedAddresses: ['a.b'], allowDestroy: false, status: 'APPROVED' } };
  const res = await saveDraftContract({ context: CONTEXT, payload, access: allowAccess, kvs, now: fixedNow });
  assert.equal(res.code, 'INVALID_CONTRACT');
  assert.equal(kvs.sets.length, 0);
});

test('save rejects invalid contract, no write', async () => {
  const kvs = makeKvs(undefined);
  const payload = { contract: { allowedAddresses: [], allowDestroy: false } };
  const res = await saveDraftContract({ context: CONTEXT, payload, access: allowAccess, kvs, now: fixedNow });
  assert.equal(res.code, 'INVALID_CONTRACT');
  assert.equal(kvs.sets.length, 0);
});

test('save invalid identity rejected without storage access', async () => {
  const kvs = makeKvs(undefined);
  const res = await saveDraftContract({
    context: { extension: { issue: { id: 'abc' } } },
    payload: validPayload(),
    access: allowAccess,
    kvs,
    now: fixedNow
  });
  assert.equal(res.code, 'INVALID_IDENTITY');
  assert.equal(kvs.sets.length, 0);
});

test('save surfaces generic storage error on kvs.set throw', async () => {
  const kvs = makeKvs(undefined, { set: true });
  const res = await saveDraftContract({ context: CONTEXT, payload: validPayload(), access: allowAccess, kvs, now: fixedNow });
  assert.equal(res.code, 'STORAGE_ERROR');
  assert.equal(res.error, 'Storage unavailable');
});

test('save surfaces generic storage error on kvs.get throw', async () => {
  const kvs = makeKvs(undefined, { get: true });
  const res = await saveDraftContract({ context: CONTEXT, payload: validPayload(), access: allowAccess, kvs, now: fixedNow });
  assert.equal(res.code, 'STORAGE_ERROR');
});

// numeric context id is accepted and canonicalized to string
test('numeric context issue id is accepted', async () => {
  const kvs = makeKvs(undefined);
  const res = await saveDraftContract({
    context: { extension: { issue: { id: 10001 } } },
    payload: validPayload(),
    access: allowAccess,
    kvs,
    now: fixedNow
  });
  assert.equal(res.ok, true);
  assert.equal(kvs.sets[0].key, 'por:contract:v1:10001');
});
