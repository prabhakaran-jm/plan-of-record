import test from 'node:test';
import assert from 'node:assert/strict';
import { Filter, FilterConditions } from '@forge/kvs';
import { approveContract } from '../src/resolvers/approve.mjs';
import { makeContractStore } from '../src/storage/contractStore.mjs';
import { makeKvsMock } from './_kvsMock.mjs';

const ISSUE = '10001';
const ENTITY_KEY = `change-contract:${ISSUE}`;
const VALID_FP = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
const APPROVER = 'approver-9';
const AUTHOR = 'author-1';

const fixedNow = () => '2026-12-12T00:00:00.000Z';
const ctx = (accountId = APPROVER) => ({ accountId, extension: { issue: { id: ISSUE } } });

function seedDraft(overrides = {}) {
  return {
    schemaVersion: 1,
    status: 'DRAFT',
    allowDestroy: false,
    allowedAddresses: ['terraform_data.approved_change'],
    revision: 1,
    authorAccountId: AUTHOR,
    updatedAt: 't0',
    ...overrides
  };
}

function setup({ draft = seedDraft(), canEdit = true } = {}) {
  const seedEntities = draft ? { 'change-contract': { [ENTITY_KEY]: draft } } : {};
  const kvs = makeKvsMock({ entities: seedEntities });
  const store = makeContractStore({ kvs, Filter, FilterConditions });
  const access = { assertCanEditIssue: async () => canEdit };
  return { kvs, store, access };
}

function approveWith({ store, access }, payload, context = ctx()) {
  return approveContract({ context, payload, access, contractStore: store, now: fixedNow });
}

const goodPayload = { fingerprint: VALID_FP, expectedRevision: 1 };

// --- authorization (P1) ---

test('approve denied when canEdit not true -> FORBIDDEN, no write (P1)', async () => {
  const s = setup({ canEdit: false });
  const r = await approveWith(s, goodPayload);
  assert.equal(r.code, 'FORBIDDEN');
  assert.equal(s.kvs._cells.get('approval'), undefined);
});

test('approve denied when canEdit is truthy non-boolean (strict) (P1)', async () => {
  const s = setup({ canEdit: 'yes' });
  const r = await approveWith(s, goodPayload);
  assert.equal(r.code, 'FORBIDDEN');
});

// --- identity (P2) ---

test('approver identity from context; payload approver ignored (P2)', async () => {
  const s = setup();
  const r = await approveWith(s, { ...goodPayload, approverAccountId: 'spoofed' });
  assert.equal(r.ok, true);
  assert.equal(r.approval.approverAccountId, APPROVER);
});

test('missing approver identity -> NO_IDENTITY', async () => {
  const s = setup();
  const r = await approveContract({
    context: { extension: { issue: { id: ISSUE } } }, // no accountId
    payload: goodPayload, access: s.access, contractStore: s.store, now: fixedNow
  });
  assert.equal(r.code, 'NO_IDENTITY');
});

// --- self-approval (P3) ---

test('approver === author -> FORBIDDEN (strict self-approval block) (P3)', async () => {
  const s = setup();
  const r = await approveWith(s, goodPayload, ctx(AUTHOR));
  assert.equal(r.code, 'FORBIDDEN');
  assert.equal(s.kvs._cells.get('approval'), undefined);
});

test('different approver with EDIT_ISSUES succeeds (P1, P3)', async () => {
  const s = setup();
  const r = await approveWith(s, goodPayload, ctx('someone-else'));
  assert.equal(r.ok, true);
});

// --- fingerprint / evidence (P4) ---

test('invalid fingerprint -> INVALID_EVIDENCE, no write (P4)', async () => {
  const s = setup();
  const r = await approveWith(s, { fingerprint: 'nope', expectedRevision: 1 });
  assert.equal(r.code, 'INVALID_EVIDENCE');
  assert.equal(s.kvs._cells.get('approval'), undefined);
});

test('missing/invalid expectedRevision -> INVALID_EVIDENCE (P4)', async () => {
  const s = setup();
  assert.equal((await approveWith(s, { fingerprint: VALID_FP })).code, 'INVALID_EVIDENCE');
  assert.equal((await approveWith(s, { fingerprint: VALID_FP, expectedRevision: 0 })).code, 'INVALID_EVIDENCE');
  assert.equal((await approveWith(s, { fingerprint: VALID_FP, expectedRevision: '1' })).code, 'INVALID_EVIDENCE');
});

// --- binding + audit (P5, P6) ---

test('written record binds revision + scope + allowDestroy + fingerprint (P5)', async () => {
  const s = setup({ draft: seedDraft({ allowDestroy: true, allowedAddresses: ['a.b', 'c.d'] }) });
  const r = await approveWith(s, goodPayload);
  assert.equal(r.ok, true);
  assert.equal(r.approval.contractRevision, 1);
  assert.deepEqual(r.approval.allowedAddresses, ['a.b', 'c.d']);
  assert.equal(r.approval.allowDestroy, true);
  assert.equal(r.approval.planFingerprint, VALID_FP);
});

test('record has approver, approvedAt, revision, fingerprint (P6)', async () => {
  const s = setup();
  const r = await approveWith(s, goodPayload);
  assert.equal(r.approval.approverAccountId, APPROVER);
  assert.equal(r.approval.approvedAt, '2026-12-12T00:00:00.000Z');
  assert.equal(r.approval.contractRevision, 1);
  assert.equal(r.approval.planFingerprint, VALID_FP);
});

// --- immutability (P7) ---

test('sequential second approval -> NOT_APPROVABLE (draft already APPROVED) (P7)', async () => {
  // After the first approval the draft entity is APPROVED, so a sequential second
  // request is rejected at the status guard (NOT_APPROVABLE) before the
  // transaction. The ALREADY_APPROVED (notExists-guard) path is exercised at the
  // contractStore level under a true concurrent race (contractStore.test.mjs).
  const s = setup();
  const first = await approveWith(s, goodPayload);
  const second = await approveWith(s, goodPayload);
  assert.equal(first.ok, true);
  assert.equal(second.code, 'NOT_APPROVABLE');
  // original approval record is intact (not overwritten)
  const rec = s.kvs._cells.get('approval').get(`por:approval:v1:${ISSUE}:1`);
  assert.equal(rec.status, 'APPROVED');
});

// --- staleness / not approvable (P8, P12) ---

test('expectedRevision mismatch -> STALE_REVISION (P8)', async () => {
  const s = setup({ draft: seedDraft({ revision: 2 }) });
  const r = await approveWith(s, { fingerprint: VALID_FP, expectedRevision: 1 });
  assert.equal(r.code, 'STALE_REVISION');
});

test('no draft -> NOT_APPROVABLE', async () => {
  const s = setup({ draft: null });
  const r = await approveWith(s, goodPayload);
  assert.equal(r.code, 'NOT_APPROVABLE');
});

test('missing author -> NOT_APPROVABLE (P12)', async () => {
  const s = setup({ draft: seedDraft({ authorAccountId: undefined }) });
  const r = await approveWith(s, goodPayload);
  assert.equal(r.code, 'NOT_APPROVABLE');
  assert.equal(s.kvs._cells.get('approval'), undefined);
});

test('non-DRAFT status -> NOT_APPROVABLE', async () => {
  const s = setup({ draft: seedDraft({ status: 'APPROVED' }) });
  const r = await approveWith(s, goodPayload);
  assert.equal(r.code, 'NOT_APPROVABLE');
});

// --- provisional labelling (P10) ---

test('record + response labelled PROVISIONAL / trusted:false (P10)', async () => {
  const s = setup();
  const r = await approveWith(s, goodPayload);
  assert.equal(r.trusted, false);
  assert.equal(r.evidenceLevel, 'PROVISIONAL');
  assert.equal(r.approval.evidenceLevel, 'PROVISIONAL');
  assert.equal(r.approval.trusted, false);
});

// --- storage error ---

test('store transaction throw -> STORAGE_ERROR', async () => {
  const s = setup();
  s.kvs.setThrowOn({ transact: true });
  const r = await approveWith(s, goodPayload);
  assert.equal(r.code, 'STORAGE_ERROR');
});
