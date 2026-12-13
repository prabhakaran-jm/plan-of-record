import test from 'node:test';
import assert from 'node:assert/strict';
import { Filter, FilterConditions } from '@forge/kvs';
import {
  makeContractStore,
  isConditionFailure,
  sanitizeError,
  sameContractShape
} from '../src/storage/contractStore.mjs';
import {
  makeKvsMock,
  StorageFailure,
  DuplicateTransactionKey
} from './_kvsMock.mjs';

// NOTE: these tests run against an in-memory MOCK. They prove our code builds
// well-formed transactions and handles the documented outcomes. They do NOT
// prove live Forge behaviour (see _kvsMock.mjs header).

const ISSUE = '10001';
const ENTITY_KEY = `change-contract:${ISSUE}`;
const LEGACY_KEY = `por:contract:v1:${ISSUE}`;
const APPROVAL_KEY = (rev) => `por:approval:v1:${ISSUE}:${rev}`;

function setup(seed) {
  const kvs = makeKvsMock(seed);
  const logs = [];
  const store = makeContractStore({
    kvs,
    Filter,
    FilterConditions,
    logger: (entry) => logs.push(entry)
  });
  return { kvs, store, logs };
}

function draft(overrides = {}) {
  return {
    schemaVersion: 1,
    status: 'DRAFT',
    allowDestroy: false,
    allowedAddresses: ['terraform_data.approved_change'],
    revision: 1,
    authorAccountId: 'author-1',
    updatedAt: 't0',
    ...overrides
  };
}

const withDraft = (overrides) => ({
  entities: { 'change-contract': { [ENTITY_KEY]: draft(overrides) } }
});

function approvalArgs(revision = 1, recordOverrides = {}) {
  return {
    issueId: ISSUE,
    expectedRevision: revision,
    approvalStorageKey: APPROVAL_KEY(revision),
    approvalRecord: {
      approvalId: `${ISSUE}:${revision}`,
      status: 'APPROVED',
      trusted: false,
      ...recordOverrides
    },
    nextDraft: draft({ revision, status: 'APPROVED' })
  };
}

// ---------------------------------------------------------------------------
// Reads are side-effect-free (P14)
// ---------------------------------------------------------------------------

test('readContract: entity present, no write', async () => {
  const { store, kvs } = setup(withDraft());
  const before = kvs.snapshot();
  const r = await store.readContract(ISSUE);
  assert.equal(r.found, true);
  assert.equal(r.legacy, false);
  assert.deepEqual(kvs.snapshot(), before);
  assert.equal(kvs._writes.length, 0);
});

test('readContract surfaces a legacy KVS draft read-only, not approvable (P18)', async () => {
  const { store, kvs } = setup({
    legacy: { [LEGACY_KEY]: { status: 'DRAFT', revision: 3, allowedAddresses: ['x'], allowDestroy: false } }
  });
  const before = kvs.snapshot();
  const r = await store.readContract(ISSUE);
  assert.equal(r.legacy, true);
  assert.equal(r.approvable, false);
  assert.deepEqual(kvs.snapshot(), before);
});

test('readContract: nothing stored', async () => {
  const { store } = setup();
  assert.equal((await store.readContract(ISSUE)).found, false);
});

// ---------------------------------------------------------------------------
// Missing-key creation and repeated creation (P17)
// ---------------------------------------------------------------------------

test('first creation on a missing key succeeds', async () => {
  const { store, kvs } = setup();
  const r = await store.createFirstDraft({ issueId: ISSUE, draft: draft() });
  assert.equal(r.ok, true);
  assert.equal(kvs._cells.get('change-contract').get(ENTITY_KEY).revision, 1);
});

test('repeated creation: second loses with CONFLICT and leaves the first intact (P17)', async () => {
  const { store, kvs } = setup();
  await store.createFirstDraft({ issueId: ISSUE, draft: draft() });
  const before = kvs.snapshot();
  const second = await store.createFirstDraft({
    issueId: ISSUE,
    draft: draft({ authorAccountId: 'intruder' })
  });
  assert.equal(second.ok, false);
  assert.equal(second.code, 'CONFLICT');
  assert.deepEqual(kvs.snapshot(), before, 'failed create must not change state');
});

test('concurrent first creations: exactly one wins', async () => {
  const { store, kvs } = setup();
  const results = await Promise.all([
    store.createFirstDraft({ issueId: ISSUE, draft: draft({ authorAccountId: 'a' }) }),
    store.createFirstDraft({ issueId: ISSUE, draft: draft({ authorAccountId: 'b' }) })
  ]);
  assert.equal(results.filter((r) => r.ok).length, 1);
  assert.equal(results.filter((r) => r.code === 'CONFLICT').length, 1);
  assert.equal(kvs.size('change-contract'), 1);
});

// ---------------------------------------------------------------------------
// Valid and stale updates
// ---------------------------------------------------------------------------

test('valid update on matching revision/status', async () => {
  const { store, kvs } = setup(withDraft({ revision: 2 }));
  const r = await store.saveContract({ issueId: ISSUE, expectedRevision: 2, next: draft({ revision: 3 }) });
  assert.equal(r.ok, true);
  assert.equal(kvs._cells.get('change-contract').get(ENTITY_KEY).revision, 3);
});

test('stale update aborts STALE_REVISION and changes nothing', async () => {
  const { store, kvs } = setup(withDraft({ revision: 5 }));
  const before = kvs.snapshot();
  const r = await store.saveContract({ issueId: ISSUE, expectedRevision: 2, next: draft({ revision: 3 }) });
  assert.equal(r.ok, false);
  assert.equal(r.code, 'STALE_REVISION');
  assert.deepEqual(kvs.snapshot(), before);
});

test('update of an APPROVED entity is rejected (status guard)', async () => {
  const { store, kvs } = setup(withDraft({ revision: 1, status: 'APPROVED' }));
  const before = kvs.snapshot();
  const r = await store.saveContract({ issueId: ISSUE, expectedRevision: 1, next: draft({ revision: 2 }) });
  assert.equal(r.code, 'STALE_REVISION');
  assert.deepEqual(kvs.snapshot(), before);
});

// ---------------------------------------------------------------------------
// Atomic approval, competing approvals, never overwritten (P7, P9, P16)
// ---------------------------------------------------------------------------

test('approve writes the approval and flips the draft atomically', async () => {
  const { store, kvs } = setup(withDraft());
  const r = await store.approveContract(approvalArgs(1));
  assert.equal(r.ok, true);
  assert.equal(kvs._cells.get('change-contract').get(ENTITY_KEY).status, 'APPROVED');
  assert.equal(kvs._cells.get('approval').get(APPROVAL_KEY(1)).status, 'APPROVED');
});

test('competing approvals: the second is ALREADY_APPROVED and cannot overwrite (P9, P16)', async () => {
  const { store, kvs } = setup(withDraft());
  const first = await store.approveContract(approvalArgs(1));
  const before = kvs.snapshot();
  // The duplicate differs only in a DECLARED attribute (an undeclared marker is
  // rejected by the live service with 422 before the condition is evaluated).
  const second = await store.approveContract(approvalArgs(1, { evidenceLevel: 'DUPLICATE' }));
  assert.equal(first.ok, true);
  assert.equal(second.ok, false);
  assert.equal(second.code, 'ALREADY_APPROVED');
  assert.deepEqual(kvs.snapshot(), before, 'losing approval must change nothing');
  assert.equal(kvs._cells.get('approval').get(APPROVAL_KEY(1)).evidenceLevel, undefined);
});

test('simultaneous approvals: exactly one approval record exists', async () => {
  const { store, kvs } = setup(withDraft());
  const results = await Promise.all([
    store.approveContract(approvalArgs(1, { who: 'a' })),
    store.approveContract(approvalArgs(1, { who: 'b' }))
  ]);
  assert.equal(results.filter((r) => r.ok).length, 1);
  assert.equal(kvs.size('approval'), 1);
});

test('approve a stale revision: aborts and writes no approval record', async () => {
  const { store, kvs } = setup(withDraft({ revision: 2 }));
  const before = kvs.snapshot();
  const r = await store.approveContract(approvalArgs(1));
  assert.equal(r.code, 'STALE_REVISION');
  assert.deepEqual(kvs.snapshot(), before);
  assert.equal(kvs.size('approval'), 0);
});

// ---------------------------------------------------------------------------
// Save-versus-approve races (P13), both orderings
// ---------------------------------------------------------------------------

test('save commits first -> approve aborts, no approval record (P13)', async () => {
  const { store, kvs } = setup(withDraft());
  assert.equal((await store.saveContract({ issueId: ISSUE, expectedRevision: 1, next: draft({ revision: 2 }) })).ok, true);
  const approve = await store.approveContract(approvalArgs(1));
  assert.equal(approve.code, 'STALE_REVISION');
  assert.equal(kvs.size('approval'), 0);
});

test('approve commits first -> save aborts, approved draft unchanged (P13)', async () => {
  const { store, kvs } = setup(withDraft());
  assert.equal((await store.approveContract(approvalArgs(1))).ok, true);
  const before = kvs.snapshot();
  const save = await store.saveContract({ issueId: ISSUE, expectedRevision: 1, next: draft({ revision: 2 }) });
  assert.equal(save.ok, false);
  assert.equal(save.code, 'STALE_REVISION');
  assert.deepEqual(kvs.snapshot(), before);
});

test('concurrent save and approve: exactly one wins, state is consistent (P13)', async () => {
  const { store, kvs } = setup(withDraft());
  const [save, approve] = await Promise.all([
    store.saveContract({ issueId: ISSUE, expectedRevision: 1, next: draft({ revision: 2 }) }),
    store.approveContract(approvalArgs(1))
  ]);
  assert.equal([save, approve].filter((r) => r.ok).length, 1, 'exactly one winner');
  const entity = kvs._cells.get('change-contract').get(ENTITY_KEY);
  if (approve.ok) {
    assert.equal(entity.status, 'APPROVED');
    assert.equal(kvs.size('approval'), 1);
  } else {
    assert.equal(entity.revision, 2);
    assert.equal(kvs.size('approval'), 0, 'no partial approval after a lost approve');
  }
});

// ---------------------------------------------------------------------------
// Transaction shape: unique keys, failed transaction leaves no partial state
// ---------------------------------------------------------------------------

test('every store transaction uses unique keys (the mock would throw otherwise)', async () => {
  const { store } = setup(withDraft());
  // None of these may raise DuplicateTransactionKey.
  await store.saveContract({ issueId: ISSUE, expectedRevision: 1, next: draft({ revision: 2 }) });
  await store.approveContract(approvalArgs(2));
  await store.createFirstDraft({ issueId: '10002', draft: draft() });
});

test('the mock rejects a transaction that reuses a key', async () => {
  const kvs = makeKvsMock();
  await assert.rejects(
    kvs.transact()
      .set('k', { a: 1 }, { entityName: 'change-contract' })
      .set('k', { a: 2 }, { entityName: 'change-contract' })
      .execute(),
    DuplicateTransactionKey
  );
  assert.equal(kvs._writes.length, 0);
});

test('a failing second condition leaves NO partial state from the first set', async () => {
  // Draft guard passes but the approval already exists: the draft flip must
  // not be applied.
  const seed = withDraft();
  seed.entities.approval = { [APPROVAL_KEY(1)]: { approvalId: `${ISSUE}:1`, status: 'APPROVED' } };
  const { store, kvs } = setup(seed);
  const before = kvs.snapshot();
  const r = await store.approveContract(approvalArgs(1));
  assert.equal(r.ok, false);
  assert.equal(r.code, 'ALREADY_APPROVED');
  assert.deepEqual(kvs.snapshot(), before);
  assert.equal(kvs._cells.get('change-contract').get(ENTITY_KEY).status, 'DRAFT');
});

// ---------------------------------------------------------------------------
// Fix 3: error classification and sanitised logging
// ---------------------------------------------------------------------------

test('isConditionFailure: only explicit codes, never message text', () => {
  assert.equal(isConditionFailure({ code: 'CONDITIONAL_CHECK_FAILED' }), true);
  assert.equal(isConditionFailure({ code: 'KEY_CONFLICT' }), true);
  // The old heuristic matched these; they must now be rejected.
  assert.equal(isConditionFailure({ code: 'TRANSACTION_TIMEOUT' }), false);
  assert.equal(isConditionFailure({ name: 'TransactionError' }), false);
  assert.equal(isConditionFailure({ message: 'condition failed' }), false);
  assert.equal(isConditionFailure({ message: 'CONFLICT' }), false);
  assert.equal(isConditionFailure({ code: 'conditional_check_failed' }), false, 'case-sensitive');
  assert.equal(isConditionFailure(undefined), false);
  assert.equal(isConditionFailure(new Error('CONDITION')), false);
});

test('unknown failure code maps to STORAGE_ERROR, never STALE_REVISION', async () => {
  const { store, kvs } = setup(withDraft());
  kvs.setThrowOn({ transact: true, transactCode: 'TRANSACTION_TIMEOUT', transactStatus: 504 });
  const r = await store.saveContract({ issueId: ISSUE, expectedRevision: 1, next: draft({ revision: 2 }) });
  assert.equal(r.code, 'STORAGE_ERROR');
  const a = await store.approveContract(approvalArgs(1));
  assert.equal(a.code, 'STORAGE_ERROR');
  const c = await store.createFirstDraft({ issueId: '10009', draft: draft() });
  assert.equal(c.code, 'STORAGE_ERROR');
});

test('sanitizeError keeps only allowlisted codes and numeric statuses', () => {
  assert.deepEqual(
    sanitizeError({ code: 'CONDITIONAL_CHECK_FAILED', responseDetails: { status: 409 } }),
    { code: 'CONDITIONAL_CHECK_FAILED', status: 409 }
  );
  assert.deepEqual(sanitizeError({ code: 'user-10001-secret', responseDetails: { status: 'x' } }),
    { code: 'UNRECOGNISED', status: null });
  assert.deepEqual(sanitizeError(new Error('token=abc')), { code: 'UNRECOGNISED', status: null });
  assert.deepEqual(sanitizeError(undefined), { code: 'UNRECOGNISED', status: null });
});

test('logs contain only fixed labels and allowlisted codes - no ids, values or messages', async () => {
  const { store, kvs, logs } = setup(withDraft());
  const secrets = ['author-1', ISSUE, 'terraform_data.approved_change', 'raw storage message'];

  await store.saveContract({ issueId: ISSUE, expectedRevision: 9, next: draft({ revision: 10 }) }); // condition
  kvs.setThrowOn({ transact: true, transactCode: 'WEIRD_ACCOUNT_acc-123', transactStatus: 500 });
  await store.approveContract(approvalArgs(1)); // storage error

  assert.ok(logs.length >= 2);
  for (const entry of logs) {
    const keys = Object.keys(entry).sort();
    assert.ok(keys.every((k) => ['op', 'outcome', 'code', 'status'].includes(k)), `unexpected log key in ${keys}`);
    const text = JSON.stringify(entry);
    for (const secret of secrets) assert.equal(text.includes(secret), false, `log leaked ${secret}`);
    assert.equal(text.includes('acc-123'), false);
  }
});

test('a throwing logger never changes the storage outcome', async () => {
  const kvs = makeKvsMock(withDraft());
  const store = makeContractStore({
    kvs, Filter, FilterConditions,
    logger: () => { throw new Error('logger down'); }
  });
  const r = await store.saveContract({ issueId: ISSUE, expectedRevision: 9, next: draft({ revision: 10 }) });
  assert.equal(r.code, 'STALE_REVISION');
});

test('storage error during disambiguation is STORAGE_ERROR, not a guess', async () => {
  const seed = withDraft({ revision: 2 }); // draft guard will fail
  const { store, kvs } = setup(seed);
  kvs.setThrowOn({ entityGet: true });
  const r = await store.approveContract(approvalArgs(1));
  // The transaction condition fails, then the disambiguating read throws.
  assert.equal(r.code, 'STORAGE_ERROR');
});

// ---------------------------------------------------------------------------
// Fix 1: verified migration (read-back before deleting the legacy key)
// ---------------------------------------------------------------------------

const legacyRecord = () => ({
  schemaVersion: 1, status: 'DRAFT', allowDestroy: false,
  allowedAddresses: ['terraform_data.approved_change'], revision: 3, updatedAt: 'old'
});

test('sameContractShape compares exactly the specified fields', () => {
  const a = draft({ revision: 4 });
  assert.equal(sameContractShape(a, { ...a, updatedAt: 'different', lastEditedByAccountId: 'x' }), true);
  for (const change of [
    { revision: 5 }, { allowDestroy: true }, { schemaVersion: 2 },
    { status: 'APPROVED' }, { authorAccountId: 'other' },
    { allowedAddresses: ['other'] }, { allowedAddresses: ['terraform_data.approved_change', 'extra'] }
  ]) {
    assert.equal(sameContractShape(a, { ...a, ...change }), false, JSON.stringify(change));
  }
  assert.equal(sameContractShape(a, undefined), false);
});

test('completeMigration: verified read-back then deletes the legacy key', async () => {
  const { store, kvs } = setup({ legacy: { [LEGACY_KEY]: legacyRecord() } });
  const migrated = draft({ revision: 4 });
  await store.createFirstDraft({ issueId: ISSUE, draft: migrated });
  const r = await store.completeMigration({ issueId: ISSUE, expected: migrated });
  assert.equal(r.ok, true);
  assert.equal(r.migration, 'COMPLETE');
  assert.equal(kvs._legacy.has(LEGACY_KEY), false);
  assert.equal(kvs._cells.get('change-contract').get(ENTITY_KEY).revision, 4);
});

test('completeMigration: read-back FAILS -> legacy preserved, entity untouched', async () => {
  const { store, kvs } = setup({ legacy: { [LEGACY_KEY]: legacyRecord() } });
  const migrated = draft({ revision: 4 });
  await store.createFirstDraft({ issueId: ISSUE, draft: migrated });
  const before = kvs.snapshot();
  kvs.setThrowOn({ entityGet: true });
  const r = await store.completeMigration({ issueId: ISSUE, expected: migrated });
  assert.equal(r.ok, false);
  assert.equal(r.code, 'MIGRATION_UNVERIFIED');
  assert.equal(r.legacyPreserved, true);
  kvs.setThrowOn({});
  assert.deepEqual(kvs.snapshot(), before);
  assert.equal(kvs._deletes.length, 0, 'legacy key must not be deleted');
});

test('completeMigration: read-back DIFFERS (each field) -> legacy preserved', async () => {
  const migrated = draft({ revision: 4 });
  const divergent = [
    { revision: 9 }, { allowedAddresses: ['other'] }, { allowDestroy: true },
    { schemaVersion: 2 }, { status: 'APPROVED' }, { authorAccountId: 'someone-else' }
  ];
  for (const change of divergent) {
    const { store, kvs } = setup({ legacy: { [LEGACY_KEY]: legacyRecord() } });
    await store.createFirstDraft({ issueId: ISSUE, draft: migrated });
    kvs.setThrowOn({ readBackAs: { ...migrated, ...change } });
    const r = await store.completeMigration({ issueId: ISSUE, expected: migrated });
    assert.equal(r.code, 'MIGRATION_UNVERIFIED', JSON.stringify(change));
    assert.equal(r.legacyPreserved, true);
    assert.equal(kvs._deletes.length, 0, `legacy deleted despite mismatch ${JSON.stringify(change)}`);
    assert.ok(kvs._legacy.has(LEGACY_KEY));
  }
});

test('completeMigration: read-back finds NO entity -> legacy preserved', async () => {
  const { store, kvs } = setup({ legacy: { [LEGACY_KEY]: legacyRecord() } });
  const r = await store.completeMigration({ issueId: ISSUE, expected: draft({ revision: 4 }) });
  assert.equal(r.code, 'MIGRATION_UNVERIFIED');
  assert.equal(kvs._deletes.length, 0);
  assert.ok(kvs._legacy.has(LEGACY_KEY));
});

test('completeMigration: cleanup FAILS -> CLEANUP_PENDING, entity not deleted or overwritten', async () => {
  const { store, kvs } = setup({ legacy: { [LEGACY_KEY]: legacyRecord() } });
  const migrated = draft({ revision: 4 });
  await store.createFirstDraft({ issueId: ISSUE, draft: migrated });
  kvs.setThrowOn({ delete: true });
  const entityBefore = JSON.stringify(kvs._cells.get('change-contract').get(ENTITY_KEY));
  const r = await store.completeMigration({ issueId: ISSUE, expected: migrated });
  assert.equal(r.ok, true);
  assert.equal(r.migration, 'CLEANUP_PENDING');
  assert.equal(JSON.stringify(kvs._cells.get('change-contract').get(ENTITY_KEY)), entityBefore);
  assert.ok(kvs._legacy.has(LEGACY_KEY), 'legacy still present when cleanup failed');
});

test('legacy delete is only reachable through verified completion', async () => {
  const { store } = setup();
  assert.equal(typeof store.completeMigration, 'function');
  assert.equal(store.deleteLegacy, undefined, 'deleteLegacy must not be exported');
});

// ---------------------------------------------------------------------------
// Unrecognised codes are never reported (no discovery path remains)
// ---------------------------------------------------------------------------

test('an unrecognised service code is always reported as UNRECOGNISED', () => {
  for (const code of ['SOME_NEW_CODE', 'UNPROCESSABLE_ENTITY', 'user-10001', 'acc_123', 'CODE:10001', '']) {
    assert.equal(sanitizeError({ code }).code, 'UNRECOGNISED', code);
  }
});

test('sanitizeError ignores any second argument (no policy switch exists)', () => {
  assert.equal(sanitizeError({ code: 'SOME_NEW_CODE' }, 'DISCOVERY').code, 'UNRECOGNISED');
  assert.equal(sanitizeError.length, 1);
});

test('makeContractStore ignores a codePolicy option; unknown codes never reach logs', async () => {
  const kvs = makeKvsMock(withDraft());
  const logs = [];
  const store = makeContractStore({
    kvs, Filter, FilterConditions, logger: (e) => logs.push(e), codePolicy: 'DISCOVERY'
  });
  kvs.setThrowOn({ transact: true, transactCode: 'SOME_NEW_CODE', transactStatus: 422 });
  const r = await store.saveContract({ issueId: ISSUE, expectedRevision: 1, next: draft({ revision: 2 }) });
  assert.equal(r.code, 'STORAGE_ERROR');
  assert.equal(r.diagnostic.code, 'UNRECOGNISED');
  assert.equal(JSON.stringify(logs).includes('SOME_NEW_CODE'), false);
});

// ---------------------------------------------------------------------------
// Observed live behaviour (development environment, staged live validation)
// ---------------------------------------------------------------------------

test('OBSERVED: CONDITIONAL_CHECK_FAILED with HTTP 400 is a condition failure', async () => {
  assert.equal(isConditionFailure({ code: 'CONDITIONAL_CHECK_FAILED', responseDetails: { status: 400 } }), true);
  assert.deepEqual(
    sanitizeError({ code: 'CONDITIONAL_CHECK_FAILED', responseDetails: { status: 400 } }),
    { code: 'CONDITIONAL_CHECK_FAILED', status: 400 }
  );
  const { store, kvs } = setup(withDraft({ revision: 5 }));
  const before = kvs.snapshot();
  const r = await store.saveContract({ issueId: ISSUE, expectedRevision: 2, next: draft({ revision: 3 }) });
  assert.equal(r.code, 'STALE_REVISION');
  assert.deepEqual(r.diagnostic, { code: 'CONDITIONAL_CHECK_FAILED', status: 400 });
  assert.deepEqual(kvs.snapshot(), before);
});

test('OBSERVED: UNPROCESSABLE_ENTITY / HTTP 422 is never a condition failure', async () => {
  assert.equal(isConditionFailure({ code: 'UNPROCESSABLE_ENTITY', responseDetails: { status: 422 } }), false);
  for (const op of ['save', 'create', 'approve']) {
    const { store, kvs } = setup(withDraft());
    kvs.setThrowOn({ transact: true, transactCode: 'UNPROCESSABLE_ENTITY', transactStatus: 422 });
    const r = op === 'save'
      ? await store.saveContract({ issueId: ISSUE, expectedRevision: 1, next: draft({ revision: 2 }) })
      : op === 'create'
        ? await store.createFirstDraft({ issueId: '10009', draft: draft() })
        : await store.approveContract(approvalArgs(1));
    assert.equal(r.code, 'STORAGE_ERROR', op);
    for (const label of ['STALE_REVISION', 'CONFLICT', 'ALREADY_APPROVED']) assert.notEqual(r.code, label);
    assert.equal(r.diagnostic.status, 422);
  }
});

test('the condition-code allowlist is exactly the two documented codes', async () => {
  const { CONDITION_FAILURE_CODES } = await import('../src/storage/contractStore.mjs');
  assert.deepEqual([...CONDITION_FAILURE_CODES], ['CONDITIONAL_CHECK_FAILED', 'KEY_CONFLICT']);
});
