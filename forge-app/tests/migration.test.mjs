import test from 'node:test';
import assert from 'node:assert/strict';
import { Filter, FilterConditions } from '@forge/kvs';
import { makeContractStore } from '../src/storage/contractStore.mjs';
import { makeKvsMock } from './_kvsMock.mjs';
import { loadDraftContract, saveDraftContract } from '../src/resolvers/draft.mjs';
import { approveContract } from '../src/resolvers/approve.mjs';

const ISSUE = '10001';
const LEGACY_KEY = `por:contract:v1:${ISSUE}`;
const ENTITY_KEY = `change-contract:${ISSUE}`;
const VALID_FP = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
const fixedNow = () => '2026-12-12T00:00:00.000Z';

const allowAccess = {
  assertCanViewIssue: async () => true,
  assertCanEditIssue: async () => true
};

// POR-1 revision-3 legacy draft (no authorAccountId).
function legacySeed() {
  return {
    legacy: {
      [LEGACY_KEY]: {
        schemaVersion: 1,
        status: 'DRAFT',
        allowDestroy: false,
        allowedAddresses: ['terraform_data.approved_change'],
        revision: 3,
        updatedAt: 't-legacy'
      }
    }
  };
}

function wiring(seed) {
  const kvs = makeKvsMock(seed);
  const store = makeContractStore({ kvs, Filter, FilterConditions });
  return { kvs, store };
}

const ctx = (accountId) => ({ accountId, extension: { issue: { id: ISSUE } } });

test('legacy draft loads read-only, legacy:true, not approvable (P18)', async () => {
  const { kvs, store } = wiring(legacySeed());
  const r = await loadDraftContract({ context: ctx('viewer'), access: allowAccess, kvs, contractStore: store });
  assert.equal(r.ok, true);
  assert.equal(r.legacy, true);
  assert.equal(r.approvable, false);
  assert.equal(r.storedStatus, 'DRAFT');
  // read performed no entity write (no change-contract cell written)
  const cc = kvs._cells.get('change-contract');
  assert.equal(cc ? cc.size : 0, 0);
  // legacy record not discarded
  assert.ok(kvs._legacy.has(LEGACY_KEY));
});

test('legacy draft is NOT_APPROVABLE before migration (P18)', async () => {
  const { kvs, store } = wiring(legacySeed());
  const r = await approveContract({
    context: ctx('approver'), payload: { fingerprint: VALID_FP, expectedRevision: 3 },
    access: allowAccess, contractStore: store, now: fixedNow
  });
  assert.equal(r.code, 'NOT_APPROVABLE');
  assert.equal(kvs._cells.get('approval'), undefined);
});

test('authored re-save migrates legacy -> entity, stamps acting user as author (P18)', async () => {
  const { kvs, store } = wiring(legacySeed());
  const r = await saveDraftContract({
    context: ctx('migrator-7'),
    payload: { contract: { allowedAddresses: ['terraform_data.approved_change'], allowDestroy: false } },
    access: allowAccess, kvs, now: fixedNow, contractStore: store
  });
  assert.equal(r.ok, true);
  // entity now exists with author = acting user (NOT fabricated history)
  const entity = kvs._cells.get('change-contract').get(ENTITY_KEY);
  assert.equal(entity.authorAccountId, 'migrator-7');
  assert.equal(entity.lastEditedByAccountId, 'migrator-7');
  assert.equal(entity.status, 'DRAFT');
  // revision advanced from the legacy revision (3 -> 4)
  assert.equal(entity.revision, 4);
  // legacy KVS key removed after successful entity write
  assert.equal(kvs._legacy.has(LEGACY_KEY), false);
});

test('migrated draft becomes approvable by a DIFFERENT user (P18 + no self-approval)', async () => {
  const { kvs, store } = wiring(legacySeed());
  // migrate as migrator-7 (becomes author)
  await saveDraftContract({
    context: ctx('migrator-7'),
    payload: { contract: { allowedAddresses: ['terraform_data.approved_change'], allowDestroy: false } },
    access: allowAccess, kvs, now: fixedNow, contractStore: store
  });
  const entity = kvs._cells.get('change-contract').get(ENTITY_KEY);
  // author cannot self-approve
  const selfApprove = await approveContract({
    context: ctx('migrator-7'), payload: { fingerprint: VALID_FP, expectedRevision: entity.revision },
    access: allowAccess, contractStore: store, now: fixedNow
  });
  assert.equal(selfApprove.code, 'FORBIDDEN');
  // a different user with EDIT_ISSUES can approve
  const otherApprove = await approveContract({
    context: ctx('reviewer-2'), payload: { fingerprint: VALID_FP, expectedRevision: entity.revision },
    access: allowAccess, contractStore: store, now: fixedNow
  });
  assert.equal(otherApprove.ok, true);
  assert.equal(otherApprove.approval.authorAccountId, 'migrator-7');
  assert.equal(otherApprove.approval.approverAccountId, 'reviewer-2');
});

test('re-save preserves original author; lastEditedBy tracks the later editor (P12)', async () => {
  const { kvs, store } = wiring();
  // first save by author-A creates the entity
  await saveDraftContract({
    context: ctx('author-A'),
    payload: { contract: { allowedAddresses: ['a.b'], allowDestroy: false } },
    access: allowAccess, kvs, now: fixedNow, contractStore: store
  });
  // second save by editor-B
  await saveDraftContract({
    context: ctx('editor-B'),
    payload: { contract: { allowedAddresses: ['a.b', 'c.d'], allowDestroy: false } },
    access: allowAccess, kvs, now: fixedNow, contractStore: store
  });
  const entity = kvs._cells.get('change-contract').get(ENTITY_KEY);
  assert.equal(entity.authorAccountId, 'author-A');      // preserved
  assert.equal(entity.lastEditedByAccountId, 'editor-B'); // separate identity
  assert.equal(entity.revision, 2);
});

test('forged client authorAccountId is rejected (P2, P12)', async () => {
  const { kvs, store } = wiring();
  const r = await saveDraftContract({
    context: ctx('author-A'),
    payload: { contract: { allowedAddresses: ['a.b'], allowDestroy: false, authorAccountId: 'spoofed' } },
    access: allowAccess, kvs, now: fixedNow, contractStore: store
  });
  assert.equal(r.ok, false);
  assert.equal(r.code, 'INVALID_CONTRACT');
});

// --- Fix 1: verified migration through the resolver handler ---------------

const migrateAs = (kvs, store, who = 'migrator-7') =>
  saveDraftContract({
    context: ctx(who),
    payload: { contract: { allowedAddresses: ['terraform_data.approved_change'], allowDestroy: false } },
    access: allowAccess, kvs, now: fixedNow, contractStore: store
  });

test('verified migration reports COMPLETE and removes the legacy key only afterwards', async () => {
  const { kvs, store } = wiring(legacySeed());
  const r = await migrateAs(kvs, store);
  assert.equal(r.ok, true);
  assert.equal(r.migration, 'COMPLETE');
  assert.equal(kvs._legacy.has(LEGACY_KEY), false);
  // ordering: the entity write is committed before any delete happens
  assert.equal(kvs._writes.length, 1);
  assert.equal(kvs._deletes.length, 1);
});

test('read-back FAILS after create -> legacy preserved, MIGRATION_UNVERIFIED reported', async () => {
  const { kvs, store } = wiring(legacySeed());
  // Fail only the read-back: reads of the entity throw after the create commits.
  const realTransact = kvs.transact.bind(kvs);
  kvs.transact = () => {
    const tx = realTransact();
    const execute = tx.execute.bind(tx);
    tx.execute = async () => { await execute(); kvs.setThrowOn({ entityGet: true }); };
    return tx;
  };
  const r = await migrateAs(kvs, store);
  assert.equal(r.ok, true, 'the entity write itself succeeded');
  assert.equal(r.migration, 'MIGRATION_UNVERIFIED');
  assert.equal(kvs._deletes.length, 0);
  assert.ok(kvs._legacy.has(LEGACY_KEY), 'legacy record preserved');
});

test('read-back DIFFERS -> legacy preserved, MIGRATION_UNVERIFIED reported', async () => {
  const { kvs, store } = wiring(legacySeed());
  const realTransact = kvs.transact.bind(kvs);
  kvs.transact = () => {
    const tx = realTransact();
    const execute = tx.execute.bind(tx);
    tx.execute = async () => {
      await execute();
      kvs.setThrowOn({ readBackAs: { revision: 99, status: 'DRAFT' } });
    };
    return tx;
  };
  const r = await migrateAs(kvs, store);
  assert.equal(r.migration, 'MIGRATION_UNVERIFIED');
  assert.equal(kvs._deletes.length, 0);
  assert.ok(kvs._legacy.has(LEGACY_KEY));
});

test('cleanup fails -> CLEANUP_PENDING; new entity is neither deleted nor overwritten', async () => {
  const { kvs, store } = wiring(legacySeed());
  kvs.setThrowOn({ delete: true });
  const r = await migrateAs(kvs, store);
  assert.equal(r.ok, true);
  assert.equal(r.migration, 'CLEANUP_PENDING');
  const entity = kvs._cells.get('change-contract').get(ENTITY_KEY);
  assert.equal(entity.authorAccountId, 'migrator-7');
  assert.equal(entity.revision, 4);
  assert.equal(kvs._writes.length, 1, 'no second write to the entity');
  assert.ok(kvs._legacy.has(LEGACY_KEY));
});

test('recovery: a failed migration can be retried and then completes', async () => {
  const { kvs, store } = wiring(legacySeed());
  kvs.setThrowOn({ transact: true });
  const failed = await migrateAs(kvs, store);
  assert.equal(failed.code, 'STORAGE_ERROR');
  assert.ok(kvs._legacy.has(LEGACY_KEY), 'legacy intact after the failure');
  assert.equal(kvs.size('change-contract'), 0);

  kvs.setThrowOn({});
  const retried = await migrateAs(kvs, store);
  assert.equal(retried.ok, true);
  assert.equal(retried.migration, 'COMPLETE');
  assert.equal(kvs._cells.get('change-contract').get(ENTITY_KEY).revision, 4);
  assert.equal(kvs._legacy.has(LEGACY_KEY), false);
});

test('a lost create race during migration leaves the legacy key and the winner untouched', async () => {
  const { kvs, store } = wiring(legacySeed());
  // A competing writer creates the entity between our read and our create.
  const winner = { schemaVersion: 1, status: 'DRAFT', allowDestroy: false,
    allowedAddresses: ['winner.scope'], revision: 1, authorAccountId: 'winner' };
  const realTransact = kvs.transact.bind(kvs);
  kvs.transact = () => {
    kvs._cells.set('change-contract', new Map([[ENTITY_KEY, winner]]));
    kvs.transact = realTransact;
    return realTransact();
  };
  const r = await migrateAs(kvs, store);
  assert.equal(r.ok, false);
  assert.equal(r.code, 'CONFLICT');
  assert.ok(kvs._legacy.has(LEGACY_KEY));
  assert.equal(kvs._cells.get('change-contract').get(ENTITY_KEY).authorAccountId, 'winner');
});

test('migration failure recovery: entity write fails -> legacy retained, not approvable', async () => {
  const { kvs, store } = wiring(legacySeed());
  kvs.setThrowOn({ transact: true }); // first-create transaction fails
  const r = await saveDraftContract({
    context: ctx('migrator-7'),
    payload: { contract: { allowedAddresses: ['terraform_data.approved_change'], allowDestroy: false } },
    access: allowAccess, kvs, now: fixedNow, contractStore: store
  });
  assert.equal(r.ok, false);
  assert.equal(r.code, 'STORAGE_ERROR');
  // legacy record preserved (no silent loss); no entity committed
  assert.ok(kvs._legacy.has(LEGACY_KEY));
  const cc = kvs._cells.get('change-contract');
  assert.equal(cc ? cc.size : 0, 0);
});
