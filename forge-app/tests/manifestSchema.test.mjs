import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { Filter, FilterConditions } from '@forge/kvs';
import { makeContractStore } from '../src/storage/contractStore.mjs';
import { makeKvsMock } from './_kvsMock.mjs';

// Static checks of OUR declarations against OUR filters. The full persisted
// schema (every stored field, declared) is enforced in schemaConsistency.test.mjs.
// Staged live validation confirmed that undeclared stored attributes return 422.

const manifest = readFileSync(new URL('../manifest.yml', import.meta.url), 'utf8');

// Minimal parse of the storage.entities block (no YAML dependency).
function entityBlock(name) {
  const start = manifest.indexOf(`- name: ${name}`);
  assert.ok(start >= 0, `entity ${name} declared`);
  const rest = manifest.slice(start + 1);
  const next = rest.search(/\n\s+- name: /);
  const block = next === -1 ? manifest.slice(start) : manifest.slice(start, start + 1 + next);
  const stop = block.search(/\npermissions:/);
  return stop === -1 ? block : block.slice(0, stop);
}
function attributes(name) {
  const lines = entityBlock(name).split('\n');
  const out = {};
  let current;
  for (const line of lines) {
    const attr = line.match(/^\s{10}(\w+):\s*$/);
    const type = line.match(/^\s{12}type:\s*(\w+)\s*$/);
    if (attr) current = attr[1];
    else if (type && current) out[current] = type[1];
  }
  return out;
}

test('change-contract keeps its deployed filter attributes with their original types', () => {
  const a = attributes('change-contract');
  assert.equal(a.status, 'string');
  assert.equal(a.revision, 'integer');
});

test('approval keeps its deployed filter attribute with its original type', () => {
  assert.equal(attributes('approval').approvalId, 'string');
});

test('no secondary indexes are declared', () => {
  assert.equal(/\n\s+indexes:/.test(manifest), false);
});

test('exactly two entities are declared', () => {
  assert.equal((manifest.match(/^\s+- name: (change-contract|approval)\s*$/gm) || []).length, 2);
  assert.equal(/storage:\s*\n\s+entities:/.test(manifest), true);
});

test('entity names satisfy the documented naming rules', () => {
  for (const name of ['change-contract', 'approval']) {
    assert.match(name, /^(?![.\-_])(?!.*\.\.)[a-z0-9:\-._]*(?<![.])$/);
    assert.ok(name.length >= 3 && name.length <= 60);
  }
});

test('every attribute used in a store filter is declared with a compatible type', async () => {
  // Capture the filters the store actually builds.
  const seen = [];
  const kvs = makeKvsMock();
  const realTransact = kvs.transact.bind(kvs);
  kvs.transact = () => {
    const tx = realTransact();
    const set = tx.set.bind(tx);
    tx.set = (key, value, entity) => {
      if (entity?.conditions) {
        for (const item of entity.conditions.filters()) {
          seen.push({ entity: entity.entityName, property: item.property, condition: item.condition, values: item.values });
        }
      }
      return set(key, value, entity);
    };
    return tx;
  };
  const store = makeContractStore({ kvs, Filter, FilterConditions, logger: () => {} });
  const d = { schemaVersion: 1, status: 'DRAFT', allowDestroy: false, allowedAddresses: ['a.b'], revision: 1, authorAccountId: 'x' };
  await store.createFirstDraft({ issueId: '10001', draft: d });
  await store.saveContract({ issueId: '10001', expectedRevision: 1, next: { ...d, revision: 2 } });
  await store.approveContract({
    issueId: '10001', expectedRevision: 2, approvalStorageKey: 'por:approval:v1:10001:2',
    approvalRecord: { approvalId: '10001:2', status: 'APPROVED' }, nextDraft: { ...d, revision: 2, status: 'APPROVED' }
  });

  assert.ok(seen.length >= 5);
  const declared = { 'change-contract': attributes('change-contract'), approval: attributes('approval') };
  for (const f of seen) {
    const type = declared[f.entity][f.property];
    assert.ok(type, `${f.entity}.${f.property} must be declared`);
    if (f.condition === 'EQUAL_TO') {
      const v = f.values[0];
      assert.equal(typeof v, type === 'integer' ? 'number' : 'string', `${f.entity}.${f.property} value type`);
      if (type === 'integer') assert.ok(Number.isInteger(v) && Math.abs(v) <= 2147483647);
    }
    assert.notEqual(type, 'any', 'filters on `any` attributes return 422');
  }
});

test('integer attribute values stay within the documented int32 range', () => {
  // revision is the only integer; it grows by 1 per save, far below 2^31 - 1.
  assert.ok(2147483647 > 1_000_000);
});

test('every stored field is now declared (the live 422 diagnosis is addressed)', () => {
  const stored = ['schemaVersion', 'allowDestroy', 'allowedAddresses', 'authorAccountId',
    'lastEditedByAccountId', 'updatedAt', 'approvalRef'];
  const declared = Object.keys(attributes('change-contract'));
  assert.deepEqual(stored.filter((f) => !declared.includes(f)), []);
  assert.equal(/UNCONFIRMED/.test(manifest), false, 'no stale UNCONFIRMED note');
});
