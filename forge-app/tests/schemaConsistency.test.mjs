import test from 'node:test';
import assert from 'node:assert/strict';
import { Filter, FilterConditions } from '@forge/kvs';
import { makeContractStore } from '../src/storage/contractStore.mjs';
import { saveDraftContract } from '../src/resolvers/draft.mjs';
import { approveContract } from '../src/resolvers/approve.mjs';
import {
  makeKvsMock,
  rejectSchemaViolations
} from './_kvsMock.mjs';
import {
  MANIFEST_TEXT,
  declaredSchema,
  declaredAttributes,
  recordViolations,
  typeViolation,
  INT32_MAX
} from './_manifest.mjs';

// What this proves: every field our code persists is declared in manifest.yml
// with a type that accepts the value we write, per the DOCUMENTED type rules.
// It is a static comparison of OUR code against OUR manifest. It does not prove
// that the live service accepts the schema; that was established by the
// staged live validation on the development environment.

const ISSUE = '10001';
const LEGACY_KEY = `por:contract:v1:${ISSUE}`;
const VALID_FP = 'a'.repeat(64);
const SCHEMA = declaredSchema();
const now = () => '2026-12-13T00:00:00.000Z';
const access = { assertCanEditIssue: async () => true, assertCanViewIssue: async () => true };
const ctx = (accountId) => ({ accountId, extension: { issue: { id: ISSUE } } });
const payload = (extra = {}) => ({
  contract: { allowedAddresses: ['terraform_data.approved_change', 'google_storage_bucket.assets'], allowDestroy: false, ...extra }
});

function wiring(seed) {
  const kvs = makeKvsMock(seed);
  // Enforce the documented schema rules in the mock, so a violation surfaces as
  // the same 422 the live service returns.
  kvs.addFault(rejectSchemaViolations((entity, value) => recordViolations(entity, value, SCHEMA)));
  const store = makeContractStore({ kvs, Filter, FilterConditions, logger: () => {} });
  return { kvs, store };
}

const typeOf = (v) => (Array.isArray(v) ? 'array' : typeof v);

/** Run the real save -> re-save -> approve flow and return every committed record. */
async function realFlow(seed) {
  const { kvs, store } = wiring(seed);
  const r1 = await saveDraftContract({ context: ctx('author-A'), payload: payload(), access, kvs, now, contractStore: store });
  const r2 = await saveDraftContract({ context: ctx('editor-B'), payload: payload({ allowDestroy: true }), access, kvs, now, contractStore: store });
  const entity = kvs._cells.get('change-contract').get(`change-contract:${ISSUE}`);
  const r3 = await approveContract({
    context: ctx('approver-C'), payload: { fingerprint: VALID_FP, expectedRevision: entity.revision },
    access, contractStore: store, now
  });
  return { kvs, r1, r2, r3 };
}

// ---------------------------------------------------------------------------
// The persisted records match the declarations
// ---------------------------------------------------------------------------

test('the real save, re-save and approve flow all succeed under schema enforcement', async () => {
  const { r1, r2, r3 } = await realFlow();
  assert.equal(r1.ok, true, JSON.stringify(r1));
  assert.equal(r2.ok, true, JSON.stringify(r2));
  assert.equal(r3.ok, true, JSON.stringify(r3));
});

test('every committed record has only declared attributes with matching types', async () => {
  const { kvs } = await realFlow();
  assert.ok(kvs._records.length >= 3, 'expected create, update and approve writes');
  for (const rec of kvs._records) {
    assert.deepEqual(recordViolations(rec.entityName, rec.value, SCHEMA), [],
      `${rec.entityName} write via ${rec.via}`);
  }
});

test('migration from a legacy draft persists a schema-conformant record', async () => {
  const { kvs, store } = wiring({
    legacy: { [LEGACY_KEY]: { schemaVersion: 1, status: 'DRAFT', allowDestroy: false, allowedAddresses: ['a.b'], revision: 3, updatedAt: 'old' } }
  });
  const r = await saveDraftContract({ context: ctx('migrator'), payload: payload(), access, kvs, now, contractStore: store });
  assert.equal(r.ok, true);
  assert.equal(r.migration, 'COMPLETE');
  for (const rec of kvs._records) assert.deepEqual(recordViolations(rec.entityName, rec.value, SCHEMA), []);
});

test('every field the code writes appears in the manifest (and the reverse)', async () => {
  const { kvs } = await realFlow();
  const written = { 'change-contract': new Set(), approval: new Set() };
  for (const rec of kvs._records) for (const f of Object.keys(rec.value)) written[rec.entityName].add(f);

  for (const entity of Object.keys(SCHEMA)) {
    const declared = Object.keys(SCHEMA[entity]);
    const undeclared = [...written[entity]].filter((f) => !declared.includes(f));
    assert.deepEqual(undeclared, [], `${entity}: written but not declared`);
    const unused = declared.filter((f) => !written[entity].has(f));
    // `lastEditedByAccountId`, `approvalRef`, ... are all written by this flow, so
    // an unused attribute means a declaration with no producer (a permanent,
    // irreversible schema entry for nothing).
    assert.deepEqual(unused, [], `${entity}: declared but never written`);
  }
});

test('declared types match the JavaScript type of each written value', async () => {
  const { kvs } = await realFlow();
  const expected = { string: 'string', integer: 'number', boolean: 'boolean', any: 'array' };
  for (const rec of kvs._records) {
    for (const [field, value] of Object.entries(rec.value)) {
      const type = SCHEMA[rec.entityName][field];
      assert.equal(typeOf(value), expected[type], `${rec.entityName}.${field} declared ${type}, wrote ${typeOf(value)}`);
    }
  }
});

test('the exact field -> type table is pinned (any drift must be a deliberate edit)', () => {
  assert.deepEqual(SCHEMA['change-contract'], {
    status: 'string', revision: 'integer', schemaVersion: 'integer', allowDestroy: 'boolean',
    allowedAddresses: 'any', authorAccountId: 'string', lastEditedByAccountId: 'string',
    updatedAt: 'string', approvalRef: 'string'
  });
  assert.deepEqual(SCHEMA.approval, {
    approvalId: 'string', schemaVersion: 'integer', status: 'string', evidenceLevel: 'string',
    trusted: 'boolean', issueId: 'string', contractRevision: 'integer', allowedAddresses: 'any',
    allowDestroy: 'boolean', planFingerprint: 'string', approverAccountId: 'string',
    authorAccountId: 'string', approvedAt: 'string'
  });
});

// ---------------------------------------------------------------------------
// Irreversible-change guard: deployed attributes keep their exact types
// ---------------------------------------------------------------------------

test('previously DEPLOYED attributes keep their exact name and type', () => {
  assert.equal(SCHEMA['change-contract'].status, 'string');
  assert.equal(SCHEMA['change-contract'].revision, 'integer');
  assert.equal(SCHEMA.approval.approvalId, 'string');
  // and they are still the first-declared attributes, so a diff shows only additions
  assert.deepEqual(Object.keys(SCHEMA['change-contract']).slice(0, 2), ['status', 'revision']);
  assert.equal(Object.keys(SCHEMA.approval)[0], 'approvalId');
});

test('no attribute is declared as `any` except the address list', () => {
  for (const [entity, attrs] of Object.entries(SCHEMA)) {
    for (const [name, type] of Object.entries(attrs)) {
      if (type === 'any') assert.equal(name, 'allowedAddresses', `${entity}.${name}`);
    }
  }
});

test('no secondary indexes are declared and exactly two entities exist', () => {
  assert.equal(/\n\s+indexes:/.test(MANIFEST_TEXT), false);
  assert.deepEqual(Object.keys(SCHEMA), ['change-contract', 'approval']);
});

test('filtered attributes are typed (filters on `any` return 422)', async () => {
  const filtered = [['change-contract', 'revision'], ['change-contract', 'status'], ['approval', 'approvalId']];
  for (const [entity, attr] of filtered) {
    assert.ok(['string', 'integer', 'boolean'].includes(SCHEMA[entity][attr]), `${entity}.${attr}`);
  }
});

test('attribute names follow the documented rules', () => {
  for (const attrs of Object.values(SCHEMA)) {
    assert.ok(Object.keys(attrs).length <= 50, 'at most 50 attributes per entity');
    for (const name of Object.keys(attrs)) {
      assert.match(name, /^[_A-Za-z][_0-9A-Za-z]*$/);
      assert.ok(name.length <= 30, `${name} exceeds 30 characters`);
    }
  }
});

// ---------------------------------------------------------------------------
// Optional fields, null, empty strings, lengths and integer ranges
// ---------------------------------------------------------------------------

test('optional fields are never written as undefined, null or empty', async () => {
  const { kvs } = await realFlow();
  for (const rec of kvs._records) {
    for (const [field, value] of Object.entries(rec.value)) {
      assert.notEqual(value, null, `${rec.entityName}.${field} is null`);
      assert.notEqual(value, undefined, `${rec.entityName}.${field} is undefined`);
      if (typeof value === 'string') assert.ok(value.trim().length > 0, `${rec.entityName}.${field} is blank`);
    }
  }
});

test('first-save record has no approvalRef; it appears only on approval', async () => {
  const { kvs } = wiring();
  const store = makeContractStore({ kvs, Filter, FilterConditions, logger: () => {} });
  await saveDraftContract({ context: ctx('author-A'), payload: payload(), access, kvs, now, contractStore: store });
  const entity = kvs._cells.get('change-contract').get(`change-contract:${ISSUE}`);
  assert.equal(Object.hasOwn(entity, 'approvalRef'), false, 'absent, not null');
  assert.equal(entity.lastEditedByAccountId, 'author-A');
});

test('typeViolation: null, blank strings and out-of-range integers are rejected', () => {
  assert.ok(typeViolation('string', null));
  assert.ok(typeViolation('string', ''));
  assert.ok(typeViolation('string', '   '));
  assert.equal(typeViolation('string', 'x'), null);
  assert.equal(typeViolation('integer', INT32_MAX), null);
  assert.ok(typeViolation('integer', INT32_MAX + 1));
  assert.ok(typeViolation('integer', 1.5));
  assert.ok(typeViolation('integer', '3'));
  assert.ok(typeViolation('boolean', 'true'));
  assert.equal(typeViolation('any', ['a']), null);
  assert.ok(typeViolation('any', null));
});

test('a revision that would exceed int32 is refused with a specific code, not a 422', async () => {
  const { kvs, store } = wiring({
    legacy: { [LEGACY_KEY]: { status: 'DRAFT', revision: INT32_MAX, allowDestroy: false, allowedAddresses: ['a.b'] } }
  });
  const r = await saveDraftContract({ context: ctx('a'), payload: payload(), access, kvs, now, contractStore: store });
  assert.equal(r.ok, false);
  assert.equal(r.code, 'REVISION_OUT_OF_RANGE');
  assert.equal(kvs._records.length, 0, 'nothing written');
  assert.ok(kvs._legacy.has(LEGACY_KEY), 'legacy record preserved');
});

test('the highest storable revision still works and stays within int32', async () => {
  const { kvs, store } = wiring({
    legacy: { [LEGACY_KEY]: { status: 'DRAFT', revision: INT32_MAX - 1, allowDestroy: false, allowedAddresses: ['a.b'] } }
  });
  const r = await saveDraftContract({ context: ctx('a'), payload: payload(), access, kvs, now, contractStore: store });
  assert.equal(r.ok, true);
  assert.equal(r.contract.revision, INT32_MAX);
  assert.deepEqual(recordViolations('change-contract', r.contract, SCHEMA), []);
});

test('hostile legacy revisions never reach storage as a non-integer or negative value', async () => {
  for (const bad of ['3', 1.5, -2, null, undefined, {}, [], NaN, Infinity]) {
    const { kvs, store } = wiring({
      legacy: { [LEGACY_KEY]: { status: 'DRAFT', revision: bad, allowDestroy: false, allowedAddresses: ['a.b'] } }
    });
    const r = await saveDraftContract({ context: ctx('a'), payload: payload(), access, kvs, now, contractStore: store });
    if (r.ok) assert.deepEqual(recordViolations('change-contract', r.contract, SCHEMA), [], String(bad));
    else assert.equal(r.code, 'REVISION_OUT_OF_RANGE', String(bad));
  }
});

test('a whitespace-only account id is refused before anything is stored', async () => {
  const { kvs, store } = wiring();
  for (const who of ['   ', '\t', '']) {
    const r = await saveDraftContract({ context: ctx(who), payload: payload(), access, kvs, now, contractStore: store });
    assert.equal(r.ok, false, JSON.stringify(who));
  }
  assert.equal(kvs._records.length, 0);
});

test('string lengths: stored strings stay far below any entity size limit', async () => {
  const many = Array.from({ length: 100 }, (_, i) => `${'x'.repeat(500)}.${i}`);
  const { kvs, store } = wiring();
  const r = await saveDraftContract({
    context: ctx('author-A'), payload: { contract: { allowedAddresses: many, allowDestroy: false } },
    access, kvs, now, contractStore: store
  });
  // MAX_CONTRACT_BYTES (32 KB) < 240 KiB entity limit; either way no 422 on size.
  if (r.ok) {
    const size = Buffer.byteLength(JSON.stringify(kvs._records[0].value), 'utf8');
    assert.ok(size < 240 * 1024);
  } else {
    assert.equal(r.code, 'INVALID_CONTRACT');
  }
});

// ---------------------------------------------------------------------------
// The mock enforces what the live service enforced (regression of the 422)
// ---------------------------------------------------------------------------

test('REGRESSION: the old minimal manifest would have produced the live 422', async () => {
  const minimal = {
    'change-contract': { status: 'string', revision: 'integer' },
    approval: { approvalId: 'string' }
  };
  const kvs = makeKvsMock();
  kvs.addFault(rejectSchemaViolations((entity, value) => recordViolations(entity, value, minimal)));
  const store = makeContractStore({ kvs, Filter, FilterConditions, logger: () => {} });
  const r = await saveDraftContract({ context: ctx('author-A'), payload: payload(), access, kvs, now, contractStore: store });
  assert.equal(r.ok, false);
  assert.equal(r.code, 'STORAGE_ERROR');
  assert.equal(r.diagnostic ?? null, null, 'the resolver does not expose store diagnostics');
  assert.equal(kvs._records.length, 0);
});

test('a 422 is never relabelled as a condition failure by the store', async () => {
  const kvs = makeKvsMock();
  kvs.addFault(rejectSchemaViolations(() => ['always']));
  const store = makeContractStore({ kvs, Filter, FilterConditions, logger: () => {} });
  const draft = { schemaVersion: 1, status: 'DRAFT', allowDestroy: false, allowedAddresses: ['a'], revision: 1, authorAccountId: 'x', updatedAt: 't' };
  const results = [
    await store.createFirstDraft({ issueId: ISSUE, draft }),
    await store.saveContract({ issueId: ISSUE, expectedRevision: 1, next: draft }),
    await store.approveContract({ issueId: ISSUE, expectedRevision: 1, approvalStorageKey: 'por:approval:v1:10001:1',
      approvalRecord: { approvalId: '10001:1' }, nextDraft: draft })
  ];
  for (const r of results) {
    assert.equal(r.ok, false);
    assert.equal(r.code, 'STORAGE_ERROR');
    assert.equal(r.diagnostic.code, 'UNRECOGNISED');
    assert.equal(r.diagnostic.status, 422);
  }
});

test('declaredAttributes reads the manifest, not a cached copy', () => {
  assert.equal(declaredAttributes('approval').planFingerprint, 'string');
  assert.throws(() => declaredAttributes('no-such-entity'));
});
