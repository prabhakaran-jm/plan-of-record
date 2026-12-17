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
import { makeWorld, FIX, evidenceKeys } from './_evidenceHarness.mjs';
import {
  PLAN_EVIDENCE_ATTRIBUTES,
  MAX_ENTITY_ATTRIBUTES,
  MAX_ATTRIBUTE_NAME_LENGTH,
  EVIDENCE_ENTITY
} from '../src/storage/evidenceStore.mjs';
import {
  MANIFEST_TEXT,
  evidenceSchema,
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

// ---------------------------------------------------------------------------
// plan-evidence (M4): the REAL handler and store against the declared schema
// ---------------------------------------------------------------------------

const EVIDENCE = evidenceSchema();
const EV = EVIDENCE['plan-evidence'];

const EXPECTED_EVIDENCE_TYPES = {
  evidenceId: 'string', schemaVersion: 'integer', kind: 'string', issueId: 'string',
  contractRevision: 'integer', planFingerprint: 'string', approvalFingerprint: 'string',
  verdict: 'string', verdictCode: 'string', violations: 'any', evidenceAuthenticity: 'string',
  approvalEvidenceLevel: 'string', approvalTrusted: 'boolean', repositoryId: 'string',
  workflowRef: 'string', commitSha: 'string', runId: 'string', runAttempt: 'string',
  tokenJti: 'string', envelopeDigest: 'string', resourceChanges: 'any', resourceCount: 'integer',
  receivedAt: 'string', latestEvidenceId: 'string', workflowSha: 'string', jobWorkflowRef: 'string',
  eventName: 'string', refName: 'string', repositoryOwnerId: 'string'
};

/** A world whose mock rejects any value that breaks the declared plan-evidence schema. */
function evidenceWorld(opts) {
  const w = makeWorld(opts);
  w.kvs.addFault(rejectSchemaViolations((entity, value) =>
    (entity === 'plan-evidence' ? recordViolations(entity, value, EVIDENCE) : [])));
  return w;
}

const evidenceRecords = (w) => w.kvs._records.filter((r) => r.entityName === 'plan-evidence');

test('plan-evidence: the exact attribute -> type table is pinned (permanent once deployed)', () => {
  assert.deepEqual(EV, EXPECTED_EVIDENCE_TYPES);
  assert.equal(Object.keys(EV).length, 29);
});

test('plan-evidence: the declared names are exactly the names evidenceStore.mjs allows', () => {
  assert.deepEqual(Object.keys(EV).sort(), [...PLAN_EVIDENCE_ATTRIBUTES].sort());
});

test('plan-evidence: limits (at most 50 attributes, names at most 30, valid names) and no index', () => {
  assert.ok(Object.keys(EV).length <= MAX_ENTITY_ATTRIBUTES);
  for (const name of Object.keys(EV)) {
    assert.ok(name.length <= MAX_ATTRIBUTE_NAME_LENGTH, name);
    assert.match(name, /^[_A-Za-z][_0-9A-Za-z]*$/);
  }
  assert.equal(/\n\s+indexes:/.test(MANIFEST_TEXT), false);
  assert.match(EVIDENCE_ENTITY, /^(?![.\-_])[a-z0-9:\-._]*$/);
});

test('plan-evidence: only the two array attributes are `any`, and neither is ever filtered', () => {
  const anys = Object.entries(EV).filter(([, t]) => t === 'any').map(([n]) => n).sort();
  assert.deepEqual(anys, ['resourceChanges', 'violations']);
});

test('plan-evidence: the only attribute in a transaction condition is evidenceId, declared as string', async () => {
  const w = evidenceWorld();
  const seen = [];
  const realTransact = w.kvs.transact.bind(w.kvs);
  w.kvs.transact = () => {
    const tx = realTransact();
    const set = tx.set.bind(tx);
    tx.set = (key, value, entity) => {
      if (entity?.conditions) {
        for (const item of entity.conditions.filters()) {
          seen.push({ entity: entity.entityName, property: item.property, condition: item.condition });
        }
      }
      return set(key, value, entity);
    };
    return tx;
  };
  assert.equal((await w.submit()).out.outputKey, 'pass');
  const own = seen.filter((f) => f.entity === 'plan-evidence');
  assert.deepEqual(own, [{ entity: 'plan-evidence', property: 'evidenceId', condition: 'NOT_EXISTS' }]);
  assert.equal(EV.evidenceId, 'string');
});

test('plan-evidence: a PASS writes a run row and a pointer that both satisfy the declared schema', async () => {
  const w = evidenceWorld();
  assert.equal((await w.submit()).out.outputKey, 'pass');
  const rows = evidenceRecords(w);
  assert.equal(rows.length, 2, 'one RUN row and one LATEST pointer');
  for (const rec of rows) assert.deepEqual(recordViolations('plan-evidence', rec.value, EVIDENCE), []);
  assert.deepEqual(rows.map((r) => r.value.kind).sort(), ['LATEST', 'RUN']);
});

test('plan-evidence: BLOCKED, REAPPROVAL_REQUIRED and UNKNOWN rows also satisfy the declared schema', async () => {
  const cases = [
    ['blocked', { envelopeOverrides: { resource_changes: [{ address: 'google_sql_database_instance.primary', change: { actions: ['update'] } }] } }],
    ['reapproval-required', { envelopeOverrides: { planFingerprint: FIX.otherFingerprint } }],
    ['unknown', { envelopeOverrides: { resource_changes: [{ address: 'terraform_data.approved_change', change: { actions: ['forget'] } }] } }]
  ];
  for (const [expected, opts] of cases) {
    const w = evidenceWorld();
    assert.equal((await w.submit(opts)).out.outputKey, expected);
    const rows = evidenceRecords(w);
    assert.equal(rows.length, 2, expected);
    for (const rec of rows) assert.deepEqual(recordViolations('plan-evidence', rec.value, EVIDENCE), [], expected);
  }
});

test('plan-evidence: declared JavaScript types match what the handler writes, and every attribute has a producer', async () => {
  const w = evidenceWorld();
  await w.submit();
  const expected = { string: 'string', integer: 'number', boolean: 'boolean', any: 'array' };
  const written = new Set();
  for (const rec of evidenceRecords(w)) {
    for (const [field, value] of Object.entries(rec.value)) {
      written.add(field);
      assert.equal(typeOf(value), expected[EV[field]], `plan-evidence.${field} declared ${EV[field]}, wrote ${typeOf(value)}`);
    }
  }
  assert.deepEqual(Object.keys(EV).filter((f) => !written.has(f)), [], 'declared but never written');
});

test('plan-evidence: no null, undefined or blank string is ever written', async () => {
  const w = evidenceWorld();
  await w.submit();
  for (const rec of evidenceRecords(w)) {
    for (const [field, value] of Object.entries(rec.value)) {
      assert.notEqual(value, null, field);
      assert.notEqual(value, undefined, field);
      if (typeof value === 'string') assert.ok(value.trim().length > 0, `${field} is blank`);
    }
  }
});

test('plan-evidence: record shape by key (run row vs pointer) and primary-key use', async () => {
  const w = evidenceWorld();
  const { claims } = await w.submit();
  const cells = w.kvs._cells.get('plan-evidence');
  const runKey = evidenceKeys.runKey(FIX.issueId, FIX.revision, claims.run_id, claims.run_attempt);
  const latestKey = evidenceKeys.latestKey(FIX.issueId, FIX.revision);
  assert.deepEqual([...cells.keys()].sort(), [latestKey, runKey].sort());
  const run = cells.get(runKey);
  const pointer = cells.get(latestKey);
  assert.equal(run.kind, 'RUN');
  assert.equal(run.evidenceId, evidenceKeys.evidenceId(FIX.issueId, FIX.revision, claims.run_id, claims.run_attempt));
  assert.equal(Object.hasOwn(run, 'latestEvidenceId'), false);
  assert.equal(pointer.kind, 'LATEST');
  assert.equal(pointer.latestEvidenceId, run.evidenceId);
  assert.equal(Object.hasOwn(pointer, 'evidenceId'), false, 'the pointer is unconditional and carries no guard attribute');
});

test('plan-evidence: a run row with an undeclared attribute would be rejected (422 regression)', async () => {
  const narrowed = { 'plan-evidence': Object.fromEntries(Object.entries(EV).filter(([n]) => n !== 'jobWorkflowRef')) };
  const w = makeWorld();
  w.kvs.addFault(rejectSchemaViolations((entity, value) =>
    (entity === 'plan-evidence' ? recordViolations(entity, value, narrowed) : [])));
  const { out } = await w.submit();
  assert.equal(out.outputKey, 'unavailable', 'a 422 is a storage error, never a verdict and never a replay conflict');
  assert.equal(evidenceRecords(w).length, 0, 'nothing committed');
});

test('plan-evidence: the M3.3 entities and their exact tables are unchanged by the M4 addition', () => {
  assert.deepEqual(Object.keys(SCHEMA), ['change-contract', 'approval']);
  assert.equal(Object.keys(SCHEMA['change-contract']).length, 9);
  assert.equal(Object.keys(SCHEMA.approval).length, 13);
});

test('declaredAttributes reads the manifest, not a cached copy', () => {
  assert.equal(declaredAttributes('approval').planFingerprint, 'string');
  assert.throws(() => declaredAttributes('no-such-entity'));
});
