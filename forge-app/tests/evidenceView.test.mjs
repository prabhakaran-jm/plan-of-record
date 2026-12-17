import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { makeWorld, FIX, RESOURCE } from './_evidenceHarness.mjs';
import { loadPlanEvidence } from '../src/resolvers/evidenceLoad.mjs';
import {
  EVIDENCE_LABELS,
  RESIDUAL_TRUST_SENTENCE,
  buildEvidenceView,
  emptyEvidenceView
} from '../src/policy/evidenceView.mjs';

const ctx = (id = FIX.issueId) => ({ extension: { issue: { id } } });
const allow = { assertCanViewIssue: async () => true };

function loadFrom(w, extra = {}) {
  return loadPlanEvidence({
    context: ctx(),
    access: allow,
    evidenceStore: w.evidenceStore,
    contractStore: w.contractStore,
    ...extra
  });
}

test('after a PASS the view carries both trust labels as separate fields', async () => {
  const w = makeWorld();
  assert.equal((await w.submit()).out.outputKey, 'pass');
  const view = await loadFrom(w);
  assert.equal(view.ok, true);
  assert.equal(view.verdict, 'PASS');
  assert.deepEqual(view.approvalOrigin, { evidenceLevel: 'PROVISIONAL', trusted: false });
  assert.equal(view.evidenceAuthenticity, 'AUTHENTICATED_OIDC');
  assert.equal(view.assurance, 'AUTHENTICATED_EVIDENCE_PROVISIONAL_APPROVAL');
  assert.equal(view.contractRevision, FIX.revision);
  assert.equal(view.residualTrust, RESIDUAL_TRUST_SENTENCE);
});

test('BLOCKED, REAPPROVAL_REQUIRED and UNKNOWN verdicts are shown with their findings', async () => {
  const cases = [
    ['BLOCKED', { envelopeOverrides: { resource_changes: [{ address: 'google_sql_database_instance.primary', change: { actions: ['update'] } }] } }],
    ['REAPPROVAL_REQUIRED', { envelopeOverrides: { planFingerprint: FIX.otherFingerprint } }],
    ['UNKNOWN', { envelopeOverrides: { resource_changes: [{ address: RESOURCE, change: { actions: ['forget'] } }] } }]
  ];
  for (const [verdict, opts] of cases) {
    const w = makeWorld();
    await w.submit(opts);
    const view = await loadFrom(w);
    assert.equal(view.verdict, verdict);
    assert.ok(view.violations.length > 0, verdict);
    assert.equal(view.approvalOrigin.trusted, false);
  }
});

test('no evidence yet is an empty view, not a verdict', async () => {
  const w = makeWorld();
  const view = await loadFrom(w);
  assert.deepEqual(view, emptyEvidenceView());
  assert.equal(view.exists, false);
  assert.equal(Object.hasOwn(view, 'verdict'), false);
});

test('assertCanViewIssue is required: anything but a strict true is FORBIDDEN and nothing is read', async () => {
  for (const answer of [false, undefined, null, 'true', 1, {}]) {
    const w = makeWorld();
    await w.submit();
    const reads = [];
    const evidenceStore = {
      readLatest: async (...a) => { reads.push('latest'); return w.evidenceStore.readLatest(...a); },
      readEvidence: async (...a) => { reads.push('run'); return w.evidenceStore.readEvidence(...a); }
    };
    const res = await loadPlanEvidence({
      context: ctx(), access: { assertCanViewIssue: async () => answer }, evidenceStore, contractStore: w.contractStore
    });
    assert.equal(res.ok, false, String(answer));
    assert.equal(res.code, 'FORBIDDEN');
    assert.deepEqual(reads, [], 'no evidence read before the permission check');
  }
});

test('a throwing permission check is not a pass (fail closed)', async () => {
  const w = makeWorld();
  await assert.rejects(() => loadPlanEvidence({
    context: ctx(), access: { assertCanViewIssue: async () => { throw new Error('x'); } },
    evidenceStore: w.evidenceStore, contractStore: w.contractStore
  }));
});

test('issue identity comes only from the trusted context and is validated', async () => {
  const w = makeWorld();
  for (const bad of [undefined, null, '', 'abc', '0', '-1', '1.5', {}, []]) {
    const res = await loadPlanEvidence({
      context: { extension: { issue: { id: bad } } }, access: allow,
      evidenceStore: w.evidenceStore, contractStore: w.contractStore
    });
    assert.equal(res.ok, false);
    assert.equal(res.code, 'INVALID_IDENTITY');
  }
  const none = await loadPlanEvidence({ context: undefined, access: allow, evidenceStore: w.evidenceStore, contractStore: w.contractStore });
  assert.equal(none.code, 'INVALID_IDENTITY');
});

test('a numeric context issue id is accepted', async () => {
  const w = makeWorld();
  await w.submit();
  const res = await loadPlanEvidence({
    context: ctx(Number(FIX.issueId)), access: allow, evidenceStore: w.evidenceStore, contractStore: w.contractStore
  });
  assert.equal(res.verdict, 'PASS');
});

test('the resolver never writes any entity', async () => {
  const w = makeWorld();
  await w.submit();
  const before = JSON.stringify(w.kvs._records);
  const writesBefore = w.kvs._writes.length;
  await loadFrom(w);
  assert.equal(JSON.stringify(w.kvs._records), before);
  assert.equal(w.kvs._writes.length, writesBefore);
});

test('storage failures and inconsistent rows are unavailable, never a verdict', async () => {
  const w = makeWorld();
  await w.submit();
  const boom = async () => { throw new Error('storage down'); };
  for (const evidenceStore of [
    { readLatest: boom, readEvidence: boom },
    { readLatest: w.evidenceStore.readLatest, readEvidence: boom },
    { readLatest: async () => ({ kind: 'LATEST', latestEvidenceId: 'not-an-id' }), readEvidence: boom },
    { readLatest: async () => ({ kind: 'LATEST', latestEvidenceId: `${FIX.issueId}:${FIX.revision}:1:1`, verdict: 'PASS' }), readEvidence: async () => null }
  ]) {
    const res = await loadFrom(w, { evidenceStore });
    assert.equal(res.ok, false);
    assert.equal(res.code, 'STORAGE_ERROR');
    assert.equal(Object.hasOwn(res, 'verdict'), false);
  }
  const brokenContract = await loadFrom(w, { contractStore: { readContract: boom } });
  assert.equal(brokenContract.code, 'STORAGE_ERROR');
});

test('buildEvidenceView fails closed on anything it cannot vouch for', async () => {
  const w = makeWorld();
  await w.submit();
  const cells = w.kvs._cells.get('plan-evidence');
  const [pointer] = [...cells.values()].filter((v) => v.kind === 'LATEST');
  const [run] = [...cells.values()].filter((v) => v.kind === 'RUN');
  assert.ok(buildEvidenceView({ pointer, run }));

  const bad = [
    { pointer, run: { ...run, verdict: 'MAYBE' } },
    { pointer, run: { ...run, evidenceAuthenticity: 'UNAUTHENTICATED' } },
    { pointer, run: { ...run, approvalEvidenceLevel: 'TRUSTED' } },
    { pointer, run: { ...run, approvalTrusted: true } },
    { pointer: { ...pointer, verdict: 'BLOCKED' }, run },
    { pointer: { ...pointer, latestEvidenceId: 'other' }, run },
    { pointer: { ...pointer, kind: 'RUN' }, run },
    { pointer, run: { ...run, kind: 'LATEST' } },
    { pointer, run: { ...run, contractRevision: '3' } },
    { pointer: null, run },
    { pointer, run: undefined }
  ];
  for (const input of bad) assert.equal(buildEvidenceView(input), null);
});

test('the view never contains a token, claim, config, key or full resource list', async () => {
  const w = makeWorld();
  const { token } = await w.submit();
  const text = JSON.stringify(await loadFrom(w));
  assert.equal(text.includes(token), false);
  for (const forbidden of ['tokenJti', 'envelopeDigest', 'resourceChanges', 'repositoryId', 'workflowRef', 'POR_TRUSTED_PRODUCERS']) {
    assert.equal(text.includes(forbidden), false, forbidden);
  }
});

test('wording: "trusted" and "verified" are never applied to the approval', () => {
  const strings = Object.values(EVIDENCE_LABELS);
  for (const s of strings) {
    assert.doesNotMatch(s, /approval[^.]*\b(trusted|verified)\b/i, s);
    assert.doesNotMatch(s, /\b(trusted|verified)\b[^.]*approval/i, s);
  }
  assert.doesNotMatch(EVIDENCE_LABELS.approvalOriginValue, /trusted|verified/i);
});

test('wording: "verified" appears only in the residual-trust qualifier, and nothing proves the binary plan', () => {
  const all = [...Object.values(EVIDENCE_LABELS), RESIDUAL_TRUST_SENTENCE];
  for (const s of all) {
    if (/verified/i.test(s)) assert.match(s, /not independently verified/i, s);
    assert.doesNotMatch(s, /\bproves\b|\bguarantees?\b/i, s);
  }
  assert.equal(RESIDUAL_TRUST_SENTENCE, 'Evidence produced by the pinned workflow, not independently verified from the binary plan.');
  assert.match(EVIDENCE_LABELS.scopeNote, /does not independently verify the binary Terraform plan/);
  assert.match(EVIDENCE_LABELS.scopeNote, /reports the plan digest/);
  assert.match(EVIDENCE_LABELS.passMeaning, /does not mean the plan is safe/);
});

test('verifyDemoScenario, its demo contract and the approval safeguards are unchanged', () => {
  const index = readFileSync(new URL('../src/resolvers/index.js', import.meta.url), 'utf8');
  assert.match(index, /resolver\.define\('verifyDemoScenario'/);
  assert.match(index, /approvedPlanFingerprint: 'approved-plan'/);
  assert.match(index, /resolver\.define\('approveContract'/);
  assert.match(index, /resolver\.define\('loadPlanEvidence'/);
  const loader = readFileSync(new URL('../src/resolvers/evidenceLoad.mjs', import.meta.url), 'utf8');
  assert.doesNotMatch(loader, /\.(set|transact|delete)\(|recordEvidence|approveContract/);
});
