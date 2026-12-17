import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { evidenceLines } from '../src/frontend/evidenceUi.js';
import { EVIDENCE_LABELS, RESIDUAL_TRUST_SENTENCE } from '../src/policy/evidenceView.mjs';

const view = (overrides = {}) => ({
  ok: true,
  exists: true,
  verdict: 'PASS',
  violations: [],
  approvalOrigin: { evidenceLevel: 'PROVISIONAL', trusted: false },
  evidenceAuthenticity: 'AUTHENTICATED_OIDC',
  assurance: 'AUTHENTICATED_EVIDENCE_PROVISIONAL_APPROVAL',
  assuranceText: 'Authenticated CI evidence against a provisional approval',
  contractRevision: 3,
  commitSha: 'a'.repeat(40),
  runId: '123',
  runAttempt: '1',
  receivedAt: '2026-12-17T00:00:00.000Z',
  ...overrides
});

const text = (lines) => lines.map((l) => `${l.label ?? ''} ${l.text}`).join('\n');
const field = (lines, label) => lines.find((l) => l.kind === 'field' && l.label === label);

test('approval origin and evidence authenticity are separate labelled fields', () => {
  const lines = evidenceLines(view());
  const origin = field(lines, EVIDENCE_LABELS.approvalOrigin);
  const authenticity = field(lines, EVIDENCE_LABELS.evidenceAuthenticity);
  assert.ok(origin && authenticity);
  assert.notEqual(origin, authenticity);
  assert.match(origin.text, /PROVISIONAL/);
  assert.equal(authenticity.text, 'AUTHENTICATED_OIDC');
  assert.equal(origin.text.includes('AUTHENTICATED_OIDC'), false);
  assert.equal(authenticity.text.includes('PROVISIONAL'), false);
});

test('the residual trust sentence and the scope note are always shown with evidence', () => {
  for (const verdict of ['PASS', 'BLOCKED', 'REAPPROVAL_REQUIRED', 'UNKNOWN']) {
    const t = text(evidenceLines(view({ verdict })));
    assert.ok(t.includes(RESIDUAL_TRUST_SENTENCE), verdict);
    assert.ok(t.includes(EVIDENCE_LABELS.scopeNote), verdict);
  }
  assert.match(EVIDENCE_LABELS.scopeNote, /pinned CI workflow reports the plan digest/);
  assert.match(EVIDENCE_LABELS.scopeNote, /Forge does not independently verify the binary Terraform plan/);
});

test('every rendered string comes from the shared constants or from the stored view', () => {
  const lines = evidenceLines(view({ violations: ['Outside approved scope: x.y'] }));
  const allowed = new Set([...Object.values(EVIDENCE_LABELS), RESIDUAL_TRUST_SENTENCE]);
  for (const l of lines) {
    if (l.label) assert.ok(allowed.has(l.label), l.label);
    if (l.kind === 'note' || l.kind === 'message') assert.ok(allowed.has(l.text), l.text);
  }
});

test('the PASS meaning note appears only for PASS', () => {
  assert.ok(text(evidenceLines(view({ verdict: 'PASS' }))).includes(EVIDENCE_LABELS.passMeaning));
  for (const verdict of ['BLOCKED', 'REAPPROVAL_REQUIRED', 'UNKNOWN']) {
    assert.equal(text(evidenceLines(view({ verdict }))).includes(EVIDENCE_LABELS.passMeaning), false, verdict);
  }
});

test('findings are listed one per line; none gives the explicit empty note', () => {
  const some = evidenceLines(view({ verdict: 'BLOCKED', violations: ['a', 'b'] }));
  assert.deepEqual(some.filter((l) => l.kind === 'finding').map((l) => l.text), ['a', 'b']);
  const none = evidenceLines(view());
  assert.equal(none.filter((l) => l.kind === 'finding').length, 0);
  assert.ok(text(none).includes(EVIDENCE_LABELS.noFindings));
});

test('non-ok, empty and malformed responses never display a verdict', () => {
  const cases = [null, undefined, 'x', {}, { ok: false, code: 'STORAGE_ERROR' }, { ok: false, code: 'FORBIDDEN' }, { ok: true, exists: false }];
  for (const res of cases) {
    const lines = evidenceLines(res);
    assert.equal(lines.length, 1);
    assert.equal(lines[0].kind, 'message');
    assert.equal(field(lines, EVIDENCE_LABELS.verdict), undefined);
  }
  assert.equal(evidenceLines({ ok: false, code: 'FORBIDDEN' })[0].text, EVIDENCE_LABELS.forbidden);
  assert.equal(evidenceLines({ ok: true, exists: false })[0].text, EVIDENCE_LABELS.none);
});

test('no rendered text calls the approval trusted or verified, or claims proof of the binary plan', () => {
  for (const verdict of ['PASS', 'BLOCKED', 'REAPPROVAL_REQUIRED', 'UNKNOWN']) {
    const t = text(evidenceLines(view({ verdict })));
    assert.doesNotMatch(t, /approval[^.\n]*\b(trusted|verified)\b/i);
    assert.doesNotMatch(t, /\b(trusted|verified)\b[^.\n]*approval/i);
    assert.doesNotMatch(t, /\bproves\b|\bguarantees?\b/i);
    for (const m of t.matchAll(/verified/gi)) {
      const around = t.slice(Math.max(0, m.index - 20), m.index + 40);
      assert.match(around, /not independently verified/i);
    }
  }
});

test('the client never decides a verdict: it renders what the resolver returned', () => {
  const ui = readFileSync(new URL('../src/frontend/evidenceUi.js', import.meta.url), 'utf8');
  // No verifier import or call. The only verdict comparison is the display branch
  // that chooses whether to show the explanatory "PASS means..." note.
  assert.doesNotMatch(ui, /verifyPlan|decide\(|deriveAssurance|evidenceVerdict/);
  const comparisons = ui.match(/verdict\s*(===|!==|==|!=)/g) || [];
  assert.equal(comparisons.length, 1);
  assert.match(ui, /if \(res\.verdict === 'PASS'\) lines\.push\(\{ kind: 'note', text: EVIDENCE_LABELS\.passMeaning \}\)/);
  // The displayed verdict is exactly what the resolver returned, whatever it is.
  for (const verdict of ['BLOCKED', 'REAPPROVAL_REQUIRED', 'UNKNOWN', 'PASS']) {
    assert.equal(field(evidenceLines(view({ verdict })), EVIDENCE_LABELS.verdict).text, verdict);
  }
});

test('the panel wires the evidence section to the resolver and the shared helpers', () => {
  const jsx = readFileSync(new URL('../src/frontend/index.jsx', import.meta.url), 'utf8');
  assert.match(jsx, /import \{ evidenceLines \} from '\.\/evidenceUi\.js'/);
  assert.match(jsx, /invoke\('loadPlanEvidence'\)/);
  assert.match(jsx, /evidenceLines\(evidence\)/);
  assert.doesNotMatch(jsx, /invoke\('loadPlanEvidence',/, 'no client-supplied identity or payload');
  // Existing demo and approval controls are still present and unchanged.
  assert.match(jsx, /invoke\(\s*'verifyDemoScenario'/);
  assert.match(jsx, /approveDisabled\(\{ draft, meta: draftMeta, approval, busy: approveBusy \}\)/);
});

test('the evidence modules are browser-safe: no node: or Forge server imports', () => {
  for (const file of ['../src/frontend/evidenceUi.js', '../src/policy/evidenceView.mjs', '../src/policy/evidenceVerdict.mjs', '../src/policy/verify.mjs', '../src/policy/fingerprint.mjs']) {
    const src = readFileSync(new URL(file, import.meta.url), 'utf8');
    assert.doesNotMatch(src, /from 'node:|require\(|@forge\/api|@forge\/kvs/, file);
  }
});
