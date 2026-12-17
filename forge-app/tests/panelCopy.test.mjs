import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { PANEL_COPY } from '../src/frontend/panelCopy.js';
import { evidenceLines } from '../src/frontend/evidenceUi.js';
import { EVIDENCE_LABELS, RESIDUAL_TRUST_SENTENCE } from '../src/policy/evidenceView.mjs';

// Panel-wide wording. Real authenticated CI evidence now exists, so the panel must not
// claim that nothing is verified, and the synthetic demo must not look like CI evidence.

const jsx = readFileSync(new URL('../src/frontend/index.jsx', import.meta.url), 'utf8');
const pos = (needle) => {
  const i = jsx.indexOf(needle);
  assert.ok(i >= 0, `missing in index.jsx: ${needle}`);
  return i;
};

test('the old panel-wide DEMO MODE statement cannot return', () => {
  assert.doesNotMatch(jsx, /DEMO MODE/i);
  assert.doesNotMatch(jsx, /No Jira approval or real CI evidence is verified/i);
  assert.doesNotMatch(jsx, /Synthetic Terraform plans\.\s*$/m);
  for (const s of Object.values(PANEL_COPY)) assert.doesNotMatch(s, /DEMO MODE|real CI evidence is verified/i);
});

test('the approved section wording is exact', () => {
  assert.equal(
    PANEL_COPY.demoNotice,
    'Demo scenarios use synthetic Terraform plans. Their results are illustrative and are not verified CI evidence.'
  );
  assert.equal(
    PANEL_COPY.ciEvidenceNotice,
    'CI evidence is authenticated using the pinned GitHub Actions workflow. Forge checks the producer identity, ' +
      'reported plan summary and approval binding. Forge does not independently inspect the binary Terraform plan.'
  );
});

test('the panel renders each notice from the shared constants, not from copied text', () => {
  assert.match(jsx, /import \{ PANEL_COPY \} from '\.\/panelCopy\.js'/);
  assert.match(jsx, /<Text>\{PANEL_COPY\.demoNotice\}<\/Text>/);
  assert.match(jsx, /<Text>\{PANEL_COPY\.ciEvidenceNotice\}<\/Text>/);
  assert.equal(jsx.includes(PANEL_COPY.demoNotice), false, 'notice text must not be duplicated in JSX');
  assert.equal(jsx.includes(PANEL_COPY.ciEvidenceNotice), false, 'notice text must not be duplicated in JSX');
});

test('section order: demo notice before the scenario buttons; CI notice before Load CI evidence', () => {
  assert.ok(pos('{PANEL_COPY.demoNotice}') < pos('{scenarios.map('));
  assert.ok(pos('{PANEL_COPY.ciEvidenceNotice}') < pos('Load CI evidence'));
  assert.ok(pos('{EVIDENCE_LABELS.heading}') < pos('{PANEL_COPY.ciEvidenceNotice}'));
});

test('the demo result is rendered inside the demo section and labelled as a demo verdict', () => {
  const result = pos('{result && (');
  assert.ok(pos('{scenarios.map(') < result, 'demo result follows the scenario buttons');
  assert.ok(result < pos('Draft contract</Heading>'), 'demo result comes before the draft section');
  assert.ok(result < pos('{EVIDENCE_LABELS.heading}'), 'demo result is never below the CI evidence heading');
  assert.match(jsx, /\{PANEL_COPY\.demoVerdictLabel\}: \{result\.verdict\}/);
  assert.doesNotMatch(jsx, />\s*Verdict: \{result\.verdict\}/, 'no bare "Verdict:" for a synthetic result');
});

test('the draft warning that a draft verifies no plan is kept', () => {
  assert.match(jsx, /A draft is NOT a trusted verdict\. Saving or loading a draft does not\s+verify any Terraform plan\./);
});

test('the CI evidence section shows nothing, and no verdict, until loadPlanEvidence returns', () => {
  assert.match(jsx, /const \[evidence, setEvidence\] = useState\(null\)/);
  assert.match(jsx, /\{evidence && evidenceLines\(evidence\)\.map\(/);
  assert.match(jsx, /setEvidence\(await invoke\('loadPlanEvidence'\)\)/);
  // A thrown call is shown as unavailable, never as a verdict.
  assert.match(jsx, /setEvidence\(\{ ok: false, code: 'STORAGE_ERROR' \}\)/);
});

const stored = (verdict, violations = []) => ({
  ok: true,
  exists: true,
  verdict,
  violations,
  approvalOrigin: { evidenceLevel: 'PROVISIONAL', trusted: false },
  evidenceAuthenticity: 'AUTHENTICATED_OIDC',
  assurance: 'AUTHENTICATED_EVIDENCE_PROVISIONAL_APPROVAL',
  assuranceText: 'Authenticated CI evidence against a provisional approval',
  contractRevision: 1,
  commitSha: 'a'.repeat(40),
  runId: '50101532092',
  runAttempt: '2',
  receivedAt: '2026-12-17T00:00:00.000Z'
});

test('wording is accurate for every evidence state, and only a stored PASS ever shows PASS', () => {
  const states = {
    'no evidence': { ok: true, exists: false },
    unavailable: { ok: false, code: 'STORAGE_ERROR' },
    forbidden: { ok: false, code: 'FORBIDDEN' },
    PASS: stored('PASS'),
    BLOCKED: stored('BLOCKED', ['Outside approved scope: x.y']),
    REAPPROVAL_REQUIRED: stored('REAPPROVAL_REQUIRED', ['Plan fingerprint changed']),
    UNKNOWN: stored('UNKNOWN', ['Plan could not be classified'])
  };
  for (const [name, res] of Object.entries(states)) {
    const lines = evidenceLines(res);
    const text = lines.map((l) => `${l.label ?? ''} ${l.text}`).join('\n');
    if (res.exists === true) {
      const field = (label) => lines.find((l) => l.label === label)?.text;
      assert.equal(field(EVIDENCE_LABELS.verdict), name, name);
      assert.equal(field(EVIDENCE_LABELS.evidenceAuthenticity), 'AUTHENTICATED_OIDC', name);
      assert.match(field(EVIDENCE_LABELS.approvalOrigin), /^PROVISIONAL/, name);
      assert.ok(text.includes(RESIDUAL_TRUST_SENTENCE), name);
      assert.equal(text.includes(EVIDENCE_LABELS.passMeaning), name === 'PASS', name);
    } else {
      assert.equal(lines.length, 1, name);
      assert.doesNotMatch(text, /PASS|BLOCKED|REAPPROVAL|UNKNOWN|AUTHENTICATED_OIDC/, name);
    }
    // In every state, nothing calls the approval trusted or verified.
    assert.doesNotMatch(text, /approval[^.\n]*\b(trusted|verified)\b/i, name);
  }
});

test('a CI PASS never makes the approval trusted in what the panel shows', () => {
  const lines = evidenceLines(stored('PASS'));
  const origin = lines.find((l) => l.label === EVIDENCE_LABELS.approvalOrigin);
  assert.match(origin.text, /PROVISIONAL/);
  assert.doesNotMatch(origin.text, /trusted|verified/i);
  // The provisional approval panel keeps printing the stored trusted flag unchanged.
  assert.match(jsx, /<Text>Trusted: \{String\(approval\.trusted\)\}<\/Text>/);
});
