import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { approveDisabled, isApproved } from '../src/frontend/approvalUi.js';

// Frontend regression for the Approve button. The rule lives in a pure module
// that the panel imports, so these tests exercise the real rule, not a copy.

const draft = { revision: 1, status: 'DRAFT' };
const draftMeta = (overrides = {}) => ({
  storedStatus: 'DRAFT', effectiveStatus: 'DRAFT', legacy: false, approvable: true, ...overrides
});

test('Approve is DISABLED when effectiveStatus is APPROVED', () => {
  assert.equal(approveDisabled({ draft, meta: draftMeta({ effectiveStatus: 'APPROVED' }), approval: null, busy: false }), true);
});

test('Approve is DISABLED when the stored status is APPROVED', () => {
  assert.equal(approveDisabled({ draft, meta: draftMeta({ storedStatus: 'APPROVED' }), approval: null, busy: false }), true);
});

test('Approve is DISABLED right after a successful approval in the same session', () => {
  // The panel does not reload after approving, so meta still says DRAFT.
  assert.equal(approveDisabled({ draft, meta: draftMeta(), approval: { status: 'APPROVED' }, busy: false }), true);
});

test('Approve is ENABLED for a loaded DRAFT that is not approved', () => {
  assert.equal(approveDisabled({ draft, meta: draftMeta(), approval: null, busy: false }), false);
});

test('Approve stays ENABLED for a legacy or non-approvable draft (the backend explains why it refuses)', () => {
  assert.equal(approveDisabled({ draft, meta: draftMeta({ legacy: true, approvable: false }), approval: null, busy: false }), false);
});

test('Approve is DISABLED while a call is in flight, and when no draft is loaded', () => {
  assert.equal(approveDisabled({ draft, meta: draftMeta(), approval: null, busy: true }), true);
  assert.equal(approveDisabled({ draft: null, meta: null, approval: null, busy: false }), true);
});

test('isApproved ignores unrelated or missing values', () => {
  assert.equal(isApproved(null, null), false);
  assert.equal(isApproved(undefined, undefined), false);
  assert.equal(isApproved({ effectiveStatus: 'approved' }), false, 'exact, case-sensitive');
  assert.equal(isApproved({ effectiveStatus: 'DRAFT', storedStatus: 'DRAFT' }, { status: 'PENDING' }), false);
});

test('the panel wires the Approve button through approveDisabled (not a hard-coded busy flag)', () => {
  const jsx = readFileSync(new URL('../src/frontend/index.jsx', import.meta.url), 'utf8');
  assert.match(jsx, /import \{ approveDisabled, isApproved \} from '\.\/approvalUi\.js'/);
  const button = jsx.match(/<Button\s+onClick=\{approve\}[\s\S]*?>/);
  assert.ok(button, 'Approve button present');
  assert.match(button[0], /isDisabled=\{approveDisabled\(\{ draft, meta: draftMeta, approval, busy: approveBusy \}\)\}/);
});

test('the backend approval path is not driven by the UI rule', () => {
  for (const file of ['../src/resolvers/approve.mjs', '../src/storage/contractStore.mjs', '../src/policy/approvalPolicy.mjs']) {
    const src = readFileSync(new URL(file, import.meta.url), 'utf8');
    assert.equal(/approvalUi|approveDisabled/.test(src), false, file);
  }
});
