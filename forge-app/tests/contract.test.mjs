import test from 'node:test';
import assert from 'node:assert/strict';
import {
  validateDraftContract,
  canonicalKey,
  InvalidIssueIdentity,
  SERVER_CONTROLLED_FIELDS,
  MAX_ADDRESSES,
  MAX_ADDRESS_LENGTH
} from '../src/policy/contract.mjs';

// A minimal valid client payload (no server-controlled fields).
function clientContract(overrides = {}) {
  return {
    allowedAddresses: ['terraform_data.approved_change'],
    allowDestroy: false,
    ...overrides
  };
}

// --- Valid contract + deterministic normalization (P5, P7) ---

test('valid minimal contract normalizes to DRAFT', () => {
  const result = validateDraftContract(clientContract());
  assert.equal(result.ok, true);
  assert.deepEqual(result.value, {
    schemaVersion: 1,
    status: 'DRAFT',
    allowDestroy: false,
    allowedAddresses: ['terraform_data.approved_change']
  });
});

test('normalization is deterministic for the same permitted input', () => {
  // Validate the SAME client input twice; do NOT re-feed the normalized record.
  const a = validateDraftContract(clientContract());
  const b = validateDraftContract(clientContract());
  assert.equal(a.ok, true);
  assert.equal(b.ok, true);
  assert.deepEqual(a.value, b.value);
});

test('addresses are trimmed and order preserved', () => {
  const result = validateDraftContract(
    clientContract({ allowedAddresses: ['  a.b  ', 'c.d'] })
  );
  assert.equal(result.ok, true);
  assert.deepEqual(result.value.allowedAddresses, ['a.b', 'c.d']);
});

test('explicit schemaVersion of 1 is accepted', () => {
  const result = validateDraftContract(clientContract({ schemaVersion: 1 }));
  assert.equal(result.ok, true);
});

// --- Scope / shape rejections (P5) ---

test('non-object is rejected', () => {
  for (const bad of [null, undefined, 'x', 42, [], true]) {
    assert.equal(validateDraftContract(bad).ok, false);
  }
});

test('non-boolean allowDestroy is rejected', () => {
  for (const bad of ['true', 0, 1, null, undefined]) {
    assert.equal(
      validateDraftContract(clientContract({ allowDestroy: bad })).ok,
      false
    );
  }
});

test('empty or non-array allowedAddresses is rejected', () => {
  assert.equal(validateDraftContract(clientContract({ allowedAddresses: [] })).ok, false);
  assert.equal(validateDraftContract(clientContract({ allowedAddresses: 'x' })).ok, false);
});

test('blank or non-string address is rejected', () => {
  assert.equal(validateDraftContract(clientContract({ allowedAddresses: ['  '] })).ok, false);
  assert.equal(validateDraftContract(clientContract({ allowedAddresses: [123] })).ok, false);
});

test('duplicate addresses (including after trim) are rejected', () => {
  assert.equal(
    validateDraftContract(clientContract({ allowedAddresses: ['a.b', 'a.b'] })).ok,
    false
  );
  assert.equal(
    validateDraftContract(clientContract({ allowedAddresses: ['a.b', ' a.b '] })).ok,
    false
  );
});

test('over-length address is rejected', () => {
  const long = 'x'.repeat(MAX_ADDRESS_LENGTH + 1);
  assert.equal(
    validateDraftContract(clientContract({ allowedAddresses: [long] })).ok,
    false
  );
});

test('over-count addresses are rejected', () => {
  const many = Array.from({ length: MAX_ADDRESSES + 1 }, (_, i) => `a.${i}`);
  assert.equal(
    validateDraftContract(clientContract({ allowedAddresses: many })).ok,
    false
  );
});

test('over-size serialized contract is rejected', () => {
  // MAX_ADDRESSES unique near-max-length addresses => ~51 KB serialized, which
  // exceeds MAX_CONTRACT_BYTES (32 KB) while respecting per-address and count
  // bounds, so only the total-size guard can reject it.
  const big = Array.from({ length: MAX_ADDRESSES }, (_, i) =>
    `${'y'.repeat(MAX_ADDRESS_LENGTH - 6)}.${String(i).padStart(5, '0')}`
  );
  assert.equal(
    validateDraftContract(clientContract({ allowedAddresses: big })).ok,
    false
  );
});

test('unsupported schemaVersion is rejected', () => {
  assert.equal(validateDraftContract(clientContract({ schemaVersion: 2 })).ok, false);
});

// --- Forged server-controlled fields (P6) ---

test('each server-controlled field is individually rejected (not stripped)', () => {
  for (const field of SERVER_CONTROLLED_FIELDS) {
    const result = validateDraftContract(clientContract({ [field]: 'anything' }));
    assert.equal(result.ok, false, `expected rejection for forged field ${field}`);
  }
});

test('forged status=PASS-style verdict is rejected', () => {
  assert.equal(validateDraftContract(clientContract({ status: 'APPROVED' })).ok, false);
  assert.equal(validateDraftContract(clientContract({ verdict: 'PASS' })).ok, false);
});

// --- canonicalKey (P3, P4) ---

test('canonicalKey returns stable deterministic key for valid id', () => {
  assert.equal(canonicalKey('10001'), 'por:contract:v1:10001');
  assert.equal(canonicalKey('10001'), canonicalKey('10001'));
});

test('canonicalKey rejects non positive-integer ids without coercion', () => {
  for (const bad of ['', '0', '01', ' 5 ', '5 ', 'abc', '-1', '1.0', '1e3']) {
    assert.throws(() => canonicalKey(bad), InvalidIssueIdentity, `id: ${JSON.stringify(bad)}`);
  }
});

test('canonicalKey rejects non-string ids', () => {
  for (const bad of [10001, null, undefined, {}, ['10001']]) {
    assert.throws(() => canonicalKey(bad), InvalidIssueIdentity);
  }
});
