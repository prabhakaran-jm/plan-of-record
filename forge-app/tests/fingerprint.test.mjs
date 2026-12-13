import test from 'node:test';
import assert from 'node:assert/strict';
import { validateFingerprint } from '../src/policy/fingerprint.mjs';
import {
  approverFromContext,
  authorFromContext,
  MissingIdentity
} from '../src/policy/identity.mjs';
import { approvalKey } from '../src/policy/contract.mjs';
import { InvalidIssueIdentity } from '../src/policy/contract.mjs';

const VALID = 'a'.repeat(64); // 64 lowercase hex

// --- fingerprint (P4) ---

test('valid 64-hex lowercase fingerprint accepted', () => {
  const r = validateFingerprint(VALID);
  assert.equal(r.ok, true);
  assert.equal(r.value, VALID);
});

test('fingerprint of real sha256 shape accepted', () => {
  const r = validateFingerprint('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  assert.equal(r.ok, true);
});

test('fingerprint rejects wrong length', () => {
  assert.equal(validateFingerprint('a'.repeat(63)).ok, false);
  assert.equal(validateFingerprint('a'.repeat(65)).ok, false);
});

test('fingerprint rejects uppercase (non-canonical)', () => {
  assert.equal(validateFingerprint('A'.repeat(64)).ok, false);
});

test('fingerprint rejects non-hex characters', () => {
  assert.equal(validateFingerprint('g'.repeat(64)).ok, false);
  assert.equal(validateFingerprint(`${'a'.repeat(63)} `).ok, false);
});

test('fingerprint rejects missing / non-string', () => {
  for (const bad of [undefined, null, 123, {}, [], '']) {
    assert.equal(validateFingerprint(bad).ok, false);
  }
});

// --- identity (P2, P12) ---

test('approver/author extracted from context accountId', () => {
  const ctx = { accountId: 'acc-123' };
  assert.equal(approverFromContext(ctx), 'acc-123');
  assert.equal(authorFromContext(ctx), 'acc-123');
});

test('identity throws on missing/empty accountId', () => {
  for (const bad of [undefined, {}, { accountId: '' }, { accountId: 5 }]) {
    assert.throws(() => approverFromContext(bad), MissingIdentity);
    assert.throws(() => authorFromContext(bad), MissingIdentity);
  }
});

// --- approvalKey ---

test('approvalKey builds stable key for valid id + revision', () => {
  assert.equal(approvalKey('10001', 3), 'por:approval:v1:10001:3');
});

test('approvalKey rejects bad issue id or revision', () => {
  assert.throws(() => approvalKey('0', 3), InvalidIssueIdentity);
  assert.throws(() => approvalKey('10001', 0), InvalidIssueIdentity);
  assert.throws(() => approvalKey('10001', 1.5), InvalidIssueIdentity);
  assert.throws(() => approvalKey('10001', '3'), InvalidIssueIdentity);
});
