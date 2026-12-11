import test from 'node:test';
import assert from 'node:assert/strict';
import { verifyPlan } from '../src/policy/verify.mjs';

const contract = {
  allowedAddresses: ['google_storage_bucket.assets'],
  allowDestroy: false,
  approvedPlanFingerprint: 'approved-plan'
};

function plan(address, actions, fingerprint = 'approved-plan') {
  return {
    planFingerprint: fingerprint,
    resource_changes: [
      { address, change: { actions } }
    ]
  };
}

test('approved bucket update passes', () => {
  const result = verifyPlan(
    contract,
    plan('google_storage_bucket.assets', ['update'])
  );
  assert.equal(result.verdict, 'PASS');
});

test('undeclared Cloud SQL replacement is blocked', () => {
  const result = verifyPlan(
    contract,
    plan('google_sql_database_instance.primary',
      ['delete', 'create'])
  );
  assert.equal(result.verdict, 'BLOCKED');
  assert.equal(result.violations.length, 2);
});

test('create-before-destroy replacement is blocked', () => {
  const result = verifyPlan(
    contract,
    plan('google_storage_bucket.assets',
      ['create', 'delete'])
  );
  assert.equal(result.verdict, 'BLOCKED');
});

test('changed plan requires reapproval', () => {
  const result = verifyPlan(
    contract,
    plan('google_storage_bucket.assets',
      ['update'], 'changed-plan')
  );
  assert.equal(result.verdict, 'REAPPROVAL_REQUIRED');
});

test('incomplete plan is not approved', () => {
  assert.equal(
    verifyPlan(contract, {}).verdict,
    'UNKNOWN'
  );
});

test('missing approved fingerprint cannot pass', () => {
  const invalid = {
    ...contract,
    approvedPlanFingerprint: ''
  };

  assert.equal(
    verifyPlan(
      invalid,
      plan('google_storage_bucket.assets', ['update'])
    ).verdict,
    'UNKNOWN'
  );
});

test('missing plan fingerprint cannot pass', () => {
  const candidate = plan(
    'google_storage_bucket.assets', ['update']
  );

  delete candidate.planFingerprint;

  assert.equal(
    verifyPlan(contract, candidate).verdict,
    'UNKNOWN'
  );
});

test('empty plan is not automatically approved', () => {
  assert.equal(
    verifyPlan(contract, {
      planFingerprint: 'approved-plan',
      resource_changes: []
    }).verdict,
    'UNKNOWN'
  );
});

test('empty action list is rejected', () => {
  assert.equal(
    verifyPlan(
      contract,
      plan('google_storage_bucket.assets', [])
    ).verdict,
    'UNKNOWN'
  );
});

test('unsupported action is rejected', () => {
  assert.equal(
    verifyPlan(
      contract,
      plan('google_storage_bucket.assets', ['forget'])
    ).verdict,
    'UNKNOWN'
  );
});

test('duplicate resource records are rejected', () => {
  const candidate = plan(
    'google_storage_bucket.assets', ['update']
  );

  candidate.resource_changes.push(
    candidate.resource_changes[0]
  );

  assert.equal(
    verifyPlan(contract, candidate).verdict,
    'UNKNOWN'
  );
});

test('resource move requires review', () => {
  const candidate = plan(
    'google_storage_bucket.assets', ['no-op']
  );

  candidate.resource_changes[0].previous_address =
    'google_storage_bucket.old';

  assert.equal(
    verifyPlan(contract, candidate).verdict,
    'UNKNOWN'
  );
});

test('malformed replacement sequence is rejected', () => {
  assert.equal(
    verifyPlan(
      contract,
      plan('google_storage_bucket.assets',
        ['create', 'update', 'delete'])
    ).verdict,
    'UNKNOWN'
  );
});

test('approved destroy can pass when explicitly allowed', () => {
  const approved = {
    ...contract,
    allowDestroy: true
  };

  assert.equal(
    verifyPlan(
      approved,
      plan('google_storage_bucket.assets', ['delete'])
    ).verdict,
    'PASS'
  );
});
