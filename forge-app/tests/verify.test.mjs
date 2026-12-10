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
