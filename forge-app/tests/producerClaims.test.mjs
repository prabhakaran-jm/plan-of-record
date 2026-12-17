import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkProducerClaims, safeEqualStrings } from '../src/policy/producerClaims.mjs';
import { loadTrustedProducers } from '../src/policy/jwks.mjs';
import { expectedAudience } from '../src/policy/evidenceEnvelope.mjs';
import {
  NOW,
  FIX,
  makeKeyPair,
  makeConfigJson,
  makeEnvelope,
  makeClaims
} from './_evidenceFixtures.mjs';

const key = makeKeyPair();
const config = loadTrustedProducers(makeConfigJson([key]));
const envelope = makeEnvelope();
const aud = expectedAudience(envelope);

const run = (claimOverrides = {}, extra = {}) =>
  checkProducerClaims({
    claims: makeClaims(envelope, claimOverrides),
    config,
    expectedAudience: aud,
    nowSeconds: NOW,
    commitSha: envelope.commitSha,
    ...extra
  });
const code = (claimOverrides, extra) => run(claimOverrides, extra).code;
const absent = (name) => {
  const claims = makeClaims(envelope);
  delete claims[name];
  return checkProducerClaims({ claims, config, expectedAudience: aud, nowSeconds: NOW, commitSha: envelope.commitSha });
};

test('a fully valid observed-shape claim set is accepted and returns the run identity', () => {
  const r = run();
  assert.equal(r.ok, true);
  assert.equal(r.run.runId, '5555555555');
  assert.equal(r.run.runAttempt, '1');
  assert.equal(r.run.jti, 'synthetic-jti-0001');
  assert.equal(r.run.sha, FIX.sha);
  assert.equal(r.run.workflowSha, FIX.sha);
  assert.equal(r.run.eventName, 'push');
  assert.equal(r.run.refName, 'refs/heads/main');
  assert.ok(Object.isFrozen(r.run));
});

// ---- UNAUTHENTICATED: issuer, audience, time ------------------------------
test('wrong or missing issuer is UNAUTHENTICATED', () => {
  assert.equal(code({ iss: 'https://evil.example' }), 'UNAUTHENTICATED');
  assert.equal(code({ iss: 'https://token.actions.githubusercontent.com/' }), 'UNAUTHENTICATED');
  assert.equal(absent('iss').code, 'UNAUTHENTICATED');
});

test('audience must be the exact digest of THIS envelope (body swap is rejected)', () => {
  const other = makeEnvelope({ issueId: '10002' });
  assert.equal(code({ aud: expectedAudience(other) }), 'UNAUTHENTICATED');
  assert.equal(code({ aud: 'por:v1:sha256:' + '0'.repeat(64) }), 'UNAUTHENTICATED');
  assert.equal(code({ aud: 'por:v1:sha256:' + 'A'.repeat(64) }), 'UNAUTHENTICATED'); // uppercase hex
  assert.equal(code({ aud: aud + 'x' }), 'UNAUTHENTICATED');
  assert.equal(code({ aud: aud.slice(1) }), 'UNAUTHENTICATED');
  assert.equal(code({ aud: ` ${aud}` }), 'UNAUTHENTICATED');
  assert.equal(code({ aud: [aud] }), 'UNAUTHENTICATED'); // array aud
  assert.equal(code({ aud: [aud, aud] }), 'UNAUTHENTICATED');
  assert.equal(code({ aud: 5 }), 'UNAUTHENTICATED');
  assert.equal(code({ aud: null }), 'UNAUTHENTICATED');
  assert.equal(absent('aud').code, 'UNAUTHENTICATED');
});

test('each of the four envelope fields that matter changes the audience', () => {
  for (const o of [
    { issueId: '10002' },
    { contractRevision: 4 },
    { planFingerprint: FIX.otherFingerprint },
    { commitSha: FIX.otherSha },
    { resource_changes: [{ address: 'a.b', change: { actions: ['create'] } }] }
  ]) {
    assert.notEqual(expectedAudience(makeEnvelope(o)), aud, JSON.stringify(Object.keys(o)));
    assert.equal(code({ aud: expectedAudience(makeEnvelope(o)) }), 'UNAUTHENTICATED');
  }
});

test('a malformed expected audience never matches', () => {
  for (const bad of [undefined, null, '', 'por:v1:sha256:xyz', 5]) {
    assert.equal(
      checkProducerClaims({ claims: makeClaims(envelope), config, expectedAudience: bad, nowSeconds: NOW, commitSha: envelope.commitSha }).code,
      'UNAUTHENTICATED'
    );
  }
});

test('time rule: lifetime boundary 360 accepted, 361 rejected', () => {
  assert.equal(run({ exp: NOW + 360 }).ok, true); // exp - iat = 360
  assert.equal(code({ exp: NOW + 361 }), 'UNAUTHENTICATED');
  assert.equal(run({ iat: NOW - 10, exp: NOW + 350 }).ok, true); // 360
  assert.equal(code({ iat: NOW - 10, exp: NOW + 351 }), 'UNAUTHENTICATED'); // 361
});

test('time rule: observed lifetime 300 accepted; nbf 300 s before iat accepted', () => {
  assert.equal(run({ iat: NOW, exp: NOW + 300, nbf: NOW - 300 }).ok, true);
});

test('time rule: expiry boundary with 60 s skew', () => {
  // exp > now - 60. iat is moved back so the lifetime and age rules also hold.
  assert.equal(run({ iat: NOW - 359, exp: NOW - 59, nbf: NOW - 359 }).ok, true); // exp = now - 59
  assert.equal(code({ iat: NOW - 360, exp: NOW - 60, nbf: NOW - 360 }), 'UNAUTHENTICATED'); // exp = now - 60
  assert.equal(code({ iat: NOW - 400, exp: NOW - 100 }), 'UNAUTHENTICATED');
});

test('time rule: age boundary now - iat <= 300 + 60', () => {
  assert.equal(run({ iat: NOW - 360, exp: NOW - 59, nbf: NOW - 400 }).ok, true); // age 360 (exp - iat = 301)
  assert.equal(code({ iat: NOW - 361, exp: NOW - 1, nbf: NOW - 400 }), 'UNAUTHENTICATED'); // age 361
});

test('time rule: nbf and iat in the future, skew boundary 60', () => {
  assert.equal(run({ nbf: NOW + 60 }).ok, true);
  assert.equal(code({ nbf: NOW + 61 }), 'UNAUTHENTICATED');
  assert.equal(run({ iat: NOW + 60, exp: NOW + 400 }).ok, true);
  assert.equal(code({ iat: NOW + 61, exp: NOW + 400 }), 'UNAUTHENTICATED');
});

test('time rule: exp must exceed iat', () => {
  assert.equal(code({ exp: NOW }), 'UNAUTHENTICATED'); // exp == iat
  assert.equal(code({ exp: NOW - 1 }), 'UNAUTHENTICATED');
});

test('time claims must be integers and present', () => {
  for (const name of ['exp', 'nbf', 'iat']) {
    assert.equal(absent(name).code, 'UNAUTHENTICATED', name);
    for (const bad of ['1800000000', 1_800_000_000.5, null, NaN, Infinity, true, [], {}]) {
      assert.equal(code({ [name]: bad }), 'UNAUTHENTICATED', `${name}=${String(bad)}`);
    }
  }
  assert.equal(
    checkProducerClaims({ claims: makeClaims(envelope), config, expectedAudience: aud, nowSeconds: 'now', commitSha: envelope.commitSha }).code,
    'UNAUTHENTICATED'
  );
});

// ---- WRONG_PRODUCER: pins --------------------------------------------------
test('wrong repository_id, owner id or repository name is WRONG_PRODUCER', () => {
  assert.equal(code({ repository_id: '1' }), 'WRONG_PRODUCER');
  assert.equal(code({ repository_id: 1111111111 }), 'WRONG_PRODUCER'); // number, not string
  assert.equal(code({ repository_owner_id: '1' }), 'WRONG_PRODUCER');
  assert.equal(code({ repository: 'other-owner/example-repo' }), 'WRONG_PRODUCER');
  assert.equal(absent('repository_id').code, 'WRONG_PRODUCER');
  assert.equal(absent('repository_owner_id').code, 'WRONG_PRODUCER');
});

test('a renamed repository with the same numeric ids is accepted when the name is not pinned', () => {
  const noName = loadTrustedProducers(makeConfigJson([key], { repository: undefined }));
  const claims = makeClaims(envelope, { repository: 'renamed-owner/renamed-repo' });
  const r = checkProducerClaims({ claims, config: noName, expectedAudience: aud, nowSeconds: NOW, commitSha: envelope.commitSha });
  assert.equal(r.ok, true);
});

test('matching never uses sub', () => {
  assert.equal(run({ sub: 'repo:attacker/other:ref:refs/heads/main' }).ok, true);
  assert.equal(run({ sub: undefined }).ok, true);
});

test('wrong or missing workflow_ref is WRONG_PRODUCER', () => {
  assert.equal(code({ workflow_ref: 'example-owner/example-repo/.github/workflows/other.yml@refs/heads/main' }), 'WRONG_PRODUCER');
  assert.equal(code({ workflow_ref: FIX.workflowRef.replace('refs/heads/main', 'refs/heads/dev') }), 'WRONG_PRODUCER');
  assert.equal(code({ workflow_ref: ['x'] }), 'WRONG_PRODUCER');
  assert.equal(absent('workflow_ref').code, 'WRONG_PRODUCER');
});

test('job_workflow_ref is a required pin: wrong or absent fails closed', () => {
  assert.equal(code({ job_workflow_ref: 'example-owner/example-repo/.github/workflows/reusable.yml@refs/heads/main' }), 'WRONG_PRODUCER');
  assert.equal(code({ job_workflow_ref: '' }), 'WRONG_PRODUCER');
  assert.equal(absent('job_workflow_ref').code, 'WRONG_PRODUCER');
});

test('ref must be exactly refs/heads/main', () => {
  for (const ref of ['refs/heads/dev', 'refs/pull/7/merge', 'refs/tags/v1', 'refs/heads/main2', 'main', '']) {
    assert.equal(code({ ref }), 'WRONG_PRODUCER', ref);
  }
  assert.equal(absent('ref').code, 'WRONG_PRODUCER');
});

test('ref_protected must be exactly the STRING "true"', () => {
  assert.equal(run({ ref_protected: 'true' }).ok, true);
  for (const bad of [true, 'True', 'TRUE', 'false', 'False', false, '', ' true', 'true ', 1, 'yes', null]) {
    assert.equal(code({ ref_protected: bad }), 'WRONG_PRODUCER', JSON.stringify(bad));
  }
  assert.equal(absent('ref_protected').code, 'WRONG_PRODUCER');
});

test('only event push is accepted: untrusted PR and dispatch events are rejected', () => {
  assert.equal(run({ event_name: 'push' }).ok, true);
  for (const event_name of [
    'pull_request',
    'pull_request_target',
    'workflow_dispatch', // deferred until separately validated
    'workflow_run',
    'schedule',
    'issue_comment',
    'release',
    'Push',
    'push ',
    '',
    5
  ]) {
    assert.equal(code({ event_name }), 'WRONG_PRODUCER', String(event_name));
  }
  assert.equal(absent('event_name').code, 'WRONG_PRODUCER');
});

test('a pull_request token cannot be accepted even when every other claim is perfect', () => {
  const r = run({ event_name: 'pull_request', ref: 'refs/pull/7/merge', ref_protected: 'false' });
  assert.equal(r.ok, false);
  assert.equal(r.code, 'WRONG_PRODUCER');
});

test('a fork cannot be accepted: it has a different repository_id', () => {
  assert.equal(code({ repository_id: '9999999999', repository: 'fork-owner/example-repo' }), 'WRONG_PRODUCER');
});

test('runner must be github-hosted', () => {
  assert.equal(code({ runner_environment: 'self-hosted' }), 'WRONG_PRODUCER');
  assert.equal(code({ runner_environment: 'GitHub-Hosted' }), 'WRONG_PRODUCER');
  assert.equal(absent('runner_environment').code, 'WRONG_PRODUCER');
});

test('sha must equal the envelope commitSha', () => {
  assert.equal(code({ sha: FIX.otherSha }), 'WRONG_PRODUCER');
  assert.equal(code({ sha: FIX.sha.toUpperCase() }), 'WRONG_PRODUCER');
  assert.equal(code({ sha: 'a'.repeat(39) }), 'WRONG_PRODUCER');
  assert.equal(absent('sha').code, 'WRONG_PRODUCER');
  // envelope commitSha differs from the (consistent) token sha
  assert.equal(run({}, { commitSha: FIX.otherSha }).code, 'WRONG_PRODUCER');
  assert.equal(run({}, { commitSha: 'zzz' }).code, 'WRONG_PRODUCER');
  assert.equal(run({}, { commitSha: undefined }).code, 'WRONG_PRODUCER');
});

test('workflow_sha and job_workflow_sha are DISTINCT claims, each checked on its own', () => {
  // workflow_sha mismatch only
  assert.equal(code({ workflow_sha: FIX.otherSha }), 'WRONG_PRODUCER');
  // job_workflow_sha mismatch only
  assert.equal(code({ job_workflow_sha: FIX.otherSha }), 'WRONG_PRODUCER');
  // each absent on its own
  assert.equal(absent('workflow_sha').code, 'WRONG_PRODUCER');
  assert.equal(absent('job_workflow_sha').code, 'WRONG_PRODUCER');
  // having one correct never satisfies the other
  assert.equal(code({ workflow_sha: FIX.sha, job_workflow_sha: FIX.otherSha }), 'WRONG_PRODUCER');
  assert.equal(code({ workflow_sha: FIX.otherSha, job_workflow_sha: FIX.sha }), 'WRONG_PRODUCER');
  // non-string values
  assert.equal(code({ workflow_sha: 5 }), 'WRONG_PRODUCER');
  assert.equal(code({ job_workflow_sha: null }), 'WRONG_PRODUCER');
});

test('run identity shapes: run_id, run_attempt and jti', () => {
  for (const run_id of ['', '0', '01', 'abc', '1'.repeat(21), 5555555555, '5 5']) {
    assert.equal(code({ run_id }), 'WRONG_PRODUCER', String(run_id));
  }
  assert.equal(run({ run_id: '1'.repeat(20) }).ok, true);
  for (const run_attempt of ['', '0', '01', '12345', 1, 'a']) {
    assert.equal(code({ run_attempt }), 'WRONG_PRODUCER', String(run_attempt));
  }
  assert.equal(run({ run_attempt: '1234' }).ok, true);
  for (const jti of ['', 'a'.repeat(129), 'bad\njti', 'bad\u00e9', 5, null]) {
    assert.equal(code({ jti }), 'WRONG_PRODUCER', JSON.stringify(jti));
  }
  assert.equal(run({ jti: 'a'.repeat(128) }).ok, true);
  assert.equal(absent('run_id').code, 'WRONG_PRODUCER');
  assert.equal(absent('run_attempt').code, 'WRONG_PRODUCER');
  assert.equal(absent('jti').code, 'WRONG_PRODUCER');
});

test('precedence: a time failure wins over a pin failure (UNAUTHENTICATED before WRONG_PRODUCER)', () => {
  assert.equal(code({ exp: NOW - 1000, iat: NOW - 1300, repository_id: '1' }), 'UNAUTHENTICATED');
});

test('never throws on hostile input', () => {
  for (const claims of [null, undefined, 5, 'x', [], () => 1]) {
    const r = checkProducerClaims({ claims, config, expectedAudience: aud, nowSeconds: NOW, commitSha: envelope.commitSha });
    assert.equal(r.ok, false);
  }
  assert.equal(checkProducerClaims({}).ok, false);
  assert.equal(checkProducerClaims({ claims: makeClaims(envelope), config: null }).ok, false);
  assert.equal(checkProducerClaims().ok, false);
});

test('pins come only from config: a differently-pinned config changes the outcome', () => {
  const other = loadTrustedProducers(makeConfigJson([key], { repositoryId: '123456' }));
  const r = checkProducerClaims({
    claims: makeClaims(envelope),
    config: other,
    expectedAudience: aud,
    nowSeconds: NOW,
    commitSha: envelope.commitSha
  });
  assert.equal(r.code, 'WRONG_PRODUCER');
});

test('safeEqualStrings is constant-time style and type safe', () => {
  assert.equal(safeEqualStrings('abc', 'abc'), true);
  assert.equal(safeEqualStrings('abc', 'abd'), false);
  assert.equal(safeEqualStrings('abc', 'abcd'), false);
  assert.equal(safeEqualStrings('abc', 5), false);
  assert.equal(safeEqualStrings(undefined, undefined), false);
});

test('producerClaims.mjs has no network or Forge imports', async () => {
  const { readFileSync } = await import('node:fs');
  const src = readFileSync(new URL('../src/policy/producerClaims.mjs', import.meta.url), 'utf8');
  assert.doesNotMatch(src, /\bfetch\s*\(|node:https?|node:net|node:dns|@forge\//);
  // pins must not be hardcoded in the module
  assert.doesNotMatch(src, /1489095680|52810378|plan-of-record/);
});
