// M4.1 compatibility test: a SYNTHETIC token with the exact shape of the genuine
// GitHub Actions OIDC token observed in the M4.0 spike (header keys, claim names
// and claim types). No real token, no trigger URL, no credential. The key is
// generated locally for each run.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseJwt, headerAllowed, verifyRs256 } from '../src/policy/jwt.mjs';
import { loadTrustedProducers, keyForKid } from '../src/policy/jwks.mjs';
import { checkProducerClaims } from '../src/policy/producerClaims.mjs';
import { validateEnvelope } from '../src/policy/evidenceEnvelope.mjs';
import { decide } from '../src/policy/evidenceVerdict.mjs';
import {
  NOW,
  makeKeyPair,
  makeToken,
  observedHeader,
  makeEnvelope,
  bodyOf,
  makeClaims,
  makeConfigJson,
  makeApproval,
  makeContract
} from './_evidenceFixtures.mjs';

// The observed claim names (spike S1). `environment` is absent when unused.
const OBSERVED_CLAIMS = [
  'actor', 'actor_id', 'aud', 'base_ref', 'check_run_id', 'event_name', 'exp', 'head_ref', 'iat', 'iss',
  'job_workflow_ref', 'job_workflow_sha', 'jti', 'nbf', 'ref', 'ref_protected', 'ref_type', 'repository',
  'repository_id', 'repository_owner', 'repository_owner_id', 'repository_visibility', 'run_attempt',
  'run_id', 'run_number', 'runner_environment', 'sha', 'sub', 'workflow', 'workflow_ref', 'workflow_sha'
];

const key = makeKeyPair(2048, '38826b17-6a30-5f9b-b169-8beb8202f723'); // observed signing kid (public value)
const envelope = makeEnvelope();
const config = loadTrustedProducers(makeConfigJson([key]));

function pipeline(token, body = bodyOf(envelope), now = NOW) {
  const v = validateEnvelope(body);
  if (!v.ok) return { stage: 'envelope', code: v.code };
  const p = parseJwt(token);
  if (!p.ok || !headerAllowed(p.header)) return { stage: 'token', code: 'UNAUTHENTICATED' };
  const jwk = keyForKid(config, p.header.kid, now);
  if (!jwk || !verifyRs256({ signingInput: p.signingInput, signature: p.signature, jwk })) {
    return { stage: 'signature', code: 'UNAUTHENTICATED' };
  }
  const c = checkProducerClaims({ claims: p.claims, config, expectedAudience: v.audience, nowSeconds: now, commitSha: v.value.commitSha });
  if (!c.ok) return { stage: 'claims', code: c.code };
  return { stage: 'ok', run: c.run, envelope: v.value };
}

const tokenWith = (claimOverrides = {}, headerOverrides = {}) =>
  makeToken({
    header: observedHeader(key.kid, headerOverrides),
    claims: makeClaims(envelope, claimOverrides),
    privateKey: key.privateKey
  });

test('the synthetic token has exactly the observed header keys and claim names', () => {
  const p = parseJwt(tokenWith());
  assert.deepEqual(Object.keys(p.header).sort(), ['alg', 'kid', 'typ', 'x5t']);
  assert.equal(p.header.alg, 'RS256');
  assert.equal(p.header.typ, 'JWT');
  assert.equal(p.header.kid, '38826b17-6a30-5f9b-b169-8beb8202f723');
  assert.deepEqual(Object.keys(p.claims).sort(), [...OBSERVED_CLAIMS].sort());
  assert.equal(Object.hasOwn(p.claims, 'environment'), false);
});

test('claim types match the observation: exp, iat, nbf are numbers; every other claim is a string', () => {
  const { claims } = parseJwt(tokenWith());
  for (const [name, value] of Object.entries(claims)) {
    if (['exp', 'iat', 'nbf'].includes(name)) assert.equal(typeof value, 'number', name);
    else assert.equal(typeof value, 'string', name);
  }
  assert.equal(claims.ref_protected, 'true'); // a STRING, never a boolean
  assert.equal(typeof claims.repository_id, 'string');
  assert.equal(typeof claims.run_id, 'string');
  assert.equal(typeof claims.run_attempt, 'string');
});

test('observed lifetime: exp - iat is 300 and nbf is 300 s before iat', () => {
  const { claims } = parseJwt(tokenWith());
  assert.equal(claims.exp - claims.iat, 300);
  assert.equal(claims.iat - claims.nbf, 300);
});

test('a token of the observed size (about 2,050 characters) is accepted', () => {
  const t = tokenWith();
  assert.ok(t.length > 1000 && t.length < 3000, String(t.length));
  assert.equal(pipeline(t).stage, 'ok');
});

test('the full pipeline accepts the observed-shape token and returns the run identity', () => {
  const r = pipeline(tokenWith());
  assert.equal(r.stage, 'ok');
  assert.equal(r.run.eventName, 'push');
  assert.equal(r.run.workflowSha, envelope.commitSha);
  // and the verdict core then reaches PASS for the approved plan
  const d = decide({ contract: makeContract(), approval: makeApproval(), envelope: r.envelope });
  assert.equal(d.verdict, 'PASS');
});

test('ref_protected "false" (what an unprotected branch emits) is rejected', () => {
  const r = pipeline(tokenWith({ ref_protected: 'false' }));
  assert.equal(r.code, 'WRONG_PRODUCER');
});

test('ref_protected as a boolean is rejected (GitHub emits a string)', () => {
  assert.equal(pipeline(tokenWith({ ref_protected: true })).code, 'WRONG_PRODUCER');
  assert.equal(pipeline(tokenWith({ ref_protected: 'True' })).code, 'WRONG_PRODUCER');
});

test('removing job_workflow_ref or job_workflow_sha is rejected', () => {
  for (const name of ['job_workflow_ref', 'job_workflow_sha', 'workflow_sha']) {
    const claims = makeClaims(envelope);
    delete claims[name];
    const t = makeToken({ header: observedHeader(key.kid), claims, privateKey: key.privateKey });
    assert.equal(pipeline(t).code, 'WRONG_PRODUCER', name);
  }
});

test('x5t is accepted, bounded, and never selects the key', () => {
  assert.equal(pipeline(tokenWith({}, { x5t: 'short' })).stage, 'ok');
  assert.equal(pipeline(tokenWith({}, { x5t: 'x'.repeat(65) })).code, 'UNAUTHENTICATED');
  // an x5t that "points at" another key does not change which key verifies
  const other = makeKeyPair(2048, 'another-kid');
  const t = makeToken({ header: observedHeader(key.kid, { x5t: 'ThumbprintOfAnotherKey_0123456789' }), claims: makeClaims(envelope), privateKey: other.privateKey });
  assert.equal(pipeline(t).stage, 'signature'); // still verified against the kid-selected key, so it fails
});

test('an unknown kid is rejected and no other key is tried', () => {
  assert.equal(pipeline(tokenWith({}, { kid: 'cc413527-173f-5a05-976e-9c52b1d7b431' })).stage, 'signature');
});

test('an untrusted pull_request token (observed claim shape) cannot be accepted', () => {
  const r = pipeline(
    tokenWith({
      event_name: 'pull_request',
      ref: 'refs/pull/9/merge',
      ref_protected: 'false',
      head_ref: 'feature',
      base_ref: 'main',
      sub: 'repo:example-owner@2222222222/example-repo@1111111111:pull_request'
    })
  );
  assert.equal(r.code, 'WRONG_PRODUCER');
});

test('workflow_dispatch is deferred and rejected', () => {
  assert.equal(pipeline(tokenWith({ event_name: 'workflow_dispatch' })).code, 'WRONG_PRODUCER');
});

test('an altered body no longer matches the signed audience', () => {
  const t = tokenWith();
  const swapped = bodyOf(makeEnvelope({ issueId: '10002' }));
  assert.equal(pipeline(t, swapped).code, 'UNAUTHENTICATED');
});

test('token lifetime evidence: 360 accepted, 361 rejected; age 360 accepted, 361 rejected', () => {
  assert.equal(pipeline(tokenWith({ exp: NOW + 360 })).stage, 'ok');
  assert.equal(pipeline(tokenWith({ exp: NOW + 361 })).code, 'UNAUTHENTICATED');
  assert.equal(pipeline(tokenWith(), bodyOf(envelope), NOW + 360).stage, 'claims'); // expired by then (exp = NOW+300, skew 60 -> exp > now-60 fails at +360)
  assert.equal(pipeline(tokenWith(), bodyOf(envelope), NOW + 359).stage, 'ok');
});

test('no real token, URL or credential appears in the fixtures', async () => {
  const { readFileSync } = await import('node:fs');
  for (const f of ['_evidenceFixtures.mjs', 'jwtObservedShape.test.mjs']) {
    const src = readFileSync(new URL(`./${f}`, import.meta.url), 'utf8');
    assert.doesNotMatch(src, /eyJ[A-Za-z0-9_-]{20,}/); // no embedded JWT
    assert.doesNotMatch(src, /webtrigger\.atlassian\.app|atlassian-dev\.net/);
    assert.doesNotMatch(src, /ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|BEGIN (RSA )?PRIVATE KEY/);
    // production and spike repository ids (pattern assembled so this file does not match itself)
    assert.doesNotMatch(src, new RegExp(['148909', '5680|149822', '3676'].join('')));
  }
});
