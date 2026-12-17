// Shared test fixtures for the M4 pure core.
//
// SYNTHETIC ONLY. Every key is generated locally per test run. No real GitHub
// token, no trigger URL, no credential and no real repository secret appears
// here. The claim NAMES and TYPES mirror the observed GitHub Actions token
// (M4.0 spike S1), the VALUES are invented.

import { generateKeyPairSync, createSign } from 'node:crypto';
import { canonicalize, envelopeDigest, expectedAudience } from '../src/policy/evidenceEnvelope.mjs';

export const NOW = 1_800_000_000; // fixed clock for deterministic tests

// Invented identifiers (not the production values).
export const FIX = Object.freeze({
  repositoryId: '1111111111',
  repositoryOwnerId: '2222222222',
  repository: 'example-owner/example-repo',
  workflowRef: 'example-owner/example-repo/.github/workflows/plan-evidence.yml@refs/heads/main',
  sha: 'a'.repeat(40),
  otherSha: 'b'.repeat(40),
  fingerprint: 'c'.repeat(64),
  otherFingerprint: 'd'.repeat(64),
  issueId: '10001',
  revision: 3
});

const b64u = (buf) => Buffer.from(buf).toString('base64url');

/** Generate a fresh RSA key pair and a minimal public JWK for it. */
export function makeKeyPair(bits = 2048, kid = 'test-kid-0001') {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: bits });
  const jwk = publicKey.export({ format: 'jwk' });
  return {
    privateKey,
    kid,
    jwk: { kty: 'RSA', kid, n: jwk.n, e: jwk.e }
  };
}

/** Sign header.payload with RS256 using the given private key. */
export function signRs256(privateKey, signingInput) {
  const signer = createSign('RSA-SHA256');
  signer.update(signingInput);
  return signer.sign(privateKey);
}

/**
 * Build a compact JWT. `header` and `claims` are objects; `sign` may be
 * overridden to build deliberately bad tokens.
 */
export function makeToken({ header, claims, privateKey, signature, rawPayload }) {
  const h = b64u(JSON.stringify(header));
  const p = rawPayload !== undefined ? b64u(rawPayload) : b64u(JSON.stringify(claims));
  const signingInput = `${h}.${p}`;
  const sig = signature !== undefined ? signature : signRs256(privateKey, signingInput);
  return `${signingInput}.${b64u(sig)}`;
}

/** The exact header shape observed from GitHub: alg, kid, typ, x5t. */
export function observedHeader(kid, overrides = {}) {
  return { alg: 'RS256', typ: 'JWT', kid, x5t: 'AbCdEf0123456789_-AbCdEf0123456789_-A', ...overrides };
}

/** A valid envelope object (values invented). */
export function makeEnvelope(overrides = {}) {
  return {
    schemaVersion: 1,
    issueId: FIX.issueId,
    contractRevision: FIX.revision,
    planFingerprint: FIX.fingerprint,
    terraformVersion: '1.9.8',
    formatVersion: '1.2',
    commitSha: FIX.sha,
    resource_changes: [
      { address: 'terraform_data.approved_change', change: { actions: ['update'] } }
    ],
    ...overrides
  };
}

/** Canonical body text of an envelope object. */
export const bodyOf = (envelope) => canonicalize(envelope);

/** A valid pinned configuration JSON string for the given keys. */
export function makeConfigJson(keys, overrides = {}) {
  const config = {
    schemaVersion: 1,
    pinnedAt: '2026-12-15',
    issuer: 'https://token.actions.githubusercontent.com',
    audiencePrefix: 'por:v1:',
    keySetVersion: 1,
    repositoryId: FIX.repositoryId,
    repositoryOwnerId: FIX.repositoryOwnerId,
    repository: FIX.repository,
    workflowRefs: [FIX.workflowRef],
    refs: ['refs/heads/main'],
    jobWorkflowRefs: [FIX.workflowRef],
    eventNames: ['push'],
    requireRefProtected: true,
    runnerEnvironment: 'github-hosted',
    clockSkewSeconds: 60,
    maxTokenAgeSeconds: 300,
    maxTokenLifetimeSeconds: 360,
    keys: keys.map((k) => ({ kty: 'RSA', kid: k.kid, n: k.jwk.n, e: k.jwk.e })),
    ...overrides
  };
  return JSON.stringify(config);
}

/**
 * Claims with the exact NAMES and TYPES observed in the M4.0 spike: exp, iat
 * and nbf are numbers; every other claim is a string, including ref_protected.
 */
export function makeClaims(envelope, overrides = {}) {
  return {
    actor: 'example-actor',
    actor_id: '3333333',
    aud: expectedAudience(envelope),
    base_ref: '',
    check_run_id: '4444444444',
    event_name: 'push',
    exp: NOW + 300,
    head_ref: '',
    iat: NOW,
    iss: 'https://token.actions.githubusercontent.com',
    job_workflow_ref: FIX.workflowRef,
    job_workflow_sha: envelope.commitSha,
    jti: 'synthetic-jti-0001',
    nbf: NOW - 300,
    ref: 'refs/heads/main',
    ref_protected: 'true',
    ref_type: 'branch',
    repository: FIX.repository,
    repository_id: FIX.repositoryId,
    repository_owner: 'example-owner',
    repository_owner_id: FIX.repositoryOwnerId,
    repository_visibility: 'private',
    run_attempt: '1',
    run_id: '5555555555',
    run_number: '7',
    runner_environment: 'github-hosted',
    sha: envelope.commitSha,
    sub: `repo:example-owner@${FIX.repositoryOwnerId}/example-repo@${FIX.repositoryId}:ref:refs/heads/main`,
    workflow: 'plan-evidence',
    workflow_ref: FIX.workflowRef,
    workflow_sha: envelope.commitSha,
    ...overrides
  };
}

/** Everything a test needs for one valid, signed request. */
export function makeValidRequest({ claimOverrides, headerOverrides, envelopeOverrides } = {}) {
  const key = makeKeyPair();
  const envelope = makeEnvelope(envelopeOverrides);
  const claims = makeClaims(envelope, claimOverrides);
  const token = makeToken({
    header: observedHeader(key.kid, headerOverrides),
    claims,
    privateKey: key.privateKey
  });
  return { key, envelope, claims, token, body: bodyOf(envelope), configJson: makeConfigJson([key]) };
}

/** A stored M3.3 approval record (PROVISIONAL, trusted:false). */
export function makeApproval(overrides = {}) {
  return {
    schemaVersion: 1,
    status: 'APPROVED',
    evidenceLevel: 'PROVISIONAL',
    trusted: false,
    issueId: FIX.issueId,
    contractRevision: FIX.revision,
    allowedAddresses: ['terraform_data.approved_change'],
    allowDestroy: false,
    planFingerprint: FIX.fingerprint,
    approverAccountId: 'acct-approver',
    authorAccountId: 'acct-author',
    approvedAt: '2026-12-15T00:00:00.000Z',
    approvalId: `${FIX.issueId}:${FIX.revision}`,
    ...overrides
  };
}

/** A stored M3.3 contract record in APPROVED state. */
export function makeContract(overrides = {}) {
  return {
    schemaVersion: 1,
    status: 'APPROVED',
    revision: FIX.revision,
    allowDestroy: false,
    allowedAddresses: ['terraform_data.approved_change'],
    authorAccountId: 'acct-author',
    ...overrides
  };
}

export { envelopeDigest, expectedAudience };
