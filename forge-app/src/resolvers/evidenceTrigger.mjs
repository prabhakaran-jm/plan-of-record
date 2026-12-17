// Static web-trigger handler for authenticated plan evidence (M4.2, OFFLINE).
//
// NOT wired into src/index.js and NOT declared in manifest.yml. Nothing here is
// reachable from a deployed app. All collaborators are injected so the whole
// protocol is testable with a mocked store and locally generated synthetic RSA
// tokens.
//
// What a PASS means: an authenticated producer (the pinned workflow, proven by a
// GitHub OIDC signature) reported a reduced plan within the approved scope and
// with the fingerprint a human PROVISIONALLY approved. It does NOT mean OIDC
// independently verified the Terraform binary plan, and it never upgrades the
// approval: this handler only READS the contract and approval records.
//
// Fixed order (cheapest first, nothing touches storage before authentication):
//   1 method POST            2 body is a string <= 163,840 bytes
//   3 config                 4 envelope (strict, canonical)
//   5 Authorization header   6 JWT shape, header, pinned kid, RS256 signature
//   7 issuer, audience, time, producer pins
//   8 storage: run row, contract, approval, verdict, durable write, answer
//
// The ONLY responses are the nine declared output keys. The platform answers an
// undeclared key with HTTP 424.

import { loadTrustedProducers, keyForKid, ConfigError } from '../policy/jwks.mjs';
import { parseJwt, headerAllowed, verifyRs256 } from '../policy/jwt.mjs';
import { checkProducerClaims } from '../policy/producerClaims.mjs';
import { validateEnvelope, MAX_BODY_BYTES } from '../policy/evidenceEnvelope.mjs';
import { decide, EVIDENCE_CODES } from '../policy/evidenceVerdict.mjs';
import {
  evidenceKeys,
  LOG_OPERATIONS,
  LOG_OUTCOMES,
  MAX_VIOLATIONS,
  MAX_VIOLATION_CHARS,
  sanitizeError
} from '../storage/evidenceStore.mjs';

export const OUTPUT_KEYS = Object.freeze([
  'pass',
  'blocked',
  'reapproval-required',
  'unknown',
  'unauthenticated',
  'wrong-producer',
  'malformed',
  'replay-conflict',
  'unavailable'
]);

const VERDICT_OUTPUT = Object.freeze({
  PASS: 'pass',
  BLOCKED: 'blocked',
  REAPPROVAL_REQUIRED: 'reapproval-required',
  UNKNOWN: 'unknown'
});

// Decision codes that mean "nothing usable to compare against": answered, not stored.
const NOT_STORED_CODES = Object.freeze(['NO_APPROVAL', 'WRONG_REVISION', 'INTEGRITY']);

const out = (outputKey) => ({ outputKey });

const defaultLogger = (entry) => {
  console.warn(`por-evidence ${JSON.stringify(entry)}`);
};

/** Header lookup: case-insensitive; a string or ONE string in an array. */
function authorizationToken(headers) {
  if (typeof headers !== 'object' || headers === null || Array.isArray(headers)) return null;
  const matches = Object.keys(headers).filter((k) => k.toLowerCase() === 'authorization');
  if (matches.length !== 1) return null; // missing, or two keys differing only by case
  let value = headers[matches[0]];
  if (Array.isArray(value)) {
    if (value.length !== 1) return null; // empty or several values
    value = value[0];
  }
  if (typeof value !== 'string') return null;
  if (!value.startsWith('Bearer ')) return null;
  const token = value.slice(7);
  if (token.length === 0 || /\s/.test(token)) return null;
  return token;
}

/**
 * Handle one evidence submission.
 * @param {object} deps
 * @param {{method?: unknown, body?: unknown, headers?: unknown}} deps.request
 * @param {unknown} deps.configRaw  the POR_TRUSTED_PRODUCERS value (a JSON string)
 * @param {object} deps.contractStore  makeContractStore() (read side only is used)
 * @param {object} deps.evidenceStore  makeEvidenceStore()
 * @param {() => number} [deps.now]  milliseconds since the epoch
 * @param {(entry: object) => void} [deps.logger]
 * @returns {Promise<{outputKey: string}>}
 */
export async function evidenceTrigger({
  request,
  configRaw,
  contractStore,
  evidenceStore,
  now = Date.now,
  logger = defaultLogger
}) {
  // Fixed labels and allowlisted codes only. Nothing from the request, token,
  // claims, config, records or exceptions ever reaches a log entry.
  function log(op, outcome, code, err) {
    const entry = {
      op: LOG_OPERATIONS.includes(op) ? op : 'unknown',
      outcome: LOG_OUTCOMES.includes(outcome) ? outcome : 'unknown'
    };
    if (typeof code === 'string' && EVIDENCE_CODES.includes(code)) entry.code = code;
    if (err !== undefined) {
      const { status } = sanitizeError(err);
      if (status !== null) entry.status = status;
    }
    try {
      logger(entry);
    } catch {
      // Logging must never change behaviour.
    }
  }

  try {
    // 1. Method. The platform does not enforce this (it passed a GET in the spike).
    if (!request || request.method !== 'POST') {
      log('verifyEvidence', 'REJECTED', 'MALFORMED');
      return out('malformed');
    }

    // 2. Body size. The platform accepted 163,841 bytes in the spike, so the
    //    handler enforces the cap itself, before any parsing.
    const rawBody = request.body;
    if (typeof rawBody !== 'string' || Buffer.byteLength(rawBody, 'utf8') > MAX_BODY_BYTES) {
      log('verifyEvidence', 'REJECTED', 'MALFORMED');
      return out('malformed');
    }

    // 3. Configuration. Missing or invalid is a CONFIG_ERROR, never a verdict.
    let config;
    try {
      config = loadTrustedProducers(configRaw);
    } catch (err) {
      if (err instanceof ConfigError) {
        log('verifyEvidence', 'CONFIG_ERROR', 'CONFIG_ERROR');
        return out('unavailable');
      }
      throw err;
    }

    // 4. Envelope: strict allowlist, canonical bytes, digest.
    const envelopeResult = validateEnvelope(rawBody);
    if (!envelopeResult.ok) {
      log('verifyEvidence', 'REJECTED', 'MALFORMED');
      return out('malformed');
    }
    const envelope = envelopeResult.value;

    // 5. Authorization header (observed: lowercase key, one-element array).
    const token = authorizationToken(request.headers);
    if (token === null) {
      log('parseToken', 'REJECTED', 'UNAUTHENTICATED');
      return out('unauthenticated');
    }

    // 6. JWT: shape, header allowlist, pinned kid (never a live fetch), signature.
    const parsed = parseJwt(token);
    if (!parsed.ok || !headerAllowed(parsed.header)) {
      log('parseToken', 'REJECTED', 'UNAUTHENTICATED');
      return out('unauthenticated');
    }
    const nowSeconds = Math.floor(now() / 1000);
    const jwk = keyForKid(config, parsed.header.kid, nowSeconds);
    if (!jwk) {
      log('parseToken', 'KEY_NOT_PINNED', 'UNAUTHENTICATED');
      return out('unauthenticated');
    }
    if (!verifyRs256({ signingInput: parsed.signingInput, signature: parsed.signature, jwk })) {
      log('parseToken', 'REJECTED', 'UNAUTHENTICATED');
      return out('unauthenticated');
    }

    // 7. Issuer, audience (binds the signature to THIS envelope), time, pins.
    const claimResult = checkProducerClaims({
      claims: parsed.claims,
      config,
      expectedAudience: envelopeResult.audience,
      nowSeconds,
      commitSha: envelope.commitSha
    });
    if (!claimResult.ok) {
      log('checkClaims', 'REJECTED', claimResult.code);
      return out(claimResult.code === 'WRONG_PRODUCER' ? 'wrong-producer' : 'unauthenticated');
    }
    const run = claimResult.run;

    // ---- Authenticated. Storage is touched only from here on. ----------------
    const runKey = evidenceKeys.runKey(envelope.issueId, envelope.contractRevision, run.runId, run.runAttempt);
    const latestKey = evidenceKeys.latestKey(envelope.issueId, envelope.contractRevision);
    const evidenceId = evidenceKeys.evidenceId(envelope.issueId, envelope.contractRevision, run.runId, run.runAttempt);

    // Answer from a stored row: identical digest is an idempotent retry (no
    // write); a different digest for the same run attempt is a conflict.
    const answerFromStored = (stored) => {
      if (
        typeof stored !== 'object' || stored === null ||
        !Object.hasOwn(VERDICT_OUTPUT, stored.verdict) ||
        typeof stored.envelopeDigest !== 'string'
      ) {
        log('readEvidence', 'STORAGE_ERROR');
        return out('unavailable');
      }
      if (stored.envelopeDigest === envelopeResult.digest) {
        log('verifyEvidence', 'IDEMPOTENT', typeof stored.verdictCode === 'string' ? stored.verdictCode : undefined);
        return out(VERDICT_OUTPUT[stored.verdict]);
      }
      log('verifyEvidence', 'REPLAY_CONFLICT', 'REPLAY_CONFLICT');
      return out('replay-conflict');
    };

    // Fast path: this run attempt already has a row.
    let existing;
    try {
      existing = await evidenceStore.readEvidence(runKey);
    } catch {
      return out('unavailable');
    }
    if (existing) return answerFromStored(existing);

    // Read (never write) the approved contract and the separate approval record.
    let contractRead;
    try {
      contractRead = await contractStore.readContract(envelope.issueId);
    } catch {
      return out('unavailable');
    }
    let contract = null;
    let approval = null;
    if (contractRead && contractRead.found && !contractRead.legacy) {
      contract = contractRead.contract;
      // A legacy (unmigrated) draft is never approved: it stays `contract = null`.
      if (
        contract && contract.status === 'APPROVED' &&
        Number.isInteger(contract.revision) && contract.revision >= 1
      ) {
        try {
          approval = (await contractStore.readApproval(envelope.issueId, contract.revision)) ?? null;
        } catch {
          return out('unavailable');
        }
      }
    }

    // Verdict from the unchanged verifier, through the adapter in evidenceVerdict.
    const decision = decide({ contract, approval, envelope });

    if (NOT_STORED_CODES.includes(decision.code)) {
      // Nothing to bind the evidence to. Answered, never stored.
      log('verifyEvidence', 'REJECTED', decision.code);
      return out('unknown');
    }

    // Build the write-once record. Violations are capped; addresses are stored
    // (never logged). Approval provenance is COPIED for display, never changed.
    const receivedAt = new Date(now()).toISOString();
    const violations = decision.violations
      .slice(0, MAX_VIOLATIONS)
      .map((v) => String(v).slice(0, MAX_VIOLATION_CHARS));
    const record = {
      evidenceId,
      schemaVersion: 1,
      kind: 'RUN',
      issueId: envelope.issueId,
      contractRevision: envelope.contractRevision,
      planFingerprint: envelope.planFingerprint,
      approvalFingerprint: approval.planFingerprint,
      verdict: decision.verdict,
      verdictCode: decision.code,
      violations,
      evidenceAuthenticity: 'AUTHENTICATED_OIDC',
      approvalEvidenceLevel: approval.evidenceLevel, // 'PROVISIONAL' (checked by decide)
      approvalTrusted: approval.trusted, // false (checked by decide)
      repositoryId: run.repositoryId,
      repositoryOwnerId: run.repositoryOwnerId,
      workflowRef: run.workflowRef,
      jobWorkflowRef: run.jobWorkflowRef,
      workflowSha: run.workflowSha,
      commitSha: run.sha,
      runId: run.runId,
      runAttempt: run.runAttempt,
      tokenJti: run.jti,
      eventName: run.eventName,
      refName: run.refName,
      envelopeDigest: envelopeResult.digest,
      resourceChanges: envelope.resource_changes.map((r) => ({
        address: r.address,
        actions: [...r.change.actions]
      })),
      resourceCount: envelope.resource_changes.length,
      receivedAt
    };
    const latestPointer = {
      schemaVersion: 1,
      kind: 'LATEST',
      issueId: envelope.issueId,
      contractRevision: envelope.contractRevision,
      verdict: decision.verdict,
      verdictCode: decision.code,
      latestEvidenceId: evidenceId,
      envelopeDigest: envelopeResult.digest,
      evidenceAuthenticity: 'AUTHENTICATED_OIDC',
      receivedAt
    };

    // Durable write FIRST. A verdict is reported only after this succeeds.
    const written = await evidenceStore.recordEvidence({ runKey, record, latestKey, latestPointer });

    if (written.ok) {
      log('recordEvidence', 'ACCEPTED', decision.code);
      return out(VERDICT_OUTPUT[decision.verdict]);
    }

    if (written.code === 'EXISTS') {
      // Lost a race: another writer holds this run attempt. Answer from its row.
      let winner;
      try {
        winner = await evidenceStore.readEvidence(runKey);
      } catch {
        return out('unavailable');
      }
      if (!winner) {
        log('readEvidence', 'STORAGE_ERROR');
        return out('unavailable');
      }
      return answerFromStored(winner);
    }

    // MALFORMED (oversize or invalid record) or STORAGE_ERROR: never a verdict.
    log('recordEvidence', 'STORAGE_ERROR');
    return out('unavailable');
  } catch {
    // Any unexpected failure fails closed. The message is never logged.
    log('verifyEvidence', 'INTERNAL');
    return out('unavailable');
  }
}
