// Pure producer-claim checks for a GitHub Actions OIDC token (M4).
//
// Order is fixed and cheap-first. Time and issuer/audience failures are
// UNAUTHENTICATED. A validly signed token from the wrong producer is
// WRONG_PRODUCER. Every value being compared comes from the validated config
// (jwks.mjs), never from this file. No logging, no I/O, never throws.
//
// Observed claim shapes (M4.0 spike S1): exp/iat/nbf are numbers; every other
// claim is a string, including repository_id, run_id, run_attempt and
// ref_protected (the STRING "true" or "false", never a boolean).

import { timingSafeEqual } from 'node:crypto';

const RUN_ID = /^[1-9][0-9]{0,19}$/;
const RUN_ATTEMPT = /^[1-9][0-9]{0,3}$/;
const JTI = /^[\x20-\x7e]{1,128}$/;
const SHA40 = /^[0-9a-f]{40}$/;
const AUDIENCE = /^por:v1:sha256:[0-9a-f]{64}$/;

const isInt = (v) => typeof v === 'number' && Number.isInteger(v);

const unauthenticated = Object.freeze({ ok: false, code: 'UNAUTHENTICATED' });
const wrongProducer = Object.freeze({ ok: false, code: 'WRONG_PRODUCER' });

/** Constant-time equality for two strings of any length. */
export function safeEqualStrings(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const x = Buffer.from(a, 'utf8');
  const y = Buffer.from(b, 'utf8');
  if (x.length !== y.length) return false;
  return timingSafeEqual(x, y);
}

/**
 * Check time, issuer and audience claims. UNAUTHENTICATED on any failure.
 * With S = clockSkewSeconds: exp > now - S, exp > iat, exp - iat <= maxLifetime,
 * nbf <= now + S, iat <= now + S, now - iat <= maxAge + S.
 */
function checkTokenClaims({ claims, config, expectedAudience, nowSeconds }) {
  if (claims.iss !== config.issuer) return false;
  // aud must be a single string equal to the expected 78-character audience.
  if (typeof claims.aud !== 'string' || !AUDIENCE.test(claims.aud)) return false;
  if (typeof expectedAudience !== 'string' || !AUDIENCE.test(expectedAudience)) return false;
  if (!safeEqualStrings(claims.aud, expectedAudience)) return false;

  const { exp, nbf, iat } = claims;
  if (!isInt(exp) || !isInt(nbf) || !isInt(iat) || !isInt(nowSeconds)) return false;
  const skew = config.clockSkewSeconds;
  if (!(exp > nowSeconds - skew)) return false;
  if (!(exp > iat)) return false;
  if (!(exp - iat <= config.maxTokenLifetimeSeconds)) return false;
  if (!(nbf <= nowSeconds + skew)) return false;
  if (!(iat <= nowSeconds + skew)) return false;
  if (!(nowSeconds - iat <= config.maxTokenAgeSeconds + skew)) return false;
  return true;
}

/**
 * Check a verified token against the pinned producer.
 * @param {{claims: object, config: object, expectedAudience: string,
 *          nowSeconds: number, commitSha: string}} input
 *   commitSha is the envelope `commitSha`; the token `sha` must equal it.
 * @returns {{ok:true, run:{runId:string, runAttempt:string, jti:string, sha:string,
 *            workflowSha:string, jobWorkflowRef:string, workflowRef:string,
 *            repositoryId:string, repositoryOwnerId:string, eventName:string,
 *            refName:string}}
 *          | {ok:false, code:'UNAUTHENTICATED'|'WRONG_PRODUCER'}}
 */
export function checkProducerClaims(input) {
  try {
    // Destructure inside the try: a missing or hostile argument must fail closed,
    // never throw.
    const { claims, config, expectedAudience, nowSeconds, commitSha } = input;
    if (typeof claims !== 'object' || claims === null || Array.isArray(claims)) {
      return unauthenticated;
    }
    if (typeof config !== 'object' || config === null) return unauthenticated;
    if (!checkTokenClaims({ claims, config, expectedAudience, nowSeconds })) {
      return unauthenticated;
    }

    // Identity pins. Exact string equality; never on `sub`, never on names alone.
    if (claims.repository_id !== config.repositoryId) return wrongProducer;
    if (claims.repository_owner_id !== config.repositoryOwnerId) return wrongProducer;
    if (config.repository !== undefined && claims.repository !== config.repository) {
      return wrongProducer;
    }
    if (typeof claims.workflow_ref !== 'string' || !config.workflowRefs.includes(claims.workflow_ref)) {
      return wrongProducer;
    }
    if (
      typeof claims.job_workflow_ref !== 'string' ||
      !config.jobWorkflowRefs.includes(claims.job_workflow_ref)
    ) {
      return wrongProducer;
    }
    if (typeof claims.ref !== 'string' || !config.refs.includes(claims.ref)) return wrongProducer;
    // Initial production policy: exactly `push`. This also rejects
    // workflow_dispatch (deferred), pull_request and pull_request_target.
    if (typeof claims.event_name !== 'string' || !config.eventNames.includes(claims.event_name)) {
      return wrongProducer;
    }
    // ref_protected is a STRING. Production requires exactly "true".
    // Boolean true, "True", "TRUE", "false" and an absent claim are all rejected.
    if (config.requireRefProtected === true && claims.ref_protected !== 'true') {
      return wrongProducer;
    }
    if (claims.runner_environment !== config.runnerEnvironment) return wrongProducer;

    // Commit binding. `sha` must equal the envelope commitSha. workflow_sha and
    // job_workflow_sha are DISTINCT claims, each compared with `sha` on its own;
    // a mismatch or an absent claim fails closed.
    if (typeof commitSha !== 'string' || !SHA40.test(commitSha)) return wrongProducer;
    if (typeof claims.sha !== 'string' || !SHA40.test(claims.sha) || claims.sha !== commitSha) {
      return wrongProducer;
    }
    if (typeof claims.workflow_sha !== 'string' || claims.workflow_sha !== claims.sha) {
      return wrongProducer;
    }
    if (typeof claims.job_workflow_sha !== 'string' || claims.job_workflow_sha !== claims.sha) {
      return wrongProducer;
    }

    // Run identity (forms the run key; digits only so keys stay well-formed).
    if (typeof claims.run_id !== 'string' || !RUN_ID.test(claims.run_id)) return wrongProducer;
    if (typeof claims.run_attempt !== 'string' || !RUN_ATTEMPT.test(claims.run_attempt)) {
      return wrongProducer;
    }
    if (typeof claims.jti !== 'string' || !JTI.test(claims.jti)) return wrongProducer;

    return {
      ok: true,
      run: Object.freeze({
        runId: claims.run_id,
        runAttempt: claims.run_attempt,
        jti: claims.jti,
        sha: claims.sha,
        workflowSha: claims.workflow_sha,
        jobWorkflowRef: claims.job_workflow_ref,
        workflowRef: claims.workflow_ref,
        repositoryId: claims.repository_id,
        repositoryOwnerId: claims.repository_owner_id,
        eventName: claims.event_name,
        refName: claims.ref
      })
    };
  } catch {
    return unauthenticated;
  }
}
