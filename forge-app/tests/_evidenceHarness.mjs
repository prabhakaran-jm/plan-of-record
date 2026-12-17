// Test harness for the M4.2 handler tests. SYNTHETIC ONLY: locally generated RSA
// keys, invented ids, in-memory mock storage. No real token, URL or credential.

import { Filter, FilterConditions } from '@forge/kvs';
import { makeKvsMock } from './_kvsMock.mjs';
import { makeContractStore } from '../src/storage/contractStore.mjs';
import { makeEvidenceStore, EVIDENCE_ENTITY, evidenceKeys } from '../src/storage/evidenceStore.mjs';
import { evidenceTrigger } from '../src/resolvers/evidenceTrigger.mjs';
import {
  NOW,
  FIX,
  makeKeyPair,
  makeToken,
  observedHeader,
  makeEnvelope,
  makeClaims,
  makeConfigJson,
  makeApproval,
  makeContract,
  bodyOf
} from './_evidenceFixtures.mjs';

export { NOW, FIX, makeEnvelope, makeClaims, makeApproval, makeContract, bodyOf, EVIDENCE_ENTITY, evidenceKeys };

export const RESOURCE = 'terraform_data.approved_change';

// Synthetic RSA keys, generated locally once per test process (never persisted).
const keyCache = new Map();
function cachedKey(kid) {
  if (!keyCache.has(kid)) keyCache.set(kid, makeKeyPair(2048, kid));
  return keyCache.get(kid);
}

/** Seed an APPROVED contract and its separate approval record. */
export function approvedSeed({ contract, approval } = {}) {
  const c = contract === undefined ? makeContract() : contract;
  const a = approval === undefined ? makeApproval() : approval;
  const entities = {};
  if (c) entities['change-contract'] = { [`change-contract:${FIX.issueId}`]: c };
  if (a) entities.approval = { [`por:approval:v1:${FIX.issueId}:${FIX.revision}`]: a };
  return { entities };
}

/**
 * One world: a mock store, both real stores wired to it, one signing key, and a
 * helper that builds a request for a given envelope.
 */
export function makeWorld({ seed = approvedSeed(), keyCount = 1, config } = {}) {
  const kvs = makeKvsMock(seed);
  const logs = [];
  const logger = (e) => logs.push(e);
  const contractStore = makeContractStore({ kvs, Filter, FilterConditions, logger: () => {} });
  const evidenceStore = makeEvidenceStore({ kvs, Filter, FilterConditions, logger });
  // Key generation is the slow part; reuse locally generated keys per process.
  const keys = Array.from({ length: keyCount }, (_, i) => cachedKey(`kid-${i + 1}`));
  const key = keys[0];
  const configRaw = config === undefined ? makeConfigJson(keys) : config;

  function request({ envelopeOverrides, claimOverrides, headerOverrides, signWith = key, body, headers, method = 'POST' } = {}) {
    const envelope = makeEnvelope({ resource_changes: [{ address: RESOURCE, change: { actions: ['update'] } }], ...envelopeOverrides });
    const claims = makeClaims(envelope, claimOverrides);
    const token = makeToken({
      header: observedHeader(signWith.kid, headerOverrides),
      claims,
      privateKey: signWith.privateKey
    });
    return {
      envelope,
      claims,
      token,
      req: {
        method,
        body: body !== undefined ? body : bodyOf(envelope),
        // the OBSERVED platform shape: lowercase key, a one-element array
        headers: headers !== undefined ? headers : { authorization: [`Bearer ${token}`], host: 'example.invalid' }
      }
    };
  }

  async function submit(opts = {}, extra = {}) {
    const built = request(opts);
    const out = await evidenceTrigger({
      request: built.req,
      configRaw,
      contractStore,
      evidenceStore,
      now: () => NOW * 1000,
      logger,
      ...extra
    });
    return { ...built, out };
  }

  return { kvs, logs, contractStore, evidenceStore, keys, key, configRaw, request, submit };
}
