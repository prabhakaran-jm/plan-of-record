// Pure verdict decision for authenticated plan evidence (M4).
//
// Maps the stored M3.3 approval to the verifier's contract shape through ONE
// adapter, so verify.mjs and approve.mjs stay byte-identical. The approval is
// only ever READ here. Approval provenance is never changed: the approval stays
// PROVISIONAL / trusted:false, and evidence authenticity is a separate fact.
//
// No I/O, no logging. Never throws on bad input (fails closed to UNKNOWN).

import { verifyPlan } from './verify.mjs';
import { validateFingerprint } from './fingerprint.mjs';

export const EVIDENCE_CODES = Object.freeze([
  'MALFORMED',
  'UNAUTHENTICATED',
  'WRONG_PRODUCER',
  'CONFIG_ERROR',
  'NO_APPROVAL',
  'WRONG_REVISION',
  'INTEGRITY',
  'REPLAY_CONFLICT',
  'AMBIGUOUS_PLAN',
  'OUT_OF_SCOPE',
  'DESTRUCTIVE',
  'FINGERPRINT_CHANGED',
  'STORAGE_ERROR',
  'NONE'
]);

export const VERDICTS = Object.freeze(['PASS', 'BLOCKED', 'REAPPROVAL_REQUIRED', 'UNKNOWN']);

export const ASSURANCE = Object.freeze({
  AUTHENTICATED_PROVISIONAL: 'AUTHENTICATED_EVIDENCE_PROVISIONAL_APPROVAL',
  UNTRUSTED_PREVIEW: 'UNTRUSTED_PREVIEW',
  NONE: 'NONE'
});

const isPlain = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);
const isNonEmpty = (v) => typeof v === 'string' && v.trim().length > 0;

const unknown = (code, violations) =>
  Object.freeze({ verdict: 'UNKNOWN', violations: Object.freeze(violations), code });

/**
 * Adapter (the one place the field names differ): the approval stores
 * `planFingerprint`; the verifier expects `approvedPlanFingerprint`.
 * @param {object} approval stored approval record
 * @returns {{allowedAddresses: string[], allowDestroy: boolean, approvedPlanFingerprint: string}}
 */
export function contractFromApproval(approval) {
  return {
    allowedAddresses: approval.allowedAddresses,
    allowDestroy: approval.allowDestroy,
    approvedPlanFingerprint: approval.planFingerprint
  };
}

function approvalIntact(approval, envelope) {
  if (!isPlain(approval)) return false;
  if (approval.status !== 'APPROVED') return false;
  if (approval.evidenceLevel !== 'PROVISIONAL') return false;
  if (approval.trusted !== false) return false;
  if (approval.issueId !== envelope.issueId) return false;
  if (approval.approvalId !== `${envelope.issueId}:${envelope.contractRevision}`) return false;
  if (!validateFingerprint(approval.planFingerprint).ok) return false;
  if (typeof approval.allowDestroy !== 'boolean') return false;
  const addrs = approval.allowedAddresses;
  if (!Array.isArray(addrs) || addrs.length === 0) return false;
  if (!addrs.every(isNonEmpty) || new Set(addrs).size !== addrs.length) return false;
  return true;
}

/**
 * Decide the verdict for an authenticated, validated envelope.
 *
 * Order (design rows 8 to 16): no contract/approval, wrong revision, record
 * integrity, then the unchanged verifyPlan with its own precedence
 * (UNKNOWN > BLOCKED > REAPPROVAL_REQUIRED > PASS).
 *
 * @param {{contract: object|null|undefined, approval: object|null|undefined, envelope: object}} input
 * @returns {{verdict: string, violations: readonly string[], code: string}}
 */
export function decide({ contract, approval, envelope }) {
  try {
    if (!isPlain(envelope)) return unknown('INTEGRITY', ['Invalid envelope']);

    // Rows 8 and 9: nothing approved to compare against.
    if (!isPlain(contract)) return unknown('NO_APPROVAL', ['No approved contract']);
    if (contract.status !== 'APPROVED' || !isPlain(approval)) {
      return unknown('NO_APPROVAL', ['No approved contract']);
    }

    // Row 10: the evidence must be for exactly the approved revision.
    if (
      contract.revision !== envelope.contractRevision ||
      approval.contractRevision !== envelope.contractRevision
    ) {
      return unknown('WRONG_REVISION', ['Evidence is for a different contract revision']);
    }

    // Row 11: the stored records must be internally consistent and PROVISIONAL.
    if (contract.issueId !== undefined && contract.issueId !== envelope.issueId) {
      return unknown('INTEGRITY', ['Stored records are inconsistent']);
    }
    if (!approvalIntact(approval, envelope)) {
      return unknown('INTEGRITY', ['Stored records are inconsistent']);
    }

    // Rows 13 to 16: the unchanged verifier.
    const result = verifyPlan(contractFromApproval(approval), {
      planFingerprint: envelope.planFingerprint,
      resource_changes: envelope.resource_changes
    });

    switch (result.verdict) {
      case 'PASS':
        return Object.freeze({ verdict: 'PASS', violations: Object.freeze([]), code: 'NONE' });
      case 'REAPPROVAL_REQUIRED':
        return Object.freeze({
          verdict: 'REAPPROVAL_REQUIRED',
          violations: Object.freeze([...result.violations]),
          code: 'FINGERPRINT_CHANGED'
        });
      case 'BLOCKED': {
        const outOfScope = result.violations.some((v) => v.startsWith('Outside approved scope'));
        return Object.freeze({
          verdict: 'BLOCKED',
          violations: Object.freeze([...result.violations]),
          code: outOfScope ? 'OUT_OF_SCOPE' : 'DESTRUCTIVE'
        });
      }
      default:
        // UNKNOWN from the verifier (for example a `forget` action) or anything unexpected.
        return unknown('AMBIGUOUS_PLAN', [...(result.violations || ['Plan could not be classified'])]);
    }
  } catch {
    return unknown('INTEGRITY', ['Verdict could not be computed']);
  }
}

/**
 * Derive the assurance label at read time. Never stored. Never says "trusted".
 * @param {{evidenceAuthenticity: unknown, approval: unknown}} input
 * @returns {string}
 */
export function deriveAssurance({ evidenceAuthenticity, approval }) {
  if (evidenceAuthenticity === 'UNAUTHENTICATED') return ASSURANCE.UNTRUSTED_PREVIEW;
  if (
    evidenceAuthenticity === 'AUTHENTICATED_OIDC' &&
    isPlain(approval) &&
    approval.evidenceLevel === 'PROVISIONAL' &&
    approval.trusted === false
  ) {
    return ASSURANCE.AUTHENTICATED_PROVISIONAL;
  }
  return ASSURANCE.NONE;
}
