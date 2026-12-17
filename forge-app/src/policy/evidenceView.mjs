// Read-side view of stored plan evidence (M4, task 12.1). Pure: no I/O, no logging.
//
// All trust wording lives here as constants so the resolver, the panel and the
// tests share one source. Rules (design "Trust rules and residual trust"):
//  - approval origin (PROVISIONAL, trusted:false) and evidence authenticity
//    (AUTHENTICATED_OIDC) are SEPARATE fields, never merged;
//  - the words "trusted" and "verified" are never applied to the approval;
//  - nothing here claims the binary Terraform plan was checked.
//
// The view is built only from fields the store wrote. It never decides a verdict.

import { VERDICTS, deriveAssurance, ASSURANCE } from './evidenceVerdict.mjs';

export const RESIDUAL_TRUST_SENTENCE =
  'Evidence produced by the pinned workflow, not independently verified from the binary plan.';

export const EVIDENCE_LABELS = Object.freeze({
  heading: 'CI plan evidence',
  verdict: 'Verdict',
  approvalOrigin: 'Approval origin',
  approvalOriginValue: 'PROVISIONAL (a human claim about a plan fingerprint)',
  evidenceAuthenticity: 'Evidence authenticity',
  assurance: 'Assurance',
  contractRevision: 'Contract revision',
  commit: 'Commit',
  runId: 'Run id',
  runAttempt: 'Run attempt',
  receivedAt: 'Received',
  findings: 'Findings',
  noFindings: 'No findings reported.',
  none: 'No CI evidence has been received for this issue revision yet.',
  unavailable: 'Evidence could not be loaded.',
  forbidden: 'You do not have permission to view this issue.',
  scopeNote:
    'The pinned CI workflow reports the plan digest and a reduced summary of resource changes. ' +
    'Forge does not independently verify the binary Terraform plan.',
  passMeaning:
    'A PASS means the pinned workflow reported a plan within the approved scope whose fingerprint ' +
    'equals the one a human provisionally approved. It does not mean the plan is safe.'
});

const ASSURANCE_TEXT = Object.freeze({
  [ASSURANCE.AUTHENTICATED_PROVISIONAL]:
    'Authenticated CI evidence against a provisional approval',
  [ASSURANCE.UNTRUSTED_PREVIEW]: 'Untrusted preview',
  [ASSURANCE.NONE]: 'None'
});

const isPlain = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);
const nonEmpty = (v) => typeof v === 'string' && v.trim().length > 0;

/**
 * The resolver result when nothing has been stored for the issue revision.
 * @returns {{ok:true, exists:false, label:string}}
 */
export function emptyEvidenceView() {
  return Object.freeze({ ok: true, exists: false, label: EVIDENCE_LABELS.none });
}

/**
 * Build the panel view from the stored LATEST pointer and its run row.
 *
 * The run row is the authority. Anything missing or inconsistent fails closed to
 * `null`, which the resolver reports as unavailable (never as a verdict).
 *
 * @param {{pointer: unknown, run: unknown}} input
 * @returns {object | null}
 */
export function buildEvidenceView({ pointer, run }) {
  if (!isPlain(pointer) || !isPlain(run)) return null;
  if (pointer.kind !== 'LATEST' || run.kind !== 'RUN') return null;
  if (!VERDICTS.includes(run.verdict)) return null;
  if (pointer.latestEvidenceId !== run.evidenceId) return null;
  if (pointer.verdict !== run.verdict) return null;
  if (run.evidenceAuthenticity !== 'AUTHENTICATED_OIDC') return null;
  if (run.approvalEvidenceLevel !== 'PROVISIONAL' || run.approvalTrusted !== false) return null;
  if (!Number.isInteger(run.contractRevision)) return null;

  const approvalOrigin = Object.freeze({ evidenceLevel: 'PROVISIONAL', trusted: false });
  const assurance = deriveAssurance({
    evidenceAuthenticity: run.evidenceAuthenticity,
    approval: approvalOrigin
  });
  const violations = Array.isArray(run.violations)
    ? run.violations.filter((v) => typeof v === 'string').slice(0, 25)
    : [];

  return Object.freeze({
    ok: true,
    exists: true,
    verdict: run.verdict,
    violations: Object.freeze(violations),
    approvalOrigin,
    evidenceAuthenticity: 'AUTHENTICATED_OIDC',
    assurance,
    assuranceText: ASSURANCE_TEXT[assurance],
    contractRevision: run.contractRevision,
    commitSha: nonEmpty(run.commitSha) ? run.commitSha : null,
    runId: nonEmpty(run.runId) ? run.runId : null,
    runAttempt: nonEmpty(run.runAttempt) ? run.runAttempt : null,
    receivedAt: nonEmpty(run.receivedAt) ? run.receivedAt : null,
    residualTrust: RESIDUAL_TRUST_SENTENCE
  });
}
