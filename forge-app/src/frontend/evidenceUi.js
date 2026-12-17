// Pure rendering rules for the CI evidence section of the panel. Framework-free so
// they can be unit-tested without UI Kit. Every string comes from the shared
// constants in evidenceView.mjs. No verdict is decided on the client.

import { EVIDENCE_LABELS, RESIDUAL_TRUST_SENTENCE } from '../policy/evidenceView.mjs';

/**
 * Turn a loadPlanEvidence response into an ordered list of labelled lines.
 * Approval origin and evidence authenticity are always separate lines.
 *
 * @param {object | null | undefined} res resolver response
 * @returns {{kind: 'message' | 'field' | 'finding' | 'note', label?: string, text: string}[]}
 */
export function evidenceLines(res) {
  if (!res || typeof res !== 'object') {
    return [{ kind: 'message', text: EVIDENCE_LABELS.unavailable }];
  }
  if (res.ok !== true) {
    return [{ kind: 'message', text: res.code === 'FORBIDDEN' ? EVIDENCE_LABELS.forbidden : EVIDENCE_LABELS.unavailable }];
  }
  if (res.exists !== true) {
    return [{ kind: 'message', text: EVIDENCE_LABELS.none }];
  }

  const lines = [
    { kind: 'field', label: EVIDENCE_LABELS.verdict, text: String(res.verdict) },
    { kind: 'field', label: EVIDENCE_LABELS.approvalOrigin, text: EVIDENCE_LABELS.approvalOriginValue },
    { kind: 'field', label: EVIDENCE_LABELS.evidenceAuthenticity, text: String(res.evidenceAuthenticity) },
    { kind: 'field', label: EVIDENCE_LABELS.assurance, text: String(res.assuranceText ?? res.assurance) },
    { kind: 'field', label: EVIDENCE_LABELS.contractRevision, text: String(res.contractRevision) }
  ];
  if (res.commitSha) lines.push({ kind: 'field', label: EVIDENCE_LABELS.commit, text: res.commitSha });
  if (res.runId) lines.push({ kind: 'field', label: EVIDENCE_LABELS.runId, text: res.runId });
  if (res.runAttempt) lines.push({ kind: 'field', label: EVIDENCE_LABELS.runAttempt, text: res.runAttempt });
  if (res.receivedAt) lines.push({ kind: 'field', label: EVIDENCE_LABELS.receivedAt, text: res.receivedAt });

  const findings = Array.isArray(res.violations) ? res.violations : [];
  if (findings.length === 0) lines.push({ kind: 'note', text: EVIDENCE_LABELS.noFindings });
  else for (const f of findings) lines.push({ kind: 'finding', text: String(f) });

  lines.push({ kind: 'note', text: EVIDENCE_LABELS.scopeNote });
  lines.push({ kind: 'note', text: RESIDUAL_TRUST_SENTENCE });
  if (res.verdict === 'PASS') lines.push({ kind: 'note', text: EVIDENCE_LABELS.passMeaning });
  return lines;
}
