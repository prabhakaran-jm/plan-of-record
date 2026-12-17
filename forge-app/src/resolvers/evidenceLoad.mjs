// loadPlanEvidence handler (M4, task 12.2). Dependency-injected, framework-free.
//
// READ ONLY. It never writes any entity. The issue identity comes only from the
// trusted resolver context, and the acting user must pass assertCanViewIssue with
// a strict `=== true` (fail closed). The verdict is read from storage and shown;
// nothing is decided here.

import { canonicalKey } from '../policy/contract.mjs';
import { evidenceKeys } from '../storage/evidenceStore.mjs';
import { buildEvidenceView, emptyEvidenceView } from '../policy/evidenceView.mjs';

const fail = (code, error) => Object.freeze({ ok: false, code, error });

function issueIdFromContext(context) {
  const id = context?.extension?.issue?.id;
  if (typeof id === 'number' && Number.isInteger(id)) return String(id);
  if (typeof id === 'string') return id;
  return null;
}

/**
 * @param {object} deps
 * @param {{extension?: {issue?: {id?: unknown}}}} deps.context trusted Forge context
 * @param {{assertCanViewIssue: (id: string) => Promise<boolean>}} deps.access
 * @param {{readLatest: Function, readEvidence: Function}} deps.evidenceStore
 * @param {{readContract: Function}} deps.contractStore used only to learn the current revision
 */
export async function loadPlanEvidence({ context, access, evidenceStore, contractStore }) {
  const issueId = issueIdFromContext(context);
  try {
    canonicalKey(issueId);
  } catch {
    return fail('INVALID_IDENTITY', 'Invalid issue identity');
  }

  // STRICT true gate, before any storage read.
  if ((await access.assertCanViewIssue(issueId)) !== true) {
    return fail('FORBIDDEN', 'Not permitted to view this issue');
  }

  try {
    const read = await contractStore.readContract(issueId);
    // Evidence is bound to a revision. With no current contract there is nothing to show.
    if (!read || !read.found || read.legacy || !Number.isInteger(read.contract?.revision)) {
      return emptyEvidenceView();
    }
    const revision = read.contract.revision;

    const pointer = await evidenceStore.readLatest(issueId, revision);
    if (!pointer) return emptyEvidenceView();

    // The run row is the authority. The pointer only says which row to read.
    const runKey = runKeyFromEvidenceId(pointer.latestEvidenceId);
    if (runKey === null) return fail('STORAGE_ERROR', 'Evidence unavailable');
    const run = await evidenceStore.readEvidence(runKey);

    const view = buildEvidenceView({ pointer, run });
    // Anything inconsistent is reported as unavailable, never as a verdict.
    return view === null ? fail('STORAGE_ERROR', 'Evidence unavailable') : view;
  } catch {
    return fail('STORAGE_ERROR', 'Evidence unavailable');
  }
}

// evidenceId is `<issueId>:<revision>:<runId>:<runAttempt>`; rebuild the run key
// through the same validating builder the store uses.
function runKeyFromEvidenceId(evidenceId) {
  if (typeof evidenceId !== 'string') return null;
  const parts = evidenceId.split(':');
  if (parts.length !== 4) return null;
  const [issueId, revision, runId, runAttempt] = parts;
  try {
    return evidenceKeys.runKey(issueId, Number(revision), runId, runAttempt);
  } catch {
    return null;
  }
}
