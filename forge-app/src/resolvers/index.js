import Resolver from '@forge/resolver';
import { kvs, Filter, FilterConditions } from '@forge/kvs';
import { verifyPlan } from '../policy/verify.mjs';
import {
  loadDraftContract as loadDraftHandler,
  saveDraftContract as saveDraftHandler
} from './draft.mjs';
import { approveContract as approveHandler } from './approve.mjs';
import { makeContractStore } from '../storage/contractStore.mjs';
import { makeEvidenceStore } from '../storage/evidenceStore.mjs';
import { loadPlanEvidence as loadEvidenceHandler } from './evidenceLoad.mjs';
import {
  assertCanViewIssue,
  assertCanEditIssue
} from '../policy/access.mjs';

const resolver = new Resolver();

// Real dependencies injected into the handlers. Kept here so the handlers stay
// framework-free and unit-testable with mocks.
const access = { assertCanViewIssue, assertCanEditIssue };
const nowIso = () => new Date().toISOString();

// Single concurrency-controlled storage boundary (M3.3). Draft + approval
// mutations share this one conditional-transaction protocol.
const contractStore = makeContractStore({ kvs, Filter, FilterConditions });

const contract = {
  allowedAddresses: ['google_storage_bucket.assets'],
  allowDestroy: false,
  approvedPlanFingerprint: 'approved-plan'
};

const scenarios = {
  approved: {
    label: 'Approved bucket update',
    planFingerprint: 'approved-plan',
    resource_changes: [
      {
        address: 'google_storage_bucket.assets',
        change: { actions: ['update'] }
      }
    ]
  },
  destructive: {
    label: 'Unexpected Cloud SQL replacement',
    planFingerprint: 'approved-plan',
    resource_changes: [
      {
        address: 'google_sql_database_instance.primary',
        change: { actions: ['delete', 'create'] }
      }
    ]
  },
  changed: {
    label: 'Plan changed after approval',
    planFingerprint: 'changed-plan',
    resource_changes: [
      {
        address: 'google_storage_bucket.assets',
        change: { actions: ['update'] }
      }
    ]
  }
};

resolver.define('verifyDemoScenario', ({ payload }) => {
  const scenario = payload?.scenario;

  if (!Object.hasOwn(scenarios, scenario)) {
    throw new Error('Unknown demo scenario');
  }

  const plan = scenarios[scenario];
  const result = verifyPlan(contract, plan);

  return {
    scenario,
    label: plan.label,
    verdict: result.verdict,
    violations: result.violations,
    approvedAddresses: contract.allowedAddresses,
    actualChanges: plan.resource_changes.map(resource => ({
      address: resource.address,
      actions: resource.change.actions
    })),
    demo: true
  };
});

// Read a draft contract for the current issue. Issue identity comes from the
// trusted resolver context only; the client cannot specify it. Side-effect-free.
resolver.define('loadDraftContract', ({ context }) =>
  loadDraftHandler({ context, access, kvs, contractStore })
);

// Save a draft contract for the current issue. Edit permission is checked first
// (strict === true, fail closed), then the contract is validated, then the
// entity-backed CAS protocol stamps/preserves authorship and guards concurrency.
resolver.define('saveDraftContract', ({ context, payload }) =>
  saveDraftHandler({ context, payload, access, kvs, now: nowIso, contractStore })
);

// Approve a draft for the current issue, binding a PROVISIONAL plan fingerprint
// claim to the exact revision/scope via an atomic conditional transaction.
// Approver identity is trusted; self-approval is prohibited; nothing is trusted.
resolver.define('approveContract', ({ context, payload }) =>
  approveHandler({ context, payload, access, contractStore, now: nowIso })
);

// Read the latest authenticated CI evidence for the current issue (M4). Read only:
// the acting user must be able to view the issue, and nothing is written. The
// approval stays PROVISIONAL; evidence authenticity is reported separately.
const evidenceStore = makeEvidenceStore({ kvs, Filter, FilterConditions });
resolver.define('loadPlanEvidence', ({ context }) =>
  loadEvidenceHandler({ context, access, evidenceStore, contractStore })
);

export const handler = resolver.getDefinitions();
