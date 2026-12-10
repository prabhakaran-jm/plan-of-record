import Resolver from '@forge/resolver';
import { verifyPlan } from '../policy/verify.mjs';

const resolver = new Resolver();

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

export const handler = resolver.getDefinitions();
