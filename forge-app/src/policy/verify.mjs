const DESTRUCTIVE = new Set(['delete']);

export function verifyPlan(contract, plan) {
  const violations = [];

  if (
    !contract ||
    !Array.isArray(contract.allowedAddresses) ||
    typeof contract.allowDestroy !== 'boolean' ||
    !plan ||
    !Array.isArray(plan.resource_changes)
  ) {
    return {
      verdict: 'UNKNOWN',
      violations: ['Incomplete contract or plan']
    };
  }

  const allowed = new Set(contract.allowedAddresses);

  for (const resource of plan.resource_changes) {
    const address = resource.address;
    const actions = resource.change?.actions;

    if (
      typeof address !== 'string' ||
      !Array.isArray(actions) ||
      !actions.every(a =>
        ['no-op', 'create', 'read', 'update', 'delete'].includes(a)
      )
    ) {
      violations.push('Unsupported resource change');
      continue;
    }

    if (actions.every(a => a === 'no-op')) continue;

    if (!allowed.has(address)) {
      violations.push(`Outside approved scope: ${address}`);
    }

    if (!contract.allowDestroy &&
        actions.some(a => DESTRUCTIVE.has(a))) {
      violations.push(`Destructive action: ${address}`);
    }
  }

  if (violations.length) {
    return { verdict: 'BLOCKED', violations };
  }

  if (
    contract.approvedPlanFingerprint &&
    plan.planFingerprint !== contract.approvedPlanFingerprint
  ) {
    return {
      verdict: 'REAPPROVAL_REQUIRED',
      violations: ['Approved plan fingerprint changed']
    };
  }

  return { verdict: 'PASS', violations: [] };
}
