const VALID_ACTIONS = [
  'no-op',
  'create',
  'read',
  'update',
  'delete'
];

const VALID_SEQUENCES = [
  ['no-op'],
  ['create'],
  ['read'],
  ['update'],
  ['delete'],
  ['delete', 'create'],
  ['create', 'delete']
];

const isNonEmpty = value =>
  typeof value === 'string' && value.trim().length > 0;

const validActions = actions =>
  Array.isArray(actions) &&
  actions.length > 0 &&
  actions.every(action => VALID_ACTIONS.includes(action)) &&
  VALID_SEQUENCES.some(sequence =>
    sequence.length === actions.length &&
    sequence.every((action, index) => action === actions[index])
  );

const unknown = message => ({
  verdict: 'UNKNOWN',
  violations: [message]
});

export function verifyPlan(contract, plan) {
  if (
    !contract ||
    !Array.isArray(contract.allowedAddresses) ||
    contract.allowedAddresses.length === 0 ||
    !contract.allowedAddresses.every(isNonEmpty) ||
    new Set(contract.allowedAddresses).size !==
      contract.allowedAddresses.length ||
    typeof contract.allowDestroy !== 'boolean' ||
    !isNonEmpty(contract.approvedPlanFingerprint)
  ) {
    return unknown('Invalid or unapproved change contract');
  }

  if (
    !plan ||
    !isNonEmpty(plan.planFingerprint) ||
    !Array.isArray(plan.resource_changes) ||
    plan.resource_changes.length === 0
  ) {
    return unknown('Incomplete plan or missing fingerprint');
  }

  const seen = new Set();

  for (const resource of plan.resource_changes) {
    if (
      !resource ||
      !isNonEmpty(resource.address) ||
      !resource.change ||
      !validActions(resource.change.actions)
    ) {
      return unknown('Unsupported or malformed resource change');
    }

    if (seen.has(resource.address)) {
      return unknown('Duplicate resource address');
    }

    seen.add(resource.address);

    if (
      resource.previous_address !== undefined ||
      resource.deposed !== undefined ||
      resource.change.importing !== undefined
    ) {
      return unknown(
        'Resource move, deposed instance or import requires review'
      );
    }
  }

  const allowed = new Set(contract.allowedAddresses);
  const violations = [];

  for (const resource of plan.resource_changes) {
    const { address } = resource;
    const { actions } = resource.change;

    if (actions[0] === 'no-op') continue;

    if (!allowed.has(address)) {
      violations.push(`Outside approved scope: ${address}`);
    }

    if (!contract.allowDestroy && actions.includes('delete')) {
      violations.push(`Destructive action: ${address}`);
    }
  }

  if (violations.length > 0) {
    return { verdict: 'BLOCKED', violations };
  }

  if (
    plan.planFingerprint !== contract.approvedPlanFingerprint
  ) {
    return {
      verdict: 'REAPPROVAL_REQUIRED',
      violations: ['Approved plan fingerprint changed']
    };
  }

  return { verdict: 'PASS', violations: [] };
}
