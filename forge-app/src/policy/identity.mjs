// Trusted identity extraction from Forge resolver context.
//
// Both the draft author and the approver identities come ONLY from
// `context.accountId`, which Forge populates server-side. The frontend never
// supplies these. Missing/empty identity throws so callers fail closed.

export class MissingIdentity extends Error {
  constructor(message = 'Missing trusted identity') {
    super(message);
    this.name = 'MissingIdentity';
  }
}

// Internal: validate and return a non-empty string accountId from context.
function accountIdFromContext(context) {
  const accountId = context?.accountId;
  // Stored identities are `string` attributes, which must contain at least one
  // non-whitespace character. Whitespace-only is rejected here, not trimmed.
  if (typeof accountId !== 'string' || accountId.trim().length === 0) {
    throw new MissingIdentity();
  }
  return accountId;
}

/**
 * The acting approver's trusted accountId.
 * @throws {MissingIdentity} when absent/empty.
 */
export function approverFromContext(context) {
  return accountIdFromContext(context);
}

/**
 * The acting author's trusted accountId (used when creating/editing a draft).
 * Same source as the approver; separated by name to keep the two roles
 * conceptually distinct at call sites.
 * @throws {MissingIdentity} when absent/empty.
 */
export function authorFromContext(context) {
  return accountIdFromContext(context);
}
