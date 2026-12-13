// Pure validation of a Terraform plan SHA-256 fingerprint *claim*.
//
// IMPORTANT (M3.3 design distinction): a user-supplied fingerprint is a CLAIM
// about a plan, not proof it came from a trusted CI system. This module only
// checks that the claim is a syntactically valid SHA-256 hex digest. Provenance
// / trusted evidence is M4. Callers must label any binding as PROVISIONAL /
// trusted:false.

// Canonical SHA-256: exactly 64 lowercase hex characters. We do NOT trim or
// lowercase the input — a well-formed claim must already be canonical, so we
// reject anything else rather than silently normalising it.
const SHA256_HEX = /^[0-9a-f]{64}$/;

/**
 * Validate a fingerprint claim.
 * @param {unknown} input
 * @returns {{ ok: true, value: string } | { ok: false, error: string }}
 */
export function validateFingerprint(input) {
  if (typeof input !== 'string' || !SHA256_HEX.test(input)) {
    return { ok: false, error: 'Invalid SHA-256 fingerprint' };
  }
  return { ok: true, value: input };
}
