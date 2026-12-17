// Pure JWT parsing and RS256 verification (M4 trusted plan evidence).
//
// No network, no storage, no Forge imports. Only `node:crypto`.
//
// Observed GitHub Actions OIDC token (M4.0 spike S1): header keys are exactly
// alg, kid, typ and x5t. `x5t` is therefore allowed but is NEVER used to select
// or verify a key: key selection is by `kid` only (see jwks.mjs).

import { createPublicKey, createVerify } from 'node:crypto';

export const MAX_TOKEN_CHARS = 8192;

const B64URL = /^[A-Za-z0-9_-]+$/;
const KID = /^[A-Za-z0-9._-]{1,64}$/;
const X5T = /^[A-Za-z0-9_-]{1,64}$/;

// The ONLY header members accepted. Everything else (jku, x5u, jwk, x5c, crit,
// cty, zip and any unknown member) is rejected.
const ALLOWED_HEADER_KEYS = new Set(['alg', 'kid', 'typ', 'x5t']);

const MALFORMED = Object.freeze({ ok: false, code: 'MALFORMED_TOKEN' });

/**
 * Strict base64url decode: unpadded alphabet only, canonical encoding only
 * (re-encoding must reproduce the input), so a signature has one valid text form.
 * @param {unknown} text
 * @returns {Buffer | null}
 */
export function decodeBase64urlStrict(text) {
  if (typeof text !== 'string' || !B64URL.test(text)) return null;
  const buffer = Buffer.from(text, 'base64url');
  if (buffer.length === 0 || buffer.toString('base64url') !== text) return null;
  return buffer;
}

/**
 * Bit length of a base64url big-endian integer (RSA modulus). 0 if invalid.
 * @param {unknown} text
 * @returns {number}
 */
export function modulusBits(text) {
  const buffer = decodeBase64urlStrict(text);
  if (!buffer) return 0;
  let start = 0;
  while (start < buffer.length && buffer[start] === 0) start += 1;
  if (start === buffer.length) return 0;
  return (buffer.length - start - 1) * 8 + (32 - Math.clz32(buffer[start]));
}

/**
 * True when parsed JSON text contains the same key twice in any object.
 * Only call on text that JSON.parse already accepted (syntax is valid).
 * @param {string} text
 * @returns {boolean}
 */
export function hasDuplicateKeys(text) {
  const stack = [];
  let i = 0;
  const n = text.length;
  while (i < n) {
    const ch = text[i];
    if (ch === '"') {
      let j = i + 1;
      while (j < n && text[j] !== '"') {
        if (text[j] === '\\') j += 1;
        j += 1;
      }
      const raw = text.slice(i, j + 1);
      i = j + 1;
      const top = stack[stack.length - 1];
      if (top && top.type === 'obj' && top.expectKey) {
        const key = JSON.parse(raw);
        if (top.keys.has(key)) return true;
        top.keys.add(key);
        top.expectKey = false;
      }
      continue;
    }
    if (ch === '{') stack.push({ type: 'obj', keys: new Set(), expectKey: true });
    else if (ch === '[') stack.push({ type: 'arr' });
    else if (ch === '}' || ch === ']') stack.pop();
    else if (ch === ',') {
      const top = stack[stack.length - 1];
      if (top && top.type === 'obj') top.expectKey = true;
    }
    i += 1;
  }
  return false;
}

function parseJsonObject(buffer) {
  const text = buffer.toString('utf8');
  // Reject invalid UTF-8 (lossy decode would not round-trip).
  if (!Buffer.from(text, 'utf8').equals(buffer)) return null;
  let value;
  try {
    value = JSON.parse(text);
  } catch {
    return null;
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return null;
  if (hasDuplicateKeys(text)) return null;
  return value;
}

/**
 * Parse a compact JWT. Does not verify anything.
 * @param {unknown} token
 * @returns {{ok:true, header:object, claims:object, signingInput:string, signature:Buffer}
 *          | {ok:false, code:'MALFORMED_TOKEN'}}
 */
export function parseJwt(token) {
  if (typeof token !== 'string' || token.length === 0 || token.length > MAX_TOKEN_CHARS) {
    return MALFORMED;
  }
  const parts = token.split('.');
  if (parts.length !== 3) return MALFORMED;
  const [h, p, s] = parts;
  const headerBytes = decodeBase64urlStrict(h);
  const payloadBytes = decodeBase64urlStrict(p);
  const signature = decodeBase64urlStrict(s);
  if (!headerBytes || !payloadBytes || !signature) return MALFORMED;
  const header = parseJsonObject(headerBytes);
  const claims = parseJsonObject(payloadBytes);
  if (!header || !claims) return MALFORMED;
  return { ok: true, header, claims, signingInput: `${h}.${p}`, signature };
}

/**
 * Header allowlist. `x5t` is optional, bounded and ignored for key selection.
 * @param {unknown} header
 * @returns {boolean}
 */
export function headerAllowed(header) {
  if (typeof header !== 'object' || header === null || Array.isArray(header)) return false;
  for (const key of Object.keys(header)) {
    if (!ALLOWED_HEADER_KEYS.has(key)) return false;
  }
  if (header.alg !== 'RS256') return false;
  if (Object.hasOwn(header, 'typ') && header.typ !== 'JWT') return false;
  if (typeof header.kid !== 'string' || !KID.test(header.kid)) return false;
  if (Object.hasOwn(header, 'x5t')) {
    if (typeof header.x5t !== 'string' || !X5T.test(header.x5t)) return false;
  }
  return true;
}

/**
 * RS256 signature check with a pinned JWK. Returns true only when the key is an
 * RSA key of at least 2048 bits with e = 65537 and the signature verifies.
 * Never throws.
 * @param {{signingInput: string, signature: Buffer, jwk: object}} input
 * @returns {boolean}
 */
export function verifyRs256({ signingInput, signature, jwk }) {
  try {
    if (typeof signingInput !== 'string' || !Buffer.isBuffer(signature)) return false;
    if (typeof jwk !== 'object' || jwk === null) return false;
    if (jwk.kty !== 'RSA' || jwk.e !== 'AQAB') return false;
    if (modulusBits(jwk.n) < 2048) return false;
    const key = createPublicKey({
      key: { kty: 'RSA', n: jwk.n, e: jwk.e },
      format: 'jwk'
    });
    return createVerify('RSA-SHA256').update(signingInput).verify(key, signature);
  } catch {
    return false;
  }
}
