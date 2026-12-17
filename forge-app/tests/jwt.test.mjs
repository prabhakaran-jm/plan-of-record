import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import {
  parseJwt,
  headerAllowed,
  verifyRs256,
  modulusBits,
  hasDuplicateKeys,
  decodeBase64urlStrict,
  MAX_TOKEN_CHARS
} from '../src/policy/jwt.mjs';
import { makeKeyPair, makeToken, observedHeader, signRs256, makeClaims, makeEnvelope } from './_evidenceFixtures.mjs';

const key = makeKeyPair();
const claims = makeClaims(makeEnvelope());
const goodToken = () =>
  makeToken({ header: observedHeader(key.kid), claims, privateKey: key.privateKey });

const verify = (token, jwk = key.jwk) => {
  const p = parseJwt(token);
  if (!p.ok) return false;
  return headerAllowed(p.header) && verifyRs256({ signingInput: p.signingInput, signature: p.signature, jwk });
};

test('valid RS256 token with the observed four-key header verifies', () => {
  const p = parseJwt(goodToken());
  assert.equal(p.ok, true);
  assert.deepEqual(Object.keys(p.header).sort(), ['alg', 'kid', 'typ', 'x5t']);
  assert.equal(headerAllowed(p.header), true);
  assert.equal(verify(goodToken()), true);
});

test('a header without x5t is also accepted (x5t is optional)', () => {
  const { x5t, ...rest } = observedHeader(key.kid);
  const t = makeToken({ header: rest, claims, privateKey: key.privateKey });
  assert.equal(verify(t), true);
});

test('alg none is rejected', () => {
  assert.equal(headerAllowed({ alg: 'none', kid: key.kid }), false);
  const t = makeToken({ header: observedHeader(key.kid, { alg: 'none' }), claims, signature: Buffer.alloc(0) });
  // empty signature segment is also not parseable
  assert.equal(parseJwt(t).ok, false);
});

test('HS256 signed with the public key bytes is rejected (algorithm confusion)', () => {
  const header = observedHeader(key.kid, { alg: 'HS256' });
  const h = Buffer.from(JSON.stringify(header)).toString('base64url');
  const p = Buffer.from(JSON.stringify(claims)).toString('base64url');
  const mac = createHmac('sha256', key.jwk.n).update(`${h}.${p}`).digest();
  const t = `${h}.${p}.${mac.toString('base64url')}`;
  const parsed = parseJwt(t);
  assert.equal(parsed.ok, true);
  assert.equal(headerAllowed(parsed.header), false);
  assert.equal(verify(t), false);
});

test('every other algorithm value is rejected', () => {
  for (const alg of ['HS384', 'HS512', 'ES256', 'PS256', 'RS384', 'RS512', 'EdDSA', 'rs256', '', null, 1, ['RS256'], undefined]) {
    assert.equal(headerAllowed({ alg, kid: key.kid }), false, String(alg));
  }
});

test('forbidden and unknown header members are rejected', () => {
  for (const extra of ['jku', 'x5u', 'jwk', 'x5c', 'crit', 'cty', 'zip', 'enc', 'foo']) {
    assert.equal(headerAllowed({ alg: 'RS256', kid: key.kid, typ: 'JWT', [extra]: 'x' }), false, extra);
  }
});

test('typ must be absent or JWT', () => {
  assert.equal(headerAllowed({ alg: 'RS256', kid: key.kid }), true);
  assert.equal(headerAllowed({ alg: 'RS256', kid: key.kid, typ: 'JWT' }), true);
  assert.equal(headerAllowed({ alg: 'RS256', kid: key.kid, typ: 'jwt' }), false);
  assert.equal(headerAllowed({ alg: 'RS256', kid: key.kid, typ: 'at+jwt' }), false);
});

test('kid is required, a bounded string of safe characters', () => {
  assert.equal(headerAllowed({ alg: 'RS256' }), false);
  assert.equal(headerAllowed({ alg: 'RS256', kid: 5 }), false);
  assert.equal(headerAllowed({ alg: 'RS256', kid: '' }), false);
  assert.equal(headerAllowed({ alg: 'RS256', kid: 'a'.repeat(65) }), false);
  assert.equal(headerAllowed({ alg: 'RS256', kid: 'a'.repeat(64) }), true);
  assert.equal(headerAllowed({ alg: 'RS256', kid: 'bad kid' }), false);
});

test('x5t must be a string of at most 64 base64url-safe characters', () => {
  const base = { alg: 'RS256', kid: key.kid, typ: 'JWT' };
  assert.equal(headerAllowed({ ...base, x5t: 'a'.repeat(64) }), true);
  assert.equal(headerAllowed({ ...base, x5t: 'a'.repeat(65) }), false);
  assert.equal(headerAllowed({ ...base, x5t: '' }), false);
  assert.equal(headerAllowed({ ...base, x5t: 5 }), false);
  assert.equal(headerAllowed({ ...base, x5t: ['a'] }), false);
  assert.equal(headerAllowed({ ...base, x5t: 'has space' }), false);
  assert.equal(headerAllowed({ ...base, x5t: 'a+b/c=' }), false);
});

test('x5t never selects or verifies a key: a wrong x5t does not change verification', () => {
  const a = makeToken({ header: observedHeader(key.kid, { x5t: 'AAAA' }), claims, privateKey: key.privateKey });
  const b = makeToken({ header: observedHeader(key.kid, { x5t: 'BBBB' }), claims, privateKey: key.privateKey });
  assert.equal(verify(a), true);
  assert.equal(verify(b), true);
  // and a different key never verifies whatever x5t says
  const other = makeKeyPair(2048, 'other');
  assert.equal(verify(a, other.jwk), false);
});

test('tampered payload fails signature verification', () => {
  const [h, p, s] = goodToken().split('.');
  const altered = Buffer.from(JSON.stringify({ ...claims, repository_id: '9' })).toString('base64url');
  assert.equal(verify(`${h}.${altered}.${s}`), false);
  void p;
});

test('tampered signature fails verification', () => {
  const [h, p, s] = goodToken().split('.');
  const bytes = Buffer.from(s, 'base64url');
  bytes[0] ^= 0xff;
  assert.equal(verify(`${h}.${p}.${bytes.toString('base64url')}`), false);
});

test('a signature from a different key fails', () => {
  const other = makeKeyPair(2048, 'other');
  const t = makeToken({ header: observedHeader(key.kid), claims, privateKey: other.privateKey });
  assert.equal(verify(t), false);
});

test('a 1024-bit key is rejected even when the signature is valid', () => {
  const weak = makeKeyPair(1024, 'weak');
  const t = makeToken({ header: observedHeader(weak.kid), claims, privateKey: weak.privateKey });
  assert.equal(verify(t, weak.jwk), false);
});

test('non-RSA jwk and wrong exponent are rejected', () => {
  const p = parseJwt(goodToken());
  const base = { signingInput: p.signingInput, signature: p.signature };
  assert.equal(verifyRs256({ ...base, jwk: { ...key.jwk, kty: 'EC' } }), false);
  assert.equal(verifyRs256({ ...base, jwk: { ...key.jwk, e: 'AAEAAQ' } }), false);
  assert.equal(verifyRs256({ ...base, jwk: null }), false);
  assert.equal(verifyRs256({ ...base, jwk: { kty: 'RSA', e: 'AQAB', n: '!!' } }), false);
});

test('verifyRs256 never throws on bad input', () => {
  assert.equal(verifyRs256({}), false);
  assert.equal(verifyRs256({ signingInput: 1, signature: 2, jwk: 3 }), false);
  assert.equal(verifyRs256({ signingInput: 'a.b', signature: Buffer.from('x'), jwk: key.jwk }), false);
});

test('token shape: not three parts, empty parts, non-base64url, padding', () => {
  for (const bad of ['', 'a', 'a.b', 'a.b.c.d', '..', 'a..c', '.b.c', 'a.b.', 'a b.c.d', 'a=.b.c']) {
    assert.equal(parseJwt(bad).ok, false, bad);
  }
  const [h, p, s] = goodToken().split('.');
  assert.equal(parseJwt(`${h}=.${p}.${s}`).ok, false); // padding rejected
  assert.equal(parseJwt(`${h}.${p}.${s}+`).ok, false); // standard alphabet rejected
});

test('non-string tokens are rejected', () => {
  for (const bad of [null, undefined, 5, {}, [], true]) assert.equal(parseJwt(bad).ok, false);
});

test('token size cap: exact boundary', () => {
  const [h, , s] = goodToken().split('.');
  const make = (n) => {
    const filler = 'a'.repeat(n);
    return `${h}.${Buffer.from(JSON.stringify({ f: filler })).toString('base64url')}.${s}`;
  };
  // find a payload length that lands exactly on MAX_TOKEN_CHARS
  let n = MAX_TOKEN_CHARS;
  while (make(n).length > MAX_TOKEN_CHARS) n -= 1;
  assert.equal(parseJwt(make(n)).ok, true);
  assert.equal(parseJwt(make(n + 8)).ok, false);
  assert.equal(parseJwt('a'.repeat(MAX_TOKEN_CHARS + 1)).ok, false);
});

test('an observed-size token (about 2,000 characters) parses', () => {
  const big = { ...claims, extra: 'x'.repeat(400) };
  const t = makeToken({ header: observedHeader(key.kid), claims: big, privateKey: key.privateKey });
  assert.ok(t.length > 1000 && t.length < 8192);
  assert.equal(parseJwt(t).ok, true);
});

test('header and payload must be JSON objects without duplicate keys', () => {
  const sig = Buffer.from('s').toString('base64url');
  const enc = (s) => Buffer.from(s).toString('base64url');
  assert.equal(parseJwt(`${enc('[]')}.${enc('{}')}.${sig}`).ok, false);
  assert.equal(parseJwt(`${enc('{}')}.${enc('"x"')}.${sig}`).ok, false);
  assert.equal(parseJwt(`${enc('{"alg":"RS256","alg":"none"}')}.${enc('{}')}.${sig}`).ok, false);
  assert.equal(parseJwt(`${enc('{}')}.${enc('{"a":1,"a":2}')}.${sig}`).ok, false);
  assert.equal(parseJwt(`${enc('{"a":{"b":1,"b":2}}')}.${enc('{}')}.${sig}`).ok, false);
  assert.equal(parseJwt(`${enc('not json')}.${enc('{}')}.${sig}`).ok, false);
  assert.equal(parseJwt(`${enc('{}')}.${enc('{}')}.${sig}`).ok, true);
});

test('invalid UTF-8 in a segment is rejected', () => {
  const sig = Buffer.from('s').toString('base64url');
  const bad = Buffer.from([0x7b, 0x22, 0xff, 0x22, 0x3a, 0x31, 0x7d]).toString('base64url');
  assert.equal(parseJwt(`${bad}.${Buffer.from('{}').toString('base64url')}.${sig}`).ok, false);
});

test('hasDuplicateKeys handles nesting, arrays and escaped quotes', () => {
  assert.equal(hasDuplicateKeys('{"a":1,"b":{"a":2}}'), false);
  assert.equal(hasDuplicateKeys('{"a":1,"a":2}'), true);
  assert.equal(hasDuplicateKeys('{"a":[{"x":1},{"x":2}]}'), false);
  assert.equal(hasDuplicateKeys('{"a":"x\\"y","b":"z"}'), false);
  assert.equal(hasDuplicateKeys('{"a\\"":1,"a\\"":2}'), true);
  assert.equal(hasDuplicateKeys('{"a":"b,\\"a\\":1"}'), false);
});

test('base64url helpers are strict', () => {
  assert.equal(decodeBase64urlStrict('AQAB')?.length, 3);
  assert.equal(decodeBase64urlStrict('AR'), null); // non-canonical: stray trailing bits ('AQ' is canonical)
  assert.equal(decodeBase64urlStrict('AQ')?.length, 1);
  assert.equal(decodeBase64urlStrict(''), null);
  assert.equal(decodeBase64urlStrict('A+B/'), null);
  assert.equal(modulusBits(key.jwk.n), 2048);
  assert.equal(modulusBits('AQAB'), 17);
  assert.equal(modulusBits('!!!'), 0);
});

test('jwt.mjs has no network or fetch imports', async () => {
  const { readFileSync } = await import('node:fs');
  const src = readFileSync(new URL('../src/policy/jwt.mjs', import.meta.url), 'utf8');
  assert.doesNotMatch(src, /\bfetch\s*\(|node:https?|node:net|node:dns|@forge\/api/);
});

test('signRs256 helper produces verifiable signatures (fixture self-check)', () => {
  const sig = signRs256(key.privateKey, 'a.b');
  assert.equal(verifyRs256({ signingInput: 'a.b', signature: sig, jwk: key.jwk }), true);
});
