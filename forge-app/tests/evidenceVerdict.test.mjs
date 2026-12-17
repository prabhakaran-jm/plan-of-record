import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  decide,
  contractFromApproval,
  deriveAssurance,
  EVIDENCE_CODES,
  VERDICTS,
  ASSURANCE
} from '../src/policy/evidenceVerdict.mjs';
import { makeEnvelope, makeApproval, makeContract, FIX } from './_evidenceFixtures.mjs';

const res = (address, actions = ['update']) => ({ address, change: { actions } });
const env = (resource_changes, o = {}) => makeEnvelope({ resource_changes, ...o });
const run = (envelope, { contract = makeContract(), approval = makeApproval() } = {}) =>
  decide({ contract, approval, envelope });

test('PASS: in scope, no destroy, fingerprint equals the approved one', () => {
  const r = run(env([res('terraform_data.approved_change')]));
  assert.equal(r.verdict, 'PASS');
  assert.equal(r.code, 'NONE');
  assert.deepEqual([...r.violations], []);
});

test('PASS: a plan of only no-op rows with the approved fingerprint', () => {
  assert.equal(run(env([res('terraform_data.anything', ['no-op'])])).verdict, 'PASS');
});

test('REAPPROVAL_REQUIRED: fingerprint differs, scope and destroy fine', () => {
  const r = run(env([res('terraform_data.approved_change')], { planFingerprint: FIX.otherFingerprint }));
  assert.equal(r.verdict, 'REAPPROVAL_REQUIRED');
  assert.equal(r.code, 'FINGERPRINT_CHANGED');
});

test('BLOCKED OUT_OF_SCOPE: an address outside the approved scope', () => {
  const r = run(env([res('terraform_data.approved_change'), res('terraform_data.zzz_other')]));
  assert.equal(r.verdict, 'BLOCKED');
  assert.equal(r.code, 'OUT_OF_SCOPE');
  assert.ok(r.violations.some((v) => v.includes('terraform_data.zzz_other')));
});

test('BLOCKED DESTRUCTIVE: delete while allowDestroy is false', () => {
  const r = run(env([res('terraform_data.approved_change', ['delete'])]));
  assert.equal(r.verdict, 'BLOCKED');
  assert.equal(r.code, 'DESTRUCTIVE');
});

test('replacement counts as destructive in BOTH orders', () => {
  for (const actions of [['delete', 'create'], ['create', 'delete']]) {
    const r = run(env([res('terraform_data.approved_change', actions)]));
    assert.equal(r.verdict, 'BLOCKED', actions.join());
    assert.equal(r.code, 'DESTRUCTIVE', actions.join());
  }
});

test('an approved destroy passes when allowDestroy is true', () => {
  const approval = makeApproval({ allowDestroy: true });
  const r = run(env([res('terraform_data.approved_change', ['delete'])]), { approval });
  assert.equal(r.verdict, 'PASS');
});

test('precedence: BLOCKED beats REAPPROVAL_REQUIRED (out of scope AND changed fingerprint)', () => {
  const r = run(env([res('terraform_data.other')], { planFingerprint: FIX.otherFingerprint }));
  assert.equal(r.verdict, 'BLOCKED');
});

test('precedence: destructive AND changed fingerprint is BLOCKED', () => {
  const r = run(env([res('terraform_data.approved_change', ['delete'])], { planFingerprint: FIX.otherFingerprint }));
  assert.equal(r.verdict, 'BLOCKED');
  assert.equal(r.code, 'DESTRUCTIVE');
});

test('precedence: UNKNOWN (forget) beats a matching fingerprint', () => {
  const r = run(env([res('terraform_data.approved_change', ['forget'])]));
  assert.equal(r.verdict, 'UNKNOWN');
  assert.equal(r.code, 'AMBIGUOUS_PLAN');
});

test('precedence: UNKNOWN (forget) also beats out-of-scope', () => {
  const r = run(env([res('terraform_data.other', ['forget'])]));
  assert.equal(r.verdict, 'UNKNOWN');
});

test('decision rows 8 and 9: no contract, wrong status, no approval', () => {
  // decide() called directly: the run() helper would turn `undefined` into a default.
  for (const missing of [undefined, null]) {
    assert.equal(decide({ contract: missing, approval: makeApproval(), envelope: env([res('terraform_data.approved_change')]) }).code, 'NO_APPROVAL');
    assert.equal(decide({ contract: makeContract(), approval: missing, envelope: env([res('terraform_data.approved_change')]) }).code, 'NO_APPROVAL');
  }
  for (const args of [
    { contract: null },
    { contract: 'x' },
    { contract: makeContract({ status: 'DRAFT' }) },
    { contract: makeContract({ status: 'approved' }) },
    { approval: null },
    { approval: [] }
  ]) {
    const r = run(env([res('terraform_data.approved_change')]), args);
    assert.equal(r.verdict, 'UNKNOWN');
    assert.equal(r.code, 'NO_APPROVAL');
  }
});

test('decision row 10: wrong revision (contract or approval)', () => {
  const e = env([res('terraform_data.approved_change')]);
  assert.equal(run(e, { contract: makeContract({ revision: 4 }) }).code, 'WRONG_REVISION');
  assert.equal(run(e, { approval: makeApproval({ contractRevision: 2 }) }).code, 'WRONG_REVISION');
  assert.equal(run(env([res('terraform_data.approved_change')], { contractRevision: 4 })).code, 'WRONG_REVISION');
});

test('decision row 11: integrity failures never produce a verdict other than UNKNOWN', () => {
  const e = env([res('terraform_data.approved_change')]);
  for (const approval of [
    makeApproval({ evidenceLevel: 'TRUSTED' }),
    makeApproval({ evidenceLevel: undefined }),
    makeApproval({ trusted: true }),
    makeApproval({ trusted: 'false' }),
    makeApproval({ trusted: undefined }),
    makeApproval({ status: 'DRAFT' }),
    makeApproval({ issueId: '99999' }),
    makeApproval({ approvalId: 'x' }),
    makeApproval({ planFingerprint: 'nope' }),
    makeApproval({ planFingerprint: 'C'.repeat(64) }),
    makeApproval({ allowDestroy: 'false' }),
    makeApproval({ allowedAddresses: [] }),
    makeApproval({ allowedAddresses: ['a', 'a'] }),
    makeApproval({ allowedAddresses: [' '] }),
    makeApproval({ allowedAddresses: 'a' })
  ]) {
    const r = run(e, { approval });
    assert.equal(r.verdict, 'UNKNOWN');
    assert.equal(r.code, 'INTEGRITY');
  }
  assert.equal(run(e, { contract: makeContract({ issueId: '99999' }) }).code, 'INTEGRITY');
});

test('an approval claiming trusted:true can never yield PASS (no auto-elevation either way)', () => {
  const r = run(env([res('terraform_data.approved_change')]), { approval: makeApproval({ trusted: true, evidenceLevel: 'TRUSTED' }) });
  assert.notEqual(r.verdict, 'PASS');
});

test('a matching hash alone changes nothing about approval provenance (inputs are not mutated)', () => {
  const approval = Object.freeze(makeApproval());
  const contract = Object.freeze(makeContract());
  const before = JSON.stringify([approval, contract]);
  const r = decide({ contract, approval, envelope: env([res('terraform_data.approved_change')]) });
  assert.equal(r.verdict, 'PASS');
  assert.equal(JSON.stringify([approval, contract]), before);
  assert.equal(approval.evidenceLevel, 'PROVISIONAL');
  assert.equal(approval.trusted, false);
});

test('contractFromApproval maps planFingerprint to approvedPlanFingerprint and nothing else', () => {
  const a = makeApproval();
  assert.deepEqual(contractFromApproval(a), {
    allowedAddresses: a.allowedAddresses,
    allowDestroy: a.allowDestroy,
    approvedPlanFingerprint: a.planFingerprint
  });
});

test('deriveAssurance never says trusted and never trusts a preview', () => {
  const a = makeApproval();
  assert.equal(deriveAssurance({ evidenceAuthenticity: 'AUTHENTICATED_OIDC', approval: a }), ASSURANCE.AUTHENTICATED_PROVISIONAL);
  assert.equal(deriveAssurance({ evidenceAuthenticity: 'UNAUTHENTICATED', approval: a }), ASSURANCE.UNTRUSTED_PREVIEW);
  assert.equal(deriveAssurance({ evidenceAuthenticity: 'AUTHENTICATED_OIDC', approval: makeApproval({ trusted: true }) }), ASSURANCE.NONE);
  assert.equal(deriveAssurance({ evidenceAuthenticity: 'x', approval: a }), ASSURANCE.NONE);
  assert.equal(deriveAssurance({}), ASSURANCE.NONE);
  for (const v of Object.values(ASSURANCE)) assert.doesNotMatch(v, /^TRUSTED|_TRUSTED$/);
});

test('every result carries only allowlisted verdicts and codes', () => {
  const cases = [
    run(env([res('terraform_data.approved_change')])),
    run(env([res('terraform_data.approved_change')], { planFingerprint: FIX.otherFingerprint })),
    run(env([res('terraform_data.other')])),
    run(env([res('terraform_data.approved_change', ['delete'])])),
    run(env([res('terraform_data.approved_change', ['forget'])])),
    run(env([res('terraform_data.approved_change')]), { contract: null }),
    run(env([res('terraform_data.approved_change')]), { approval: makeApproval({ trusted: true }) })
  ];
  for (const r of cases) {
    assert.ok(VERDICTS.includes(r.verdict), r.verdict);
    assert.ok(EVIDENCE_CODES.includes(r.code), r.code);
    assert.ok(Object.isFrozen(r));
  }
  assert.ok(Object.isFrozen(EVIDENCE_CODES));
  assert.equal(new Set(EVIDENCE_CODES).size, EVIDENCE_CODES.length);
});

test('decide never throws on hostile input and fails closed', () => {
  for (const args of [undefined, null, {}, { envelope: null }, { envelope: 5 }, { contract: {}, approval: {}, envelope: {} }]) {
    const r = decide(args ?? {});
    assert.equal(r.verdict, 'UNKNOWN');
  }
});

test('determinism: the same inputs give the same result', () => {
  const e = env([res('terraform_data.approved_change')]);
  assert.deepEqual(run(e), run(e));
});

test('seeded random plans: precedence UNKNOWN > BLOCKED > REAPPROVAL_REQUIRED > PASS always holds', () => {
  let seed = 12345;
  const rnd = () => {
    seed = (seed * 1103515245 + 12345) & 0x7fffffff;
    return seed / 0x7fffffff;
  };
  const addrs = ['terraform_data.approved_change', 'terraform_data.other', 'a.b', 'c.d'];
  const seqs = [['no-op'], ['create'], ['read'], ['update'], ['delete'], ['forget'], ['delete', 'create'], ['create', 'delete']];
  for (let i = 0; i < 300; i += 1) {
    const used = addrs.filter(() => rnd() < 0.5);
    if (used.length === 0) continue;
    const rc = used.sort().map((a) => res(a, seqs[Math.floor(rnd() * seqs.length)]));
    const changed = rnd() < 0.5;
    const e = makeEnvelope({ resource_changes: rc, planFingerprint: changed ? FIX.otherFingerprint : FIX.fingerprint });
    const r = run(e);
    const hasForget = rc.some((x) => x.change.actions[0] === 'forget');
    const live = rc.filter((x) => x.change.actions[0] !== 'no-op');
    const blocked = live.some((x) => x.address !== 'terraform_data.approved_change' || x.change.actions.includes('delete'));
    const expected = hasForget ? 'UNKNOWN' : blocked ? 'BLOCKED' : changed ? 'REAPPROVAL_REQUIRED' : 'PASS';
    assert.equal(r.verdict, expected, JSON.stringify(rc));
  }
});

test('verify.mjs and approve.mjs are not imported-for-modification: verdict module only reads them', () => {
  const src = readFileSync(new URL('../src/policy/evidenceVerdict.mjs', import.meta.url), 'utf8');
  assert.doesNotMatch(src, /\bfetch\s*\(|node:https?|@forge\/|kvs|\.set\(|\.delete\(|transact/);
  assert.match(src, /from '\.\/verify\.mjs'/);
});
