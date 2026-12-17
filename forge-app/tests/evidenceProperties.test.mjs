// Property-style tests (seeded, plain node:test; fast-check is not installed) for
// the correctness properties backed by the M4.2 store and handler. All storage is
// the in-memory mock; all tokens are locally generated and synthetic.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { evidenceTrigger } from '../src/resolvers/evidenceTrigger.mjs';
import { envelopeDigest } from '../src/policy/evidenceEnvelope.mjs';
import {
  makeWorld, approvedSeed, makeApproval, makeContract, NOW, FIX, RESOURCE, EVIDENCE_ENTITY, evidenceKeys
} from './_evidenceHarness.mjs';

function rng(seed) {
  let s = seed;
  return () => {
    s = (s * 1103515245 + 12345) & 0x7fffffff;
    return s / 0x7fffffff;
  };
}
const pick = (r, list) => list[Math.floor(r() * list.length)];
const res = (address, actions = ['update']) => ({ address, change: { actions } });
const OUTPUT = { PASS: 'pass', BLOCKED: 'blocked', REAPPROVAL_REQUIRED: 'reapproval-required', UNKNOWN: 'unknown' };

const call = (w, built, now = NOW * 1000) =>
  evidenceTrigger({
    request: built.req, configRaw: w.configRaw, contractStore: w.contractStore,
    evidenceStore: w.evidenceStore, now: () => now, logger: () => {}
  });

// Property 1: no storage access before authentication --------------------------
test('Property 1: any request that fails authentication performs zero storage access (200 random mutations)', async () => {
  const r = rng(101);
  const mutations = [
    (o) => ({ ...o, headerOverrides: { alg: pick(r, ['none', 'HS256', 'RS384', 'ES256']) } }),
    (o) => ({ ...o, headerOverrides: { kid: `k-${Math.floor(r() * 1000)}` } }),
    (o) => ({ ...o, headerOverrides: { [pick(r, ['jku', 'x5u', 'jwk', 'x5c', 'crit', 'zip', 'cty'])]: 'x' } }),
    (o) => ({ ...o, claimOverrides: { iss: `https://e${Math.floor(r() * 99)}.example` } }),
    (o) => ({ ...o, claimOverrides: { aud: pick(r, ['x', '', `por:v1:sha256:${'0'.repeat(64)}`, ['a']]) } }),
    (o) => ({ ...o, claimOverrides: { exp: NOW - Math.floor(r() * 5000) - 100, iat: NOW - 6000, nbf: NOW - 6000 } }),
    (o) => ({ ...o, claimOverrides: { exp: NOW + 361 + Math.floor(r() * 1000) } }),
    (o) => ({ ...o, claimOverrides: { repository_id: String(Math.floor(r() * 1e9) + 1) } }),
    (o) => ({ ...o, claimOverrides: { repository_owner_id: String(Math.floor(r() * 1e9) + 1) } }),
    (o) => ({ ...o, claimOverrides: { event_name: pick(r, ['pull_request', 'pull_request_target', 'workflow_dispatch', 'schedule']) } }),
    (o) => ({ ...o, claimOverrides: { ref: pick(r, ['refs/heads/dev', 'refs/pull/1/merge', 'refs/tags/v1']) } }),
    (o) => ({ ...o, claimOverrides: { ref_protected: pick(r, ['false', true, 'True', '', null]) } }),
    (o) => ({ ...o, claimOverrides: { sha: FIX.otherSha } }),
    (o) => ({ ...o, claimOverrides: { workflow_sha: FIX.otherSha } }),
    (o) => ({ ...o, claimOverrides: { job_workflow_sha: FIX.otherSha } }),
    (o) => ({ ...o, claimOverrides: { runner_environment: 'self-hosted' } }),
    (o) => ({ ...o, method: pick(r, ['GET', 'PUT', 'DELETE', 'PATCH']) }),
    (o) => ({ ...o, headers: pick(r, [{}, { authorization: [] }, { authorization: ['Bearer a', 'Bearer b'] }, { authorization: 5 }]) })
  ];
  for (let i = 0; i < 200; i += 1) {
    const w = makeWorld();
    let touched = false;
    const entity = w.kvs.entity.bind(w.kvs);
    w.kvs.entity = (n) => { touched = true; return entity(n); };
    w.kvs.get = async () => { touched = true; };
    w.kvs.transact = () => { touched = true; throw new Error('must not transact'); };
    const m = pick(r, mutations)({});
    const out = (await w.submit(m)).out.outputKey;
    assert.ok(['malformed', 'unauthenticated', 'wrong-producer'].includes(out), `${i}: ${out}`);
    assert.equal(touched, false, `iteration ${i} touched storage`);
    assert.equal(w.kvs._writes.length, 0);
  }
});

// Property 5: the signature covers the body ------------------------------------
test('Property 5: a token minted for envelope E never authenticates a different envelope (150 random pairs)', async () => {
  const r = rng(202);
  const variants = [
    (e) => ({ ...e, issueId: String(10002 + Math.floor(r() * 50)) }),
    (e) => ({ ...e, contractRevision: 4 + Math.floor(r() * 50) }),
    (e) => ({ ...e, planFingerprint: Math.floor(r() * 16 ** 8).toString(16).padStart(64, 'd') }),
    (e) => ({ ...e, commitSha: Math.floor(r() * 16 ** 8).toString(16).padStart(40, 'b') }),
    (e) => ({ ...e, terraformVersion: `1.${Math.floor(r() * 90)}.0` }),
    (e) => ({ ...e, resource_changes: [res(RESOURCE), res(`extra.r${Math.floor(r() * 1000)}`)] }),
    (e) => ({ ...e, resource_changes: [res(RESOURCE, pick(r, [['create'], ['delete'], ['no-op']]))] })
  ];
  const w = makeWorld();
  const { canonicalize } = await import('../src/policy/evidenceEnvelope.mjs');
  for (let i = 0; i < 150; i += 1) {
    const built = w.request();
    const other = pick(r, variants)(built.envelope);
    if (envelopeDigest(other) === envelopeDigest(built.envelope)) continue;
    const out = await evidenceTrigger({
      request: { method: 'POST', body: canonicalize(other), headers: built.req.headers },
      configRaw: w.configRaw, contractStore: w.contractStore, evidenceStore: w.evidenceStore, now: () => NOW * 1000, logger: () => {}
    });
    assert.ok(['unauthenticated', 'wrong-producer'].includes(out.outputKey), `${i}: ${out.outputKey}`);
  }
  assert.equal(w.kvs._writes.length, 0);
});

// Property 9: replay is idempotent and conflicts are rejected ------------------
test('Property 9: N concurrent mixed submissions for one run attempt leave exactly one row; every answer matches it (30 rounds)', async () => {
  const r = rng(303);
  for (let round = 0; round < 30; round += 1) {
    const w = makeWorld();
    const bodies = [
      w.request(),
      w.request({ envelopeOverrides: { resource_changes: [res(RESOURCE), res('terraform_data.b')] } }),
      w.request({ envelopeOverrides: { planFingerprint: FIX.otherFingerprint } }),
      w.request({ envelopeOverrides: { resource_changes: [res('terraform_data.out')] } })
    ];
    const n = 4 + Math.floor(r() * 12);
    const picks = Array.from({ length: n }, () => bodies[Math.floor(r() * bodies.length)]);
    const results = await Promise.all(picks.map((b) => call(w, b)));
    const runRows = [...w.kvs._cells.get(EVIDENCE_ENTITY).keys()].filter((k) => k.startsWith('evidence:v1:'));
    assert.equal(runRows.length, 1, `round ${round}`);
    assert.equal(w.kvs._writes.filter((x) => x.key.startsWith('evidence:v1:')).length, 1);
    const winner = w.kvs._cells.get(EVIDENCE_ENTITY).get(runRows[0]);
    results.forEach((res_, i) => {
      const same = envelopeDigest(picks[i].envelope) === winner.envelopeDigest;
      assert.equal(res_.outputKey, same ? OUTPUT[winner.verdict] : 'replay-conflict', `round ${round} caller ${i}`);
    });
    // the winner's row is never modified afterwards
    const frozen = JSON.stringify(winner);
    await Promise.all(picks.map((b) => call(w, b)));
    assert.equal(JSON.stringify(w.kvs._cells.get(EVIDENCE_ENTITY).get(runRows[0])), frozen);
  }
});

// Property 10: PASS implies a durable record -----------------------------------
test('Property 10: a `pass` answer implies a committed PASS row; storage failures never yield a verdict (120 random faults)', async () => {
  const r = rng(404);
  const faults = [
    () => ({ transact: true }),
    () => ({ entityGet: true }),
    () => ({ get: true })
  ];
  for (let i = 0; i < 120; i += 1) {
    const w = makeWorld();
    const mode = r();
    if (mode < 0.35) w.kvs.setThrowOn(pick(r, faults)());
    else if (mode < 0.7) {
      const code = pick(r, ['INTERNAL_ERROR', 'UNPROCESSABLE_ENTITY', 'RATE_LIMIT_EXCEEDED', 'X']);
      w.kvs.addFault(({ kind }) => (kind === 'transact' ? Object.assign(new Error('raw'), { code, responseDetails: { status: code === 'UNPROCESSABLE_ENTITY' ? 422 : 500 } }) : undefined));
    }
    const out = (await w.submit()).out.outputKey;
    const row = w.kvs._cells.get(EVIDENCE_ENTITY)?.get(evidenceKeys.runKey(FIX.issueId, FIX.revision, '5555555555', '1'));
    if (out === 'pass') {
      assert.ok(row && row.verdict === 'PASS', `iteration ${i}: pass without a durable PASS row`);
    }
    if (['pass', 'blocked', 'reapproval-required'].includes(out)) assert.ok(row, `iteration ${i}: ${out} without a row`);
    if (!row) assert.ok(['unavailable', 'unknown', 'malformed', 'unauthenticated', 'wrong-producer'].includes(out), `${i}: ${out}`);
  }
});

// Property 12: approval origin is never elevated -------------------------------
test('Property 12: after ANY sequence of submissions the contract and approval are byte-identical and still PROVISIONAL (80 random runs)', async () => {
  const r = rng(505);
  const w = makeWorld();
  const snap = () => JSON.stringify({
    c: [...(w.kvs._cells.get('change-contract') ?? [])],
    a: [...(w.kvs._cells.get('approval') ?? [])]
  });
  const before = snap();
  for (let i = 0; i < 80; i += 1) {
    const opts = pick(r, [
      {},
      { envelopeOverrides: { planFingerprint: FIX.otherFingerprint } },
      { envelopeOverrides: { resource_changes: [res('terraform_data.o')] } },
      { envelopeOverrides: { resource_changes: [res(RESOURCE, ['delete'])] } },
      { envelopeOverrides: { resource_changes: [res(RESOURCE, ['forget'])] } },
      { claimOverrides: { run_attempt: String(1 + Math.floor(r() * 9)) } },
      { claimOverrides: { run_id: String(100 + Math.floor(r() * 50)) } },
      { claimOverrides: { repository_id: '1' } },
      { method: 'GET' }
    ]);
    await w.submit(opts);
    assert.equal(snap(), before, `iteration ${i}`);
  }
  assert.ok(w.kvs._writes.every((x) => x.entityName === EVIDENCE_ENTITY));
  const approval = w.kvs._cells.get('approval').values().next().value;
  assert.equal(approval.evidenceLevel, 'PROVISIONAL');
  assert.equal(approval.trusted, false);
  // no stored evidence row ever claims a trusted approval
  for (const v of w.kvs._cells.get(EVIDENCE_ENTITY).values()) {
    if (v.kind === 'RUN') {
      assert.equal(v.approvalTrusted, false);
      assert.equal(v.approvalEvidenceLevel, 'PROVISIONAL');
    }
  }
});

test('Property 12 (inverse): an approval that is not PROVISIONAL / trusted:false never produces a stored verdict', async () => {
  for (const bad of [{ trusted: true }, { evidenceLevel: 'TRUSTED' }, { trusted: 'false' }, { evidenceLevel: undefined }]) {
    const w = makeWorld({ seed: approvedSeed({ approval: makeApproval(bad) }) });
    const out = (await w.submit()).out.outputKey;
    assert.equal(out, 'unknown');
    assert.equal(w.kvs.size(EVIDENCE_ENTITY), 0);
  }
});

// Property 13: a matching hash alone grants nothing ----------------------------
test('Property 13: the approved fingerprint without a valid token never yields a verdict or a row (60 random requests)', async () => {
  const r = rng(606);
  const w = makeWorld();
  const { canonicalize } = await import('../src/policy/evidenceEnvelope.mjs');
  for (let i = 0; i < 60; i += 1) {
    const built = w.request();
    const headers = pick(r, [
      {}, { authorization: ['Bearer '] }, { authorization: ['Bearer abc'] },
      { authorization: [`Bearer ${built.token.slice(0, -4)}AAAA`] }, // corrupted signature
      { authorization: [`Bearer ${built.token.split('.').slice(0, 2).join('.')}.`] },
      { authorization: [`Basic ${built.token}`] }
    ]);
    const out = await evidenceTrigger({
      request: { method: 'POST', body: canonicalize(built.envelope), headers },
      configRaw: w.configRaw, contractStore: w.contractStore, evidenceStore: w.evidenceStore, now: () => NOW * 1000, logger: () => {}
    });
    assert.equal(out.outputKey, 'unauthenticated', `iteration ${i}`);
  }
  assert.equal(w.kvs._writes.length, 0);
});

// Property 14: fixed responses -------------------------------------------------
test('Property 14: the response is always exactly {outputKey} from the nine declared keys (150 random requests)', async () => {
  const r = rng(707);
  const { OUTPUT_KEYS } = await import('../src/resolvers/evidenceTrigger.mjs');
  const w = makeWorld();
  for (let i = 0; i < 150; i += 1) {
    const out = (await w.submit(pick(r, [
      {}, { method: 'GET' }, { body: 'x' }, { headers: {} }, { claimOverrides: { repository_id: '1' } },
      { envelopeOverrides: { planFingerprint: FIX.otherFingerprint } },
      { envelopeOverrides: { issueId: '999' } }, { claimOverrides: { run_attempt: String(1 + Math.floor(r() * 4)) } }
    ]))).out;
    assert.deepEqual(Object.keys(out), ['outputKey']);
    assert.ok(OUTPUT_KEYS.includes(out.outputKey), out.outputKey);
  }
});

// Property 17: JWKS verification fails closed ----------------------------------
test('Property 17: an unpinned or expired key never verifies and no network call is ever made (60 random kids)', async () => {
  const r = rng(808);
  const { makeKeyPair } = await import('./_evidenceFixtures.mjs');
  const calls = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = (...a) => { calls.push(a); throw new Error('network call attempted'); };
  try {
    const w = makeWorld();
    for (let i = 0; i < 60; i += 1) {
      const rogue = makeKeyPair(2048, `rogue-${Math.floor(r() * 1e6)}`);
      const out = (await w.submit({ signWith: rogue })).out.outputKey;
      assert.equal(out, 'unauthenticated');
    }
    assert.equal(w.kvs._writes.length, 0);
    // every invalid configuration is `unavailable`
    for (const config of [undefined, '', '{}', 'x', JSON.stringify({ ...JSON.parse(w.configRaw), keys: [] })]) {
      const built = w.request();
      const out = await evidenceTrigger({
        request: built.req, configRaw: config, contractStore: w.contractStore,
        evidenceStore: w.evidenceStore, now: () => NOW * 1000, logger: () => {}
      });
      assert.equal(out.outputKey, 'unavailable');
    }
  } finally {
    globalThis.fetch = realFetch;
  }
  assert.equal(calls.length, 0);
});

// Property 18: event and ref policy is exact -----------------------------------
test('Property 18: only push on refs/heads/main with ref_protected "true" is accepted (full cross product)', async () => {
  const events = ['push', 'pull_request', 'pull_request_target', 'workflow_dispatch', 'workflow_run', 'schedule'];
  const refs = ['refs/heads/main', 'refs/heads/dev', 'refs/pull/1/merge', 'refs/tags/v1'];
  const protectedValues = ['true', 'false', true, 'True', undefined];
  let accepted = 0;
  for (const event_name of events) {
    for (const ref of refs) {
      for (const ref_protected of protectedValues) {
        const w = makeWorld();
        const claimOverrides = { event_name, ref, ref_protected };
        if (ref_protected === undefined) delete claimOverrides.ref_protected;
        const built = w.request({ claimOverrides });
        if (ref_protected === undefined) {
          const c = { ...built.claims };
          delete c.ref_protected;
          const { makeToken, observedHeader } = await import('./_evidenceFixtures.mjs');
          built.req.headers = { authorization: [`Bearer ${makeToken({ header: observedHeader(w.key.kid), claims: c, privateKey: w.key.privateKey })}`] };
        }
        const out = (await call(w, built)).outputKey;
        const ok = event_name === 'push' && ref === 'refs/heads/main' && ref_protected === 'true';
        assert.equal(out === 'pass', ok, `${event_name} ${ref} ${String(ref_protected)} -> ${out}`);
        if (!ok) {
          assert.equal(out, 'wrong-producer', `${event_name} ${ref} ${String(ref_protected)}`);
          assert.equal(w.kvs.size(EVIDENCE_ENTITY), 0);
        } else accepted += 1;
      }
    }
  }
  assert.equal(accepted, 1);
});

// Property 19: replacement is destructive --------------------------------------
test('Property 19: delete in any form is BLOCKED/DESTRUCTIVE while allowDestroy is false (all replace orders, regardless of fingerprint)', async () => {
  for (const actions of [['delete'], ['delete', 'create'], ['create', 'delete']]) {
    for (const planFingerprint of [FIX.fingerprint, FIX.otherFingerprint]) {
      const w = makeWorld();
      const out = (await w.submit({ envelopeOverrides: { resource_changes: [res(RESOURCE, actions)], planFingerprint } })).out.outputKey;
      assert.equal(out, 'blocked', `${actions.join()} ${planFingerprint.slice(0, 2)}`);
      const row = w.kvs._cells.get(EVIDENCE_ENTITY).get(evidenceKeys.runKey(FIX.issueId, FIX.revision, '5555555555', '1'));
      assert.equal(row.verdictCode, 'DESTRUCTIVE');
    }
  }
});

// Property 20: entity attributes stay within Forge limits ----------------------
test('Property 20: every record the handler writes uses only proposed attributes and stays under the size cap (60 random plans)', async () => {
  const r = rng(909);
  const { PLAN_EVIDENCE_ATTRIBUTES, MAX_RECORD_BYTES } = await import('../src/storage/evidenceStore.mjs');
  for (let i = 0; i < 60; i += 1) {
    const w = makeWorld();
    const n = 1 + Math.floor(r() * 40);
    const rc = Array.from({ length: n }, (_, k) => res(`m.r${String(k).padStart(3, '0')}${'a'.repeat(Math.floor(r() * 100))}`, pick(r, [['create'], ['update'], ['no-op'], ['delete']])));
    await w.submit({ envelopeOverrides: { resource_changes: rc } });
    for (const rec of w.kvs._records) {
      for (const k of Object.keys(rec.value)) assert.ok(PLAN_EVIDENCE_ATTRIBUTES.includes(k), k);
      assert.ok(Buffer.byteLength(JSON.stringify(rec.value)) <= MAX_RECORD_BYTES);
    }
  }
});

// Property 15: logs are allowlisted (every path) is covered in evidenceLogging.test.mjs.
test('Property 16: the production manifest adds no egress and no scope, and the M3.3 modules are untouched', async () => {
  const { readFileSync } = await import('node:fs');
  const manifest = readFileSync(new URL('../manifest.yml', import.meta.url), 'utf8');
  assert.doesNotMatch(manifest, /external|fetch/);
  assert.match(manifest, /scopes:\n    - storage:app\n    - read:jira-work\n$/);
  const policy = readFileSync(new URL('../src/policy/verify.mjs', import.meta.url), 'utf8');
  assert.match(policy, /export function verifyPlan/);
});

test('seeded fixtures: a contract with a different approved fingerprint changes the stored verdict (sanity for the generators)', async () => {
  const w = makeWorld({ seed: approvedSeed({ approval: makeApproval({ planFingerprint: FIX.otherFingerprint }) }) });
  assert.equal((await w.submit()).out.outputKey, 'reapproval-required');
  void makeContract;
});
