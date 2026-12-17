import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { evidenceTrigger, OUTPUT_KEYS } from '../src/resolvers/evidenceTrigger.mjs';
import { StorageFailure } from './_kvsMock.mjs';
import {
  makeWorld,
  approvedSeed,
  makeApproval,
  makeContract,
  makeEnvelope,
  bodyOf,
  NOW,
  FIX,
  RESOURCE,
  EVIDENCE_ENTITY,
  evidenceKeys
} from './_evidenceHarness.mjs';

const RUN = evidenceKeys.runKey(FIX.issueId, FIX.revision, '5555555555', '1');
const LATEST = evidenceKeys.latestKey(FIX.issueId, FIX.revision);
const res = (address, actions = ['update']) => ({ address, change: { actions } });
const key = (o) => o.out.outputKey;
const writesTo = (w) => w.kvs._writes.filter((x) => x.entityName === EVIDENCE_ENTITY).length;
const noEvidence = (w) => w.kvs.size(EVIDENCE_ENTITY) === 0;
const stored = (w) => w.kvs._cells.get(EVIDENCE_ENTITY)?.get(RUN);

// ---- verdict outputs --------------------------------------------------------
test('PASS: authenticated, in scope, approved fingerprint -> `pass`, durable row, pointer in the same commit', async () => {
  const w = makeWorld();
  const r = await w.submit();
  assert.equal(key(r), 'pass');
  const row = stored(w);
  assert.equal(row.verdict, 'PASS');
  assert.equal(row.verdictCode, 'NONE');
  assert.equal(row.evidenceAuthenticity, 'AUTHENTICATED_OIDC');
  assert.equal(row.approvalEvidenceLevel, 'PROVISIONAL');
  assert.equal(row.approvalTrusted, false);
  assert.equal(row.approvalFingerprint, FIX.fingerprint);
  assert.equal(row.planFingerprint, FIX.fingerprint);
  assert.equal(row.commitSha, FIX.sha);
  assert.equal(row.workflowSha, FIX.sha);
  assert.equal(row.issueId, FIX.issueId);
  assert.equal(row.contractRevision, FIX.revision);
  assert.equal(row.runId, '5555555555');
  assert.equal(row.eventName, 'push');
  assert.equal(row.envelopeDigest, r.envelope && (await import('../src/policy/evidenceEnvelope.mjs')).envelopeDigest(r.envelope));
  // pointer committed in the SAME transaction, as a distinct key
  const pointer = w.kvs._cells.get(EVIDENCE_ENTITY).get(LATEST);
  assert.equal(pointer.kind, 'LATEST');
  assert.equal(pointer.latestEvidenceId, row.evidenceId);
  assert.deepEqual(w.kvs._writes.map((x) => x.key), [RUN, LATEST]);
});

test('BLOCKED (out of scope), REAPPROVAL_REQUIRED and UNKNOWN (forget) are each stored and answered', async () => {
  const cases = [
    ['blocked', { resource_changes: [res(RESOURCE), res('terraform_data.zzz_other')] }, 'OUT_OF_SCOPE'],
    ['blocked', { resource_changes: [res(RESOURCE, ['delete'])] }, 'DESTRUCTIVE'],
    ['blocked', { resource_changes: [res(RESOURCE, ['delete', 'create'])] }, 'DESTRUCTIVE'],
    ['reapproval-required', { planFingerprint: FIX.otherFingerprint }, 'FINGERPRINT_CHANGED'],
    ['unknown', { resource_changes: [res(RESOURCE, ['forget'])] }, 'AMBIGUOUS_PLAN']
  ];
  for (const [expected, envelopeOverrides, code] of cases) {
    const w = makeWorld();
    const r = await w.submit({ envelopeOverrides });
    assert.equal(key(r), expected, code);
    assert.equal(stored(w).verdictCode, code);
    assert.equal(writesTo(w), 2, code);
  }
});

test('precedence is the verifier\'s: out of scope AND changed fingerprint is blocked', async () => {
  const w = makeWorld();
  const r = await w.submit({ envelopeOverrides: { resource_changes: [res('terraform_data.other')], planFingerprint: FIX.otherFingerprint } });
  assert.equal(key(r), 'blocked');
});

test('only the nine declared output keys are ever returned (an undeclared key would be HTTP 424)', async () => {
  assert.equal(OUTPUT_KEYS.length, 9);
  const w = makeWorld();
  const seen = new Set();
  const variants = [
    {}, { method: 'GET' }, { body: 'x' }, { headers: {} }, { claimOverrides: { repository_id: '1' } },
    { claimOverrides: { exp: NOW - 1000, iat: NOW - 1300 } },
    { envelopeOverrides: { planFingerprint: FIX.otherFingerprint } },
    { envelopeOverrides: { resource_changes: [res('terraform_data.zzz')] } },
    { envelopeOverrides: { issueId: '99999' } }
  ];
  for (const v of variants) seen.add(key(await w.submit(v)));
  for (const k of seen) assert.ok(OUTPUT_KEYS.includes(k), k);
});

// ---- no storage before authentication --------------------------------------
test('NO storage access before authentication: every auth failure performs zero reads and zero writes', async () => {
  const failures = {
    'GET method': { method: 'GET' },
    'PUT method': { method: 'PUT' },
    'no auth header': { headers: {} },
    'empty array header': { headers: { authorization: [] } },
    'two-element array header': { headers: { authorization: ['Bearer a.b.c', 'Bearer d.e.f'] } },
    'non-string header': { headers: { authorization: 5 } },
    'two keys differing in case': { headers: { Authorization: 'Bearer a.b.c', authorization: ['Bearer a.b.c'] } },
    'not Bearer': { headers: { authorization: ['Basic abc'] } },
    'garbage token': { headers: { authorization: ['Bearer not.a.jwt'] } },
    'alg none': { headerOverrides: { alg: 'none' } },
    'forbidden header jku': { headerOverrides: { jku: 'https://evil.example/jwks' } },
    'unknown kid': { headerOverrides: { kid: 'kid-unknown' } },
    'wrong issuer': { claimOverrides: { iss: 'https://evil.example' } },
    'wrong audience': { claimOverrides: { aud: `por:v1:sha256:${'0'.repeat(64)}` } },
    'expired': { claimOverrides: { iat: NOW - 1000, exp: NOW - 700, nbf: NOW - 1000 } },
    'lifetime too long': { claimOverrides: { exp: NOW + 361 } },
    'wrong repository': { claimOverrides: { repository_id: '1' } },
    'pull_request': { claimOverrides: { event_name: 'pull_request', ref: 'refs/pull/1/merge', ref_protected: 'false' } },
    'workflow_dispatch': { claimOverrides: { event_name: 'workflow_dispatch' } },
    'ref_protected false': { claimOverrides: { ref_protected: 'false' } },
    'ref_protected boolean': { claimOverrides: { ref_protected: true } },
    'wrong sha': { claimOverrides: { sha: FIX.otherSha } },
    'job_workflow_sha mismatch': { claimOverrides: { job_workflow_sha: FIX.otherSha } },
    'malformed body': { body: '{}' },
    'oversize body': { body: 'x'.repeat(163841) }
  };
  for (const [name, opts] of Object.entries(failures)) {
    const w = makeWorld();
    const reads = [];
    w.kvs.addFault(({ kind }) => { reads.push(kind); });
    const origEntity = w.kvs.entity.bind(w.kvs);
    let storageTouched = false;
    w.kvs.entity = (n) => { storageTouched = true; return origEntity(n); };
    w.kvs.get = async () => { storageTouched = true; };
    const r = await w.submit(opts);
    assert.ok(['malformed', 'unauthenticated', 'wrong-producer'].includes(key(r)), `${name}: ${key(r)}`);
    assert.equal(storageTouched, false, `${name}: storage was read`);
    assert.equal(reads.length, 0, name);
    assert.equal(w.kvs._writes.length, 0, name);
  }
});

test('failures map to the right output: malformed 400 / unauthenticated 401 / wrong-producer 403', async () => {
  const w = makeWorld();
  assert.equal(key(await w.submit({ method: 'GET' })), 'malformed');
  assert.equal(key(await w.submit({ body: 'x' })), 'malformed');
  assert.equal(key(await w.submit({ headers: {} })), 'unauthenticated');
  assert.equal(key(await w.submit({ headerOverrides: { kid: 'nope' } })), 'unauthenticated');
  assert.equal(key(await w.submit({ claimOverrides: { aud: 'x' } })), 'unauthenticated');
  assert.equal(key(await w.submit({ claimOverrides: { repository_id: '1' } })), 'wrong-producer');
  assert.equal(key(await w.submit({ claimOverrides: { event_name: 'pull_request' } })), 'wrong-producer');
  assert.equal(key(await w.submit({ claimOverrides: { ref_protected: 'false' } })), 'wrong-producer');
  assert.equal(w.kvs._writes.length, 0);
});

test('a signature from the wrong private key is unauthenticated (forged token)', async () => {
  const w = makeWorld();
  const { makeKeyPair } = await import('./_evidenceFixtures.mjs');
  const attacker = makeKeyPair(2048, w.key.kid); // same kid, different key
  const r = await w.submit({ signWith: attacker });
  assert.equal(key(r), 'unauthenticated');
  assert.equal(w.kvs._writes.length, 0);
});

test('a matching hash alone grants nothing: right fingerprint, no valid token -> no verdict, no row', async () => {
  const w = makeWorld();
  const { envelope } = w.request();
  for (const headers of [{}, { authorization: ['Bearer x.y.z'] }, { authorization: [''] }]) {
    const r = await evidenceTrigger({
      request: { method: 'POST', body: bodyOf(envelope), headers },
      configRaw: w.configRaw, contractStore: w.contractStore, evidenceStore: w.evidenceStore, now: () => NOW * 1000, logger: () => {}
    });
    assert.equal(r.outputKey, 'unauthenticated');
  }
  assert.equal(w.kvs._writes.length, 0);
});

test('body swap: a token minted for one envelope cannot authenticate another', async () => {
  const w = makeWorld();
  const a = w.request();
  const other = makeEnvelope({ issueId: '10002', resource_changes: [res(RESOURCE)] });
  const r = await evidenceTrigger({
    request: { method: 'POST', body: bodyOf(other), headers: a.req.headers },
    configRaw: w.configRaw, contractStore: w.contractStore, evidenceStore: w.evidenceStore, now: () => NOW * 1000, logger: () => {}
  });
  assert.equal(r.outputKey, 'unauthenticated');
  assert.equal(w.kvs._writes.length, 0);
});

test('request shape: observed lowercase one-element array works; a plain string and a mixed-case key also work', async () => {
  for (const mode of ['array', 'string', 'mixed-case-array', 'mixed-case-string']) {
    const w = makeWorld();
    const built = w.request();
    const value = `Bearer ${built.token}`;
    const headers =
      mode === 'array' ? { authorization: [value] } :
      mode === 'string' ? { authorization: value } :
      mode === 'mixed-case-array' ? { Authorization: [value] } : { AUTHORIZATION: value };
    const r = await evidenceTrigger({
      request: { method: 'POST', body: built.req.body, headers },
      configRaw: w.configRaw, contractStore: w.contractStore, evidenceStore: w.evidenceStore, now: () => NOW * 1000, logger: () => {}
    });
    assert.equal(r.outputKey, 'pass', mode);
  }
});

test('POST only and the body cap are enforced by the handler: 163,840 bytes passes the size gate, 163,841 does not', async () => {
  const w = makeWorld();
  assert.equal(key(await w.submit({ method: 'GET' })), 'malformed');
  assert.equal(key(await w.submit({ method: 'post' })), 'malformed');
  for (const method of [undefined, null, 5, '', 'HEAD', 'OPTIONS', 'DELETE']) {
    const built = w.request();
    const r = await evidenceTrigger({
      request: { method, body: built.req.body, headers: built.req.headers },
      configRaw: w.configRaw, contractStore: w.contractStore, evidenceStore: w.evidenceStore, now: () => NOW * 1000, logger: () => {}
    });
    assert.equal(r.outputKey, 'malformed', String(method));
  }
  // exactly 163,840 bytes reaches envelope validation (and fails there as MALFORMED), 163,841 fails at the cap
  assert.equal(key(await w.submit({ body: 'x'.repeat(163840) })), 'malformed');
  assert.equal(key(await w.submit({ body: 'x'.repeat(163841) })), 'malformed');
  // a request with NO body (or a non-string body) is rejected by the handler itself
  for (const body of [undefined, null, 5, {}, ['x']]) {
    const built = w.request();
    const r = await evidenceTrigger({
      request: { method: 'POST', body, headers: built.req.headers },
      configRaw: w.configRaw, contractStore: w.contractStore, evidenceStore: w.evidenceStore, now: () => NOW * 1000, logger: () => {}
    });
    assert.equal(r.outputKey, 'malformed', String(body));
  }
  assert.equal(w.kvs._writes.length, 0);
});

// ---- binding ---------------------------------------------------------------
test('binding rows 8 to 11: no approval, wrong revision, wrong issue are answered `unknown` and NEVER stored', async () => {
  const cases = {
    'no contract at all': { seed: { entities: {} } },
    'contract is a DRAFT': { seed: approvedSeed({ contract: makeContract({ status: 'DRAFT' }) }) },
    'approved contract but no approval record': { seed: approvedSeed({ approval: null }) },
    'revision mismatch (contract 4)': { seed: approvedSeed({ contract: makeContract({ revision: 4 }) }) },
    'approval claims TRUSTED': { seed: approvedSeed({ approval: makeApproval({ evidenceLevel: 'TRUSTED' }) }) },
    'approval trusted:true': { seed: approvedSeed({ approval: makeApproval({ trusted: true }) }) },
    'approval for another issue': { seed: approvedSeed({ approval: makeApproval({ issueId: '99999' }) }) },
    'malformed fingerprint on the approval': { seed: approvedSeed({ approval: makeApproval({ planFingerprint: 'nope' }) }) }
  };
  for (const [name, { seed }] of Object.entries(cases)) {
    const w = makeWorld({ seed });
    const r = await w.submit();
    assert.equal(key(r), 'unknown', name);
    assert.equal(noEvidence(w), true, name);
  }
});

test('wrong issue: evidence for an issue with no contract is unknown and stored nowhere', async () => {
  const w = makeWorld();
  const r = await w.submit({ envelopeOverrides: { issueId: '10002', resource_changes: [res(RESOURCE)] } });
  assert.equal(key(r), 'unknown');
  assert.equal(noEvidence(w), true);
});

test('wrong revision in the envelope: unknown, not stored', async () => {
  const w = makeWorld();
  const r = await w.submit({ envelopeOverrides: { contractRevision: 4, resource_changes: [res(RESOURCE)] } });
  assert.equal(key(r), 'unknown');
  assert.equal(noEvidence(w), true);
});

test('an unmigrated LEGACY draft is never treated as approved', async () => {
  const w = makeWorld({ seed: { legacy: { [`por:contract:v1:${FIX.issueId}`]: makeContract() } } });
  const r = await w.submit();
  assert.equal(key(r), 'unknown');
  assert.equal(noEvidence(w), true);
});

test('the commit binding: token sha must equal the envelope commitSha', async () => {
  const w = makeWorld();
  assert.equal(key(await w.submit({ envelopeOverrides: { commitSha: FIX.otherSha } , claimOverrides: { sha: FIX.sha } })), 'wrong-producer');
  assert.equal(noEvidence(w), true);
});

// ---- approval provenance ----------------------------------------------------
test('the contract and approval records are read, never written, and stay byte-identical', async () => {
  const w = makeWorld();
  const before = JSON.stringify({
    c: w.kvs._cells.get('change-contract'), a: w.kvs._cells.get('approval')
  }, (k, v) => (v instanceof Map ? [...v] : v));
  for (const opts of [{}, { envelopeOverrides: { planFingerprint: FIX.otherFingerprint } }, { envelopeOverrides: { resource_changes: [res('x.y')] } }]) {
    await w.submit(opts);
  }
  const after = JSON.stringify({
    c: w.kvs._cells.get('change-contract'), a: w.kvs._cells.get('approval')
  }, (k, v) => (v instanceof Map ? [...v] : v));
  assert.equal(after, before);
  assert.ok(w.kvs._writes.every((x) => x.entityName === EVIDENCE_ENTITY), 'only plan-evidence was written');
  const approval = w.kvs._cells.get('approval').get(`por:approval:v1:${FIX.issueId}:${FIX.revision}`);
  assert.equal(approval.evidenceLevel, 'PROVISIONAL');
  assert.equal(approval.trusted, false);
});

test('a PASS never claims the approval is trusted: stored provenance is PROVISIONAL / false', async () => {
  const w = makeWorld();
  await w.submit();
  const row = stored(w);
  assert.equal(row.approvalEvidenceLevel, 'PROVISIONAL');
  assert.equal(row.approvalTrusted, false);
  assert.equal(JSON.stringify(row).includes('"trusted":true'), false);
});

test('the handler source never writes to the contract or approval entities and claims no binary verification', () => {
  const src = readFileSync(new URL('../src/resolvers/evidenceTrigger.mjs', import.meta.url), 'utf8');
  const code = src.split('\n').filter((l) => !l.trim().startsWith('//')).join('\n');
  assert.doesNotMatch(code, /approveContract|saveContract|createFirstDraft|completeMigration|\.transact\(|kvs\./);
  assert.doesNotMatch(code, /\bfetch\s*\(|node:https?|@forge\/api|\.well-known/);
  assert.match(src, /does NOT mean OIDC\s*\n\/\/ independently verified the Terraform binary plan/);
});

// ---- idempotent retry and replay -------------------------------------------
test('identical retry: same stored verdict, NO second write', async () => {
  const w = makeWorld();
  const first = w.request();
  const call = () => evidenceTrigger({
    request: first.req, configRaw: w.configRaw, contractStore: w.contractStore,
    evidenceStore: w.evidenceStore, now: () => NOW * 1000, logger: () => {}
  });
  assert.equal((await call()).outputKey, 'pass');
  const writesAfterFirst = w.kvs._writes.length;
  const snapshot = JSON.stringify(w.kvs.snapshot());
  for (let i = 0; i < 5; i += 1) assert.equal((await call()).outputKey, 'pass');
  assert.equal(w.kvs._writes.length, writesAfterFirst);
  assert.equal(JSON.stringify(w.kvs.snapshot()), snapshot);
});

test('idempotent retry replays the STORED verdict, even after the approval changed', async () => {
  const w = makeWorld();
  const first = w.request();
  const call = () => evidenceTrigger({
    request: first.req, configRaw: w.configRaw, contractStore: w.contractStore,
    evidenceStore: w.evidenceStore, now: () => NOW * 1000, logger: () => {}
  });
  assert.equal((await call()).outputKey, 'pass');
  w.kvs._cells.get('approval').set(`por:approval:v1:${FIX.issueId}:${FIX.revision}`, makeApproval({ planFingerprint: FIX.otherFingerprint }));
  assert.equal((await call()).outputKey, 'pass'); // stored result, never recomputed
});

test('idempotent retry of a stored BLOCKED returns blocked', async () => {
  const w = makeWorld();
  const first = w.request({ envelopeOverrides: { resource_changes: [res('terraform_data.other')] } });
  const call = () => evidenceTrigger({
    request: first.req, configRaw: w.configRaw, contractStore: w.contractStore,
    evidenceStore: w.evidenceStore, now: () => NOW * 1000, logger: () => {}
  });
  assert.equal((await call()).outputKey, 'blocked');
  assert.equal((await call()).outputKey, 'blocked');
  assert.equal(writesTo(w), 2);
});

test('altered submission for an existing run attempt is replay-conflict and the stored row is untouched', async () => {
  const w = makeWorld();
  assert.equal(key(await w.submit()), 'pass');
  const before = JSON.stringify(w.kvs.snapshot());
  // same run id and attempt (the claim defaults), different body (a different plan)
  const r = await w.submit({ envelopeOverrides: { resource_changes: [res(RESOURCE), res('terraform_data.second')] } });
  assert.equal(key(r), 'replay-conflict');
  assert.equal(JSON.stringify(w.kvs.snapshot()), before);
  // also a different fingerprint
  const r2 = await w.submit({ envelopeOverrides: { planFingerprint: FIX.otherFingerprint } });
  assert.equal(key(r2), 'replay-conflict');
  assert.equal(JSON.stringify(w.kvs.snapshot()), before);
});

test('a new run attempt or a new run id is a NEW row; the old row stays', async () => {
  const w = makeWorld();
  assert.equal(key(await w.submit()), 'pass');
  assert.equal(key(await w.submit({ claimOverrides: { run_attempt: '2' } })), 'pass');
  assert.equal(key(await w.submit({ claimOverrides: { run_id: '6666666666' } })), 'pass');
  const rows = [...w.kvs._cells.get(EVIDENCE_ENTITY).keys()].filter((k) => k.startsWith('evidence:v1:'));
  assert.equal(rows.length, 3);
  assert.ok(stored(w));
});

test('the jti is audit only: a different jti for the same run attempt is still an idempotent retry', async () => {
  const w = makeWorld();
  assert.equal(key(await w.submit()), 'pass');
  const writes = w.kvs._writes.length;
  assert.equal(key(await w.submit({ claimOverrides: { jti: 'a-different-jti' } })), 'pass');
  assert.equal(w.kvs._writes.length, writes);
});

test('a captured request replayed with an EXPIRED token is unauthenticated (no stored-result leak)', async () => {
  const w = makeWorld();
  const first = w.request();
  const call = (nowMs) => evidenceTrigger({
    request: first.req, configRaw: w.configRaw, contractStore: w.contractStore,
    evidenceStore: w.evidenceStore, now: () => nowMs, logger: () => {}
  });
  assert.equal((await call(NOW * 1000)).outputKey, 'pass');
  assert.equal((await call((NOW + 1000) * 1000)).outputKey, 'unauthenticated');
});

// ---- concurrency ------------------------------------------------------------
test('concurrent identical submissions: exactly one row and one write; all callers get `pass`', async () => {
  const w = makeWorld();
  const built = w.request();
  const call = () => evidenceTrigger({
    request: built.req, configRaw: w.configRaw, contractStore: w.contractStore,
    evidenceStore: w.evidenceStore, now: () => NOW * 1000, logger: () => {}
  });
  const results = await Promise.all(Array.from({ length: 20 }, call));
  assert.deepEqual([...new Set(results.map((r) => r.outputKey))], ['pass']);
  assert.equal(w.kvs._writes.filter((x) => x.key === RUN).length, 1);
  assert.equal(w.kvs.size(EVIDENCE_ENTITY), 2);
});

test('concurrent DIFFERENT submissions for one run attempt: one winner, the rest conflict, no overwrite', async () => {
  const w = makeWorld();
  const a = w.request();
  const b = w.request({ envelopeOverrides: { resource_changes: [res(RESOURCE), res('terraform_data.b')] } });
  const c = w.request({ envelopeOverrides: { planFingerprint: FIX.otherFingerprint } });
  const call = (built) => evidenceTrigger({
    request: built.req, configRaw: w.configRaw, contractStore: w.contractStore,
    evidenceStore: w.evidenceStore, now: () => NOW * 1000, logger: () => {}
  });
  const results = await Promise.all([a, b, c, a, b, c, a, b, c].map(call));
  const keys = results.map((r) => r.outputKey);
  assert.equal(w.kvs._writes.filter((x) => x.key === RUN).length, 1);
  const winner = stored(w);
  // every caller either matches the winner's digest (and gets its verdict) or conflicts
  const winnerOutput = { PASS: 'pass', BLOCKED: 'blocked', REAPPROVAL_REQUIRED: 'reapproval-required', UNKNOWN: 'unknown' }[winner.verdict];
  for (const [i, built] of [a, b, c, a, b, c, a, b, c].entries()) {
    const sameBody = (await import('../src/policy/evidenceEnvelope.mjs')).envelopeDigest(built.envelope) === winner.envelopeDigest;
    assert.equal(keys[i], sameBody ? winnerOutput : 'replay-conflict', `caller ${i}`);
  }
});

test('race loser re-reads the winner: the conditional write fails AFTER the fast-path read missed', async () => {
  const w = makeWorld();
  const built = w.request();
  // Simulate the interleaving deterministically: another writer commits between
  // this caller's fast-path read and its transaction.
  let injected = false;
  const real = w.evidenceStore.recordEvidence;
  w.evidenceStore.recordEvidence = async (args) => {
    if (!injected) {
      injected = true;
      await real(args); // the "other" writer wins the race with the SAME body
    }
    return real(args); // this caller now loses with EXISTS
  };
  const r = await evidenceTrigger({
    request: built.req, configRaw: w.configRaw, contractStore: w.contractStore,
    evidenceStore: w.evidenceStore, now: () => NOW * 1000, logger: () => {}
  });
  assert.equal(r.outputKey, 'pass'); // answered from the winner's row (idempotent)
  assert.equal(w.kvs._writes.filter((x) => x.key === RUN).length, 1);
});

test('race loser with a DIFFERENT body gets replay-conflict', async () => {
  const w = makeWorld();
  const winner = w.request({ envelopeOverrides: { resource_changes: [res(RESOURCE), res('terraform_data.winner')] } });
  const loser = w.request();
  const real = w.evidenceStore.recordEvidence;
  let injected = false;
  w.evidenceStore.recordEvidence = async (args) => {
    if (!injected) {
      injected = true;
      await evidenceTrigger({
        request: winner.req, configRaw: w.configRaw, contractStore: w.contractStore,
        evidenceStore: { ...w.evidenceStore, recordEvidence: real }, now: () => NOW * 1000, logger: () => {}
      });
    }
    return real(args);
  };
  const r = await evidenceTrigger({
    request: loser.req, configRaw: w.configRaw, contractStore: w.contractStore,
    evidenceStore: w.evidenceStore, now: () => NOW * 1000, logger: () => {}
  });
  assert.equal(r.outputKey, 'replay-conflict');
  assert.equal(w.kvs._writes.filter((x) => x.key === RUN).length, 1);
});

test('race loser whose re-read FAILS answers unavailable, never a verdict', async () => {
  const w = makeWorld();
  const built = w.request();
  const real = w.evidenceStore.recordEvidence;
  w.evidenceStore.recordEvidence = async () => ({ ok: false, code: 'EXISTS' });
  w.evidenceStore.readEvidence = async () => { throw new StorageFailure(); };
  void real;
  const r = await evidenceTrigger({
    request: built.req, configRaw: w.configRaw, contractStore: w.contractStore,
    evidenceStore: w.evidenceStore, now: () => NOW * 1000, logger: () => {}
  });
  assert.equal(r.outputKey, 'unavailable');
});

// ---- fail closed ------------------------------------------------------------
test('missing or invalid configuration fails closed: `unavailable`, no storage', async () => {
  for (const config of [undefined, null, '', 'not json', '{}', JSON.stringify({ schemaVersion: 1 })]) {
    const w = makeWorld({ config });
    // makeWorld treats `undefined` as "use the default", so force the raw value
    const built = w.request();
    const r = await evidenceTrigger({
      request: built.req, configRaw: config, contractStore: w.contractStore,
      evidenceStore: w.evidenceStore, now: () => NOW * 1000, logger: () => {}
    });
    assert.equal(r.outputKey, 'unavailable', String(config));
    assert.equal(w.kvs._writes.length, 0);
  }
});

test('a config that allows workflow_dispatch or pull_request events is invalid -> unavailable', async () => {
  const { makeConfigJson } = await import('./_evidenceFixtures.mjs');
  for (const eventNames of [['push', 'workflow_dispatch'], ['pull_request'], ['pull_request_target']]) {
    const w = makeWorld();
    const r = await evidenceTrigger({
      request: w.request().req, configRaw: makeConfigJson(w.keys, { eventNames }), contractStore: w.contractStore,
      evidenceStore: w.evidenceStore, now: () => NOW * 1000, logger: () => {}
    });
    assert.equal(r.outputKey, 'unavailable');
  }
});

test('unknown signing key: unauthenticated, no live fetch, no other key is tried', async () => {
  const w = makeWorld({ keyCount: 2 });
  const outside = (await import('./_evidenceFixtures.mjs')).makeKeyPair(2048, 'kid-3');
  const r = await w.submit({ signWith: outside });
  assert.equal(key(r), 'unauthenticated');
  assert.equal(w.kvs._writes.length, 0);
  // the second pinned key works
  assert.equal(key(await w.submit({ signWith: w.keys[1] })), 'pass');
});

test('an expired pinned key (notAfter in the past) is not pinned', async () => {
  const w = makeWorld();
  const cfg = JSON.parse(w.configRaw);
  cfg.keys[0].notAfter = '2020-01-01';
  const built = w.request();
  const r = await evidenceTrigger({
    request: built.req, configRaw: JSON.stringify(cfg), contractStore: w.contractStore,
    evidenceStore: w.evidenceStore, now: () => NOW * 1000, logger: () => {}
  });
  assert.equal(r.outputKey, 'unauthenticated');
});

test('storage failures fail closed: every failing read or write answers unavailable and no verdict is reported', async () => {
  const modes = [
    ['evidence read', { entityGet: true }],
    ['transaction', { transact: true }]
  ];
  for (const [name, throwOn] of modes) {
    const w = makeWorld();
    w.kvs.setThrowOn(throwOn);
    const r = await w.submit();
    assert.equal(key(r), 'unavailable', name);
  }
});

test('a failing evidence WRITE never reports a verdict and stores nothing (verdict only after durable write)', async () => {
  for (const code of ['INTERNAL_ERROR', 'UNPROCESSABLE_ENTITY', 'RATE_LIMIT_EXCEEDED']) {
    const w = makeWorld();
    w.kvs.addFault(({ kind }) => (kind === 'transact' ? new StorageFailure(code, code === 'UNPROCESSABLE_ENTITY' ? 422 : 500) : undefined));
    const r = await w.submit();
    assert.equal(key(r), 'unavailable', code);
    assert.equal(noEvidence(w), true, code);
  }
});

test('contract and approval read failures answer unavailable', async () => {
  const w1 = makeWorld();
  w1.contractStore.readContract = async () => { throw new StorageFailure(); };
  assert.equal(key(await w1.submit()), 'unavailable');
  const w2 = makeWorld();
  w2.contractStore.readApproval = async () => { throw new StorageFailure(); };
  assert.equal(key(await w2.submit()), 'unavailable');
  assert.equal(noEvidence(w1) && noEvidence(w2), true);
});

test('an oversize evidence record (MALFORMED from the store) never becomes a verdict', async () => {
  const w = makeWorld();
  const real = w.evidenceStore.recordEvidence;
  w.evidenceStore.recordEvidence = async (a) => real({ ...a, record: { ...a.record, unexpected: 1 } });
  assert.equal(key(await w.submit()), 'unavailable');
  assert.equal(noEvidence(w), true);
});

test('an unexpected exception anywhere fails closed to unavailable', async () => {
  const w = makeWorld();
  w.contractStore.readContract = async () => { throw new TypeError('boom'); };
  assert.equal(key(await w.submit()), 'unavailable');
  const r = await evidenceTrigger({ request: undefined, configRaw: w.configRaw, contractStore: w.contractStore, evidenceStore: w.evidenceStore });
  assert.equal(r.outputKey, 'malformed');
  const r2 = await evidenceTrigger({});
  assert.ok(OUTPUT_KEYS.includes(r2.outputKey));
});

test('a storage row that is corrupt or has an unknown verdict is unavailable, never trusted', async () => {
  for (const row of [{ verdict: 'MAYBE', envelopeDigest: 'x' }, { verdict: 'PASS' }, 'x', 5]) {
    const w = makeWorld();
    w.kvs._cells.set(EVIDENCE_ENTITY, new Map([[RUN, row]]));
    assert.equal(key(await w.submit()), 'unavailable');
  }
});

test('responses carry only an outputKey: nothing derived from the request', async () => {
  const w = makeWorld();
  const r = await w.submit();
  assert.deepEqual(Object.keys(r.out), ['outputKey']);
  assert.equal(JSON.stringify(r.out).includes(FIX.issueId), false);
});

test('determinism: the same request twice (no storage change between) gives the same output key', async () => {
  const w = makeWorld();
  const built = w.request({ envelopeOverrides: { resource_changes: [res('terraform_data.other')] } });
  const call = () => evidenceTrigger({
    request: built.req, configRaw: w.configRaw, contractStore: w.contractStore,
    evidenceStore: w.evidenceStore, now: () => NOW * 1000, logger: () => {}
  });
  assert.equal((await call()).outputKey, (await call()).outputKey);
});

test('index.js wires the handler additively: the resolver export is kept and only the config variable is read', () => {
  const index = readFileSync(new URL('../src/index.js', import.meta.url), 'utf8');
  assert.match(index, /export \{ handler \} from '\.\/resolvers';/);
  assert.match(index, /export const evidenceHandler/);
  assert.match(index, /process\.env\.POR_TRUSTED_PRODUCERS/);
  assert.equal((index.match(/process\.env/g) || []).length, 1);
  assert.doesNotMatch(index, /fetch|http|console\./);
});
