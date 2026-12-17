import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { loadTrustedProducers, MAX_CONFIG_BYTES } from '../src/policy/jwks.mjs';

// The committed example is a FIXTURE with placeholder values. It is never read at
// runtime. The real value is set by the owner with `forge variables set`.

const raw = readFileSync(new URL('../config/trusted-producers.example.json', import.meta.url), 'utf8');

test('the example config loads with the real loader and stays under the variable limit', () => {
  assert.ok(Buffer.byteLength(raw) <= MAX_CONFIG_BYTES);
  const c = loadTrustedProducers(raw);
  assert.deepEqual([...c.eventNames], ['push']);
  assert.deepEqual([...c.refs], ['refs/heads/main']);
  assert.equal(c.requireRefProtected, true);
  assert.equal(c.runnerEnvironment, 'github-hosted');
  assert.deepEqual([c.clockSkewSeconds, c.maxTokenAgeSeconds, c.maxTokenLifetimeSeconds], [60, 300, 360]);
});

test('the example holds placeholders only: no real ids, repository, workflow path or key', () => {
  assert.doesNotMatch(raw, /1489095680|52810378|prabhakaran/);
  assert.match(raw, /OWNER\/REPO/);
  assert.match(raw, /EXAMPLE-KID/);
  assert.doesNotMatch(raw, /"(d|p|q|dp|dq|qi|x5c|x5t)"/);
  const c = JSON.parse(raw);
  assert.equal(c.keys.length, 1);
  assert.match(c.keys[0].n, /^(q6ur)+q6urw?$|^[A-Za-z0-9_-]+$/);
});

test('the example declares every field the loader requires', () => {
  const c = JSON.parse(raw);
  for (const key of [
    'schemaVersion', 'pinnedAt', 'issuer', 'audiencePrefix', 'keySetVersion', 'repositoryId',
    'repositoryOwnerId', 'workflowRefs', 'refs', 'jobWorkflowRefs', 'eventNames',
    'requireRefProtected', 'runnerEnvironment', 'clockSkewSeconds', 'maxTokenAgeSeconds',
    'maxTokenLifetimeSeconds', 'keys'
  ]) assert.ok(Object.hasOwn(c, key), key);
});

test('weakening the example by one field is rejected by the loader', () => {
  const c = JSON.parse(raw);
  const variants = [
    { ...c, eventNames: ['push', 'workflow_dispatch'] },
    { ...c, requireRefProtected: false },
    { ...c, refs: ['refs/heads/main', 'refs/heads/dev'] },
    { ...c, maxTokenAgeSeconds: 301 },
    { ...c, maxTokenLifetimeSeconds: 361 },
    { ...c, clockSkewSeconds: 61 },
    { ...c, runnerEnvironment: 'self-hosted' }
  ];
  for (const v of variants) assert.throws(() => loadTrustedProducers(JSON.stringify(v)));
});
