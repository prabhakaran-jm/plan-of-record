import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { MANIFEST_TEXT } from './_manifest.mjs';
import { OUTPUT_KEYS } from '../src/resolvers/evidenceTrigger.mjs';

// Static checks of the production manifest for the M4 static web trigger. These
// prove OUR declaration matches OUR handler. `forge lint` (run separately) checks
// the manifest against the platform schema.

const DESIGN_TABLE = Object.freeze({
  pass: [200, '{"verdict":"PASS"}'],
  blocked: [403, '{"verdict":"BLOCKED"}'],
  'reapproval-required': [409, '{"verdict":"REAPPROVAL_REQUIRED"}'],
  unknown: [422, '{"verdict":"UNKNOWN"}'],
  unauthenticated: [401, '{"error":"UNAUTHENTICATED"}'],
  'wrong-producer': [403, '{"error":"WRONG_PRODUCER"}'],
  malformed: [400, '{"error":"MALFORMED"}'],
  'replay-conflict': [409, '{"error":"REPLAY_CONFLICT"}'],
  unavailable: [503, '{"error":"UNAVAILABLE"}']
});

// The webtrigger block, parsed without a YAML dependency (fixed, simple shape).
function webtriggerBlock() {
  const start = MANIFEST_TEXT.indexOf('\n  webtrigger:\n');
  assert.ok(start >= 0, 'a webtrigger module is declared');
  const rest = MANIFEST_TEXT.slice(start + 1);
  const end = rest.search(/\n  function:\n/);
  return end === -1 ? rest : rest.slice(0, end);
}

function outputs() {
  const out = [];
  let current;
  for (const line of webtriggerBlock().split('\n')) {
    const key = line.match(/^ {10}- key: (\S+)\s*$/);
    const code = line.match(/^ {12}statusCode: (\d+)\s*$/);
    const type = line.match(/^ {12}contentType: (\S+)\s*$/);
    const body = line.match(/^ {12}body: '(.*)'\s*$/);
    if (key) { current = { key: key[1] }; out.push(current); }
    else if (current && code) current.statusCode = Number(code[1]);
    else if (current && type) current.contentType = type[1];
    else if (current && body) current.body = body[1];
  }
  return out;
}

test('exactly one webtrigger module is declared, and it is static', () => {
  const block = webtriggerBlock();
  assert.equal((block.match(/^ {4}- key: /gm) || []).length, 1);
  assert.match(block, /^ {4}- key: plan-evidence-trigger$/m);
  assert.match(block, /^ {6}function: evidence-trigger$/m);
  assert.match(block, /^ {8}type: static$/m);
  assert.doesNotMatch(block, /type: dynamic/);
});

test('the outputs are exactly the nine handler output keys, in the design table', () => {
  const declared = outputs();
  assert.deepEqual(declared.map((o) => o.key).sort(), [...OUTPUT_KEYS].sort());
  assert.equal(declared.length, 9);
  assert.equal(new Set(declared.map((o) => o.key)).size, 9);
});

test('every output maps to its fixed status, content type and body', () => {
  for (const o of outputs()) {
    const [status, body] = DESIGN_TABLE[o.key];
    assert.equal(o.statusCode, status, `${o.key} status`);
    assert.equal(o.body, body, `${o.key} body`);
    assert.equal(o.contentType, 'application/json', `${o.key} content type`);
    assert.doesNotThrow(() => JSON.parse(o.body), `${o.key} body is JSON`);
  }
});

test('only the pass output is 200, so CI fails on every other answer', () => {
  const ok = outputs().filter((o) => o.statusCode === 200).map((o) => o.key);
  assert.deepEqual(ok, ['pass']);
});

test('the trigger function is registered and resolves to an index.js export', () => {
  assert.match(MANIFEST_TEXT, /- key: evidence-trigger\n\s+handler: index\.evidenceHandler\n/);
  assert.match(MANIFEST_TEXT, /- key: resolver\n\s+handler: index\.handler\n/);
  const index = readFileSync(new URL('../src/index.js', import.meta.url), 'utf8');
  assert.match(index, /export const evidenceHandler\b/);
});

test('no egress: no external permission, no fetch, no remote, no dynamic trigger', () => {
  assert.doesNotMatch(MANIFEST_TEXT, /\bexternal\b/);
  assert.doesNotMatch(MANIFEST_TEXT, /\bfetch\b/);
  assert.doesNotMatch(MANIFEST_TEXT, /\bremotes?:/);
  assert.doesNotMatch(MANIFEST_TEXT, /type: dynamic/);
});

test('scopes are unchanged: storage:app and read:jira-work only', () => {
  assert.match(MANIFEST_TEXT, /permissions:\n {2}scopes:\n {4}- storage:app\n {4}- read:jira-work\n$/);
  assert.equal((MANIFEST_TEXT.match(/^ {4}- \S+:\S+\s*$/gm) || []).filter((l) => /:/.test(l) && /(storage|read|write|manage):/.test(l)).length, 2);
});

test('the existing issue panel module and its resolver are unchanged', () => {
  assert.match(MANIFEST_TEXT, /jira:issuePanel:\n {4}- key: plan-of-record-hello-world-issue-panel\n {6}resource: main\n {6}resolver:\n {8}function: resolver\n/);
  assert.match(MANIFEST_TEXT, /resources:\n {2}- key: main\n {4}path: src\/frontend\/index\.jsx\n/);
});

test('the app id and runtime are unchanged', () => {
  assert.match(MANIFEST_TEXT, /id: ari:cloud:ecosystem::app\/9f42587b-ad27-4434-8ddb-3d97db3a01b5/);
  assert.match(MANIFEST_TEXT, /name: nodejs24\.x/);
});

test('three entities are declared, none with an index', () => {
  const names = [...MANIFEST_TEXT.matchAll(/^ {6}- name: (\S+)\s*$/gm)].map((m) => m[1]);
  assert.deepEqual(names, ['change-contract', 'approval', 'plan-evidence']);
  assert.equal(/\n\s+indexes:/.test(MANIFEST_TEXT), false);
});
