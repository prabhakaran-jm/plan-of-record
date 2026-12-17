// Test helper: read the Custom Entity declarations out of manifest.yml and check
// values against the DOCUMENTED type rules. No YAML dependency: the storage block
// has a fixed, simple shape (entity name, `attributes:`, `<name>:` + `type:`).
//
// Documented rules (Atlassian "Defining Custom Entities" / "Storing data in custom
// entities"):
//   string   free-form UTF-8, at least one non-whitespace character, not empty
//   integer  32-bit signed
//   float    finite number (not used here)
//   boolean  true | false
//   any      string | integer | float | boolean | object | array
// A stored value must match its declared type; null is not a supported value.
//
// These are our reading of the docs, not a guarantee about the live service.

import { readFileSync } from 'node:fs';

export const MANIFEST_TEXT = readFileSync(new URL('../manifest.yml', import.meta.url), 'utf8');

export const INT32_MIN = -2147483648;
export const INT32_MAX = 2147483647;

function entityBlock(name) {
  const start = MANIFEST_TEXT.indexOf(`- name: ${name}`);
  if (start < 0) throw new Error(`entity ${name} is not declared`);
  const rest = MANIFEST_TEXT.slice(start + 1);
  const next = rest.search(/\n\s+- name: /);
  const block = next === -1 ? MANIFEST_TEXT.slice(start) : MANIFEST_TEXT.slice(start, start + 1 + next);
  const stop = block.search(/\npermissions:/);
  return stop === -1 ? block : block.slice(0, stop);
}

/** { attributeName: type } for one entity, in manifest order. */
export function declaredAttributes(name) {
  const out = {};
  let current;
  for (const line of entityBlock(name).split('\n')) {
    const attr = line.match(/^\s{10}(\w+):\s*$/);
    const type = line.match(/^\s{12}type:\s*(\w+)\s*$/);
    if (attr) current = attr[1];
    else if (type && current) out[current] = type[1];
  }
  return out;
}

export const ENTITY_NAMES = Object.freeze(['change-contract', 'approval']);

/** { 'plan-evidence': { attribute: type } } (M4). Kept apart from the M3.3 schema. */
export function evidenceSchema() {
  return { 'plan-evidence': declaredAttributes('plan-evidence') };
}

/** { entityName: { attribute: type } } for every declared entity. */
export function declaredSchema() {
  return Object.fromEntries(ENTITY_NAMES.map((n) => [n, declaredAttributes(n)]));
}

/** Why a value does not satisfy a declared type, or null when it does. */
export function typeViolation(type, value) {
  if (value === null) return 'null is not a supported value';
  if (value === undefined) return 'undefined is not a stored value';
  switch (type) {
    case 'string':
      if (typeof value !== 'string') return 'expected string';
      if (value.trim().length === 0) return 'string must contain a non-whitespace character';
      return null;
    case 'integer':
      if (typeof value !== 'number' || !Number.isInteger(value)) return 'expected integer';
      if (value < INT32_MIN || value > INT32_MAX) return 'integer outside the 32-bit signed range';
      return null;
    case 'float':
      return typeof value === 'number' && Number.isFinite(value) ? null : 'expected finite number';
    case 'boolean':
      return typeof value === 'boolean' ? null : 'expected boolean';
    case 'any':
      return ['string', 'number', 'boolean', 'object'].includes(typeof value) ? null : 'unsupported value';
    default:
      return `unknown declared type ${type}`;
  }
}

/** Violations of one stored value against an entity's declared attributes. */
export function recordViolations(entityName, value, schema = declaredSchema()) {
  const declared = schema[entityName];
  const problems = [];
  if (!declared) return [`entity ${entityName} is not declared`];
  for (const [field, fieldValue] of Object.entries(value)) {
    if (!Object.hasOwn(declared, field)) {
      problems.push(`${entityName}.${field}: attribute is not declared`);
      continue;
    }
    const why = typeViolation(declared[field], fieldValue);
    if (why) problems.push(`${entityName}.${field} (${declared[field]}): ${why}`);
  }
  return problems;
}
