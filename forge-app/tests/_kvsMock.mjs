// In-memory KVS mock for the Custom Entity Store + conditional transactions.
//
// WHAT THIS PROVES: that OUR code builds well-formed transactions (no duplicate
// keys, correct conditions) and handles the documented outcomes correctly.
// WHAT THIS DOES NOT PROVE: how the live Forge service behaves. In particular
// it models two behaviours that the staged live validation on the development
// environment OBSERVED: (a) `notExists` is true for a key that has no stored
// value, and (b) a failed condition rejects with code CONDITIONAL_CHECK_FAILED
// and HTTP 400. Schema enforcement (422) is modelled via rejectSchemaViolations.
//
// Semantics modelled:
//  - entity(name).get(key) reads a per-(entity,key) cell;
//  - transact().set(key, value, { entityName, conditions }) stages a write;
//  - execute() rejects duplicate keys, evaluates ALL conditions against the
//    pre-transaction state, then commits every write or none.

export class ConditionFailure extends Error {
  constructor(message = 'Transaction condition failed') {
    super(message);
    this.name = 'ForgeKvsError'; // the real SDK reports the same name for API errors
    // Observed on the live service: HTTP 400 with this code.
    this.code = 'CONDITIONAL_CHECK_FAILED';
    this.responseDetails = { status: 400 };
  }
}

export class StorageFailure extends Error {
  constructor(code = 'INTERNAL_ERROR', status = 500) {
    super('raw storage message that must never be logged');
    this.name = 'ForgeKvsError';
    this.code = code;
    this.responseDetails = { status };
  }
}

export class DuplicateTransactionKey extends Error {
  constructor() {
    super('mock: a key may appear only once per transaction');
    this.name = 'DuplicateTransactionKey';
    this.code = 'DUPLICATE_TRANSACTION_KEY';
  }
}

function evalClause(item, value) {
  // Real @forge/kvs FilterItem shape: { property, condition, values: [...] }.
  const field = item.property;
  const present = value !== undefined && value !== null && Object.hasOwn(value, field);
  const current = present ? value[field] : undefined;
  const expected = Array.isArray(item.values) ? item.values[0] : undefined;
  switch (item.condition) {
    case 'EQUAL_TO':
      return present && current === expected;
    case 'NOT_EQUAL_TO':
      return !present || current !== expected;
    case 'EXISTS':
      return present;
    case 'NOT_EXISTS':
      return !present;
    default:
      throw new Error(`mock: unsupported clause condition ${item.condition}`);
  }
}

function evalFilter(filter, value) {
  // Every guard we build is an AND filter.
  return filter.filters().every((item) => evalClause(item, value));
}

export function makeKvsMock(seed = {}) {
  const cells = new Map(); // Map<entityName, Map<key, value>>
  const legacy = new Map(Object.entries(seed.legacy || {}));

  function cell(entityName) {
    if (!cells.has(entityName)) cells.set(entityName, new Map());
    return cells.get(entityName);
  }
  for (const [name, kv] of Object.entries(seed.entities || {})) {
    for (const [k, v] of Object.entries(kv)) cell(name).set(k, v);
  }

  let throwOn = seed.throwOn || {};
  // Fault injection: each fn receives { kind, ops } and may return an Error to
  // throw. kind is 'entity.set' or 'transact'. Each op is
  // { key, entityName, value, conditions: FilterItem[], exists: boolean }.
  const faults = [];
  const writes = []; // every committed write, in order: { entityName|null, key }
  const records = []; // committed VALUES (deep-cloned): { entityName|null, key, value, via }
  const deletes = []; // every legacy delete

  const api = {
    _cells: cells,
    _legacy: legacy,
    _writes: writes,
    _records: records,
    _deletes: deletes,
    setThrowOn(next) { throwOn = next; },
    addFault(fn) { faults.push(fn); },
    clearFaults() { faults.length = 0; },
    /** Entity values as a plain object, for whole-state comparisons. */
    snapshot() {
      const out = { legacy: Object.fromEntries(legacy), entities: {} };
      for (const [name, map] of cells) {
        // Reads create empty cells lazily; an empty cell is not state.
        if (map.size > 0) out.entities[name] = Object.fromEntries(map);
      }
      return JSON.parse(JSON.stringify(out));
    },
    size(entityName) {
      return cells.has(entityName) ? cells.get(entityName).size : 0;
    },

    // plain KVS (legacy keys)
    async get(key) {
      if (throwOn.legacyGet) throw new StorageFailure();
      if (throwOn.get) throw new StorageFailure();
      return legacy.get(key);
    },
    async set(key, value) {
      if (throwOn.set) throw new StorageFailure();
      legacy.set(key, value);
    },
    async delete(key) {
      if (throwOn.delete) throw new StorageFailure();
      deletes.push(key);
      legacy.delete(key);
    },

    // Custom Entity Store reads
    entity(entityName) {
      return {
        async set(key, value) {
          if (throwOn.entitySet) throw new StorageFailure();
          const op = { key, entityName, value, conditions: [], exists: cell(entityName).has(key) };
          for (const fault of faults) {
            const err = fault({ kind: 'entity.set', ops: [op] });
            if (err) throw err;
          }
          cell(entityName).set(key, value);
          writes.push({ entityName, key });
          records.push({ entityName, key, value: JSON.parse(JSON.stringify(value)), via: 'entity.set' });
        },
        async get(key) {
          if (throwOn.entityGet) throw new StorageFailure();
          if (throwOn.get) throw new StorageFailure();
          // Optional hook: return a divergent value on read-back.
          if (throwOn.readBackAs && entityName === 'change-contract') {
            return throwOn.readBackAs;
          }
          return cell(entityName).get(key);
        }
      };
    },

    // Transaction builder
    transact() {
      const ops = [];
      const builder = {
        set(key, value, entity) {
          ops.push({ key, value, entity });
          return builder;
        },
        async execute() {
          if (throwOn.transact) {
            throw new StorageFailure(throwOn.transactCode, throwOn.transactStatus);
          }
          const described = ops.map((op) => {
            const name = op.entity?.entityName;
            return {
              key: op.key,
              entityName: name,
              value: op.value,
              conditions: op.entity?.conditions ? op.entity.conditions.filters() : [],
              exists: name ? cell(name).has(op.key) : legacy.has(op.key)
            };
          });
          for (const fault of faults) {
            const err = fault({ kind: 'transact', ops: described });
            if (err) throw err;
          }
          // Forge: "Each key can only be used once in a transaction."
          const seen = new Set();
          for (const op of ops) {
            if (seen.has(op.key)) throw new DuplicateTransactionKey();
            seen.add(op.key);
          }
          // Phase 1: evaluate every condition against the CURRENT state.
          for (const op of ops) {
            const name = op.entity?.entityName;
            const existing = name ? cell(name).get(op.key) : legacy.get(op.key);
            if (op.entity?.conditions && !evalFilter(op.entity.conditions, existing)) {
              throw new ConditionFailure();
            }
          }
          // Phase 2: commit all writes (atomic: only reached if all held).
          for (const op of ops) {
            const name = op.entity?.entityName;
            if (name) cell(name).set(op.key, op.value);
            else legacy.set(op.key, op.value);
            writes.push({ entityName: name || null, key: op.key });
            records.push({
              entityName: name || null, key: op.key,
              value: JSON.parse(JSON.stringify(op.value)), via: 'transact'
            });
          }
        }
      };
      return builder;
    }
  };
  return api;
}

/**
 * Simulate a service that enforces the DOCUMENTED type rules: undeclared
 * attributes, wrong types, null, empty/whitespace strings and integers outside
 * 32-bit signed all return 422. `violationsFor(entityName, value)` supplies the
 * checks (kept in _manifest.mjs so the rules live in one place).
 */
export function rejectSchemaViolations(violationsFor) {
  return ({ ops }) => {
    for (const op of ops) {
      if (op.entityName && violationsFor(op.entityName, op.value).length > 0) {
        return new StorageFailure('UNPROCESSABLE_ENTITY', 422);
      }
    }
    return undefined;
  };
}

