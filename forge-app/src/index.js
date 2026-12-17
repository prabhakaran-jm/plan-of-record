import { kvs, Filter, FilterConditions } from '@forge/kvs';
import { makeContractStore } from './storage/contractStore.mjs';
import { makeEvidenceStore } from './storage/evidenceStore.mjs';
import { evidenceTrigger } from './resolvers/evidenceTrigger.mjs';

export { handler } from './resolvers';

// Static web trigger entry point (manifest function `evidence-trigger`). It wires
// the real storage clients into the tested handler and reads the pinned producer
// configuration from the POR_TRUSTED_PRODUCERS Forge variable. It returns only
// { outputKey }; the manifest maps each key to a fixed status and body.
const contractStore = makeContractStore({ kvs, Filter, FilterConditions });
const evidenceStore = makeEvidenceStore({ kvs, Filter, FilterConditions });

export const evidenceHandler = (request) =>
  evidenceTrigger({
    request,
    configRaw: process.env.POR_TRUSTED_PRODUCERS,
    contractStore,
    evidenceStore
  });
