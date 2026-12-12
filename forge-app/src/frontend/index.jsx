import React, { useState } from 'react';
import ForgeReconciler, {
  Button,
  Heading,
  Lozenge,
  SectionMessage,
  Text,
  useProductContext
} from '@forge/react';
import { invoke } from '@forge/bridge';

// Seed values for the POR-1 initial draft contract. The user saves these as the
// starting draft; status is always set by the server, never sent from here.
const DRAFT_SEED = {
  allowedAddresses: ['terraform_data.approved_change'],
  allowDestroy: false
};

const scenarios = [
  ['approved', 'Approved update'],
  ['destructive', 'Unexpected replacement'],
  ['changed', 'Changed plan']
];

const App = () => {
  const context = useProductContext();
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  // Draft contract state (separate from the demo verifier state above).
  const [draft, setDraft] = useState(null);
  const [draftExists, setDraftExists] = useState(null);
  const [draftBusy, setDraftBusy] = useState(false);
  const [draftError, setDraftError] = useState(null);

  // Load the persisted draft for this issue. Issue identity is resolved on the
  // backend from trusted context; we send nothing identifying here.
  const loadDraft = async () => {
    setDraftBusy(true);
    setDraftError(null);
    try {
      const res = await invoke('loadDraftContract');
      if (!res?.ok) {
        setDraftError(res?.error || 'Could not load draft');
        return;
      }
      setDraftExists(Boolean(res.exists));
      setDraft(res.exists ? res.contract : null);
    } catch (err) {
      setDraftError(err.message || 'Could not load draft');
    } finally {
      setDraftBusy(false);
    }
  };

  // Save the seed draft. Only allowedAddresses + allowDestroy are sent; the
  // server rejects any server-controlled field and forces status to DRAFT.
  const saveDraft = async () => {
    setDraftBusy(true);
    setDraftError(null);
    try {
      const res = await invoke('saveDraftContract', { contract: DRAFT_SEED });
      if (!res?.ok) {
        setDraftError(res?.error || 'Could not save draft');
        return;
      }
      setDraftExists(true);
      setDraft(res.contract);
    } catch (err) {
      setDraftError(err.message || 'Could not save draft');
    } finally {
      setDraftBusy(false);
    }
  };

  const verify = async (scenario) => {
    setLoading(true);
    setResult(null);
    setError(null);

    try {
      const response = await invoke(
        'verifyDemoScenario',
        { scenario }
      );
      setResult(response);
    } catch (err) {
      setError(err.message || 'Verification failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <>
      <Heading as="h3">Plan of Record</Heading>

      <Text>
        Jira issue: {context?.extension?.issue?.key || 'Loading'}
      </Text>

      <Text>
        DEMO MODE — Synthetic Terraform plans.
        No Jira approval or real CI evidence is verified.
      </Text>

      <Heading as="h4">Select a test scenario</Heading>

      {scenarios.map(([id, label]) => (
        <Button
          key={id}
          onClick={() => verify(id)}
          isDisabled={loading}
        >
          {label}
        </Button>
      ))}

      {loading && <Text>Verifying plan...</Text>}

      {error && <Text>Error: {error}</Text>}

      <Heading as="h4">Draft contract</Heading>

      <SectionMessage appearance="warning">
        <Text>
          A draft is NOT a trusted verdict. Saving or loading a draft does not
          verify any Terraform plan.
        </Text>
      </SectionMessage>

      <Button onClick={loadDraft} isDisabled={draftBusy}>
        Load Draft
      </Button>
      <Button onClick={saveDraft} isDisabled={draftBusy}>
        Save Draft
      </Button>

      {draftBusy && <Text>Working on draft...</Text>}

      {draftError && <Text>Draft error: {draftError}</Text>}

      {draftExists === false && !draftBusy && (
        <Text>No draft saved for this issue yet.</Text>
      )}

      {draft && (
        <>
          <Text>
            Status: <Lozenge>{draft.status}</Lozenge>
          </Text>
          <Text>
            Destructive operations:{' '}
            {draft.allowDestroy ? 'allowed' : 'not allowed'}
          </Text>
          <Text>Revision: {draft.revision}</Text>
          <Heading as="h5">Resource scope</Heading>
          {draft.allowedAddresses.map((address) => (
            <Text key={address}>{address}</Text>
          ))}
        </>
      )}

      {result && (
        <>
          <Heading as="h4">
            Verdict: {result.verdict}
          </Heading>

          <Text>Scenario: {result.label}</Text>

          <Heading as="h5">Approved scope</Heading>
          {result.approvedAddresses.map(address => (
            <Text key={address}>{address}</Text>
          ))}

          <Heading as="h5">Terraform operations</Heading>
          {result.actualChanges.map(change => (
            <Text key={change.address}>
              {change.address}: {change.actions.join(' → ')}
            </Text>
          ))}

          <Heading as="h5">Findings</Heading>
          {result.violations.length === 0
            ? <Text>No violations in this demo fixture.</Text>
            : result.violations.map((item, i) => (
                <Text key={i}>{item}</Text>
              ))
          }
        </>
      )}
    </>
  );
};

ForgeReconciler.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
