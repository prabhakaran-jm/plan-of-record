import React, { useState } from 'react';
import ForgeReconciler, {
  Button,
  Heading,
  Lozenge,
  SectionMessage,
  Textfield,
  Text,
  useProductContext
} from '@forge/react';
import { invoke } from '@forge/bridge';
import { approveDisabled, isApproved } from './approvalUi.js';
import { evidenceLines } from './evidenceUi.js';
import { EVIDENCE_LABELS } from '../policy/evidenceView.mjs';
import { PANEL_COPY } from './panelCopy.js';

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
  const [draftMeta, setDraftMeta] = useState(null); // { storedStatus, effectiveStatus, legacy, approvable }
  const [draftBusy, setDraftBusy] = useState(false);
  const [draftError, setDraftError] = useState(null);

  // Approval state. The fingerprint is a CLAIM the user types; it is sent to the
  // backend for strict validation and is never treated as trusted CI evidence.
  const [fingerprint, setFingerprint] = useState('');
  const [approval, setApproval] = useState(null);
  const [approveBusy, setApproveBusy] = useState(false);
  const [approveError, setApproveError] = useState(null);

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
      setDraftMeta(res.exists ? {
        storedStatus: res.storedStatus,
        effectiveStatus: res.effectiveStatus,
        legacy: res.legacy,
        approvable: res.approvable
      } : null);
      setApproval(null);
    } catch (err) {
      setDraftError(err.message || 'Could not load draft');
    } finally {
      setDraftBusy(false);
    }
  };

  // Approve the loaded draft. Sends ONLY the fingerprint claim and the loaded
  // draft's revision as expectedRevision. The verdict/identity/authority are all
  // decided server-side; a draft is never approvable by the current user alone.
  const approve = async () => {
    setApproveBusy(true);
    setApproveError(null);
    setApproval(null);
    try {
      const res = await invoke('approveContract', {
        fingerprint,
        expectedRevision: draft?.revision
      });
      if (!res?.ok) {
        setApproveError(res?.error || 'Could not approve');
        return;
      }
      setApproval(res.approval);
    } catch (err) {
      setApproveError(err.message || 'Could not approve');
    } finally {
      setApproveBusy(false);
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
      setDraftMeta({
        storedStatus: res.contract?.status,
        effectiveStatus: 'DRAFT',
        legacy: false,
        approvable: Boolean(res.contract?.authorAccountId)
      });
      setApproval(null);
    } catch (err) {
      setDraftError(err.message || 'Could not save draft');
    } finally {
      setDraftBusy(false);
    }
  };

  // CI plan evidence (read only). The verdict is decided and stored on the server;
  // this panel only displays it. Approval origin and evidence authenticity are
  // shown as separate fields.
  const [evidence, setEvidence] = useState(null);
  const [evidenceBusy, setEvidenceBusy] = useState(false);

  const loadEvidence = async () => {
    setEvidenceBusy(true);
    try {
      setEvidence(await invoke('loadPlanEvidence'));
    } catch {
      setEvidence({ ok: false, code: 'STORAGE_ERROR' });
    } finally {
      setEvidenceBusy(false);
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

      <Heading as="h4">{PANEL_COPY.demoHeading}</Heading>

      <SectionMessage appearance="information">
        <Text>{PANEL_COPY.demoNotice}</Text>
      </SectionMessage>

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

      {/* The demo result stays inside the demo section so a synthetic PASS is never
          shown next to, or mistaken for, authenticated CI evidence. */}
      {result && (
        <>
          <Heading as="h5">
            {PANEL_COPY.demoVerdictLabel}: {result.verdict}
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
            Stored status:{' '}
            <Lozenge>{draftMeta?.storedStatus || draft.status}</Lozenge>
          </Text>
          <Text>
            Effective approval status:{' '}
            <Lozenge>{draftMeta?.effectiveStatus || 'DRAFT'}</Lozenge>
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

          {draftMeta?.legacy && (
            <SectionMessage appearance="warning">
              <Text>
                This is a legacy draft without an established author. Re-save it
                to establish authorship before it can be approved.
              </Text>
            </SectionMessage>
          )}

          <Heading as="h4">Approve change</Heading>
          <SectionMessage appearance="warning">
            <Text>
              A provided fingerprint is a CLAIM about a plan, not verified CI
              evidence. Any resulting approval binding is PROVISIONAL and not a
              trusted verdict. The approver must differ from the draft author.
            </Text>
          </SectionMessage>
          <Textfield
            placeholder="Terraform plan SHA-256 (64 hex chars)"
            value={fingerprint}
            onChange={(e) => setFingerprint(e.target.value)}
          />
          {/* Disabled once approved. A UI convenience only: the backend still
              rejects any repeat approval on its own. */}
          <Button
            onClick={approve}
            isDisabled={approveDisabled({ draft, meta: draftMeta, approval, busy: approveBusy })}
          >
            Approve (provisional)
          </Button>
          {isApproved(draftMeta, approval) && (
            <Text>This contract is already approved. No further approval is possible.</Text>
          )}

          {approveBusy && <Text>Submitting approval...</Text>}
          {approveError && <Text>Approval error: {approveError}</Text>}

          {approval && (
            <>
              <Text>
                Approval:{' '}
                <Lozenge>{approval.status}</Lozenge>{' '}
                <Lozenge>{approval.evidenceLevel}</Lozenge>
              </Text>
              <Text>Bound revision: {approval.contractRevision}</Text>
              <Text>Fingerprint: {approval.planFingerprint}</Text>
              <Text>Trusted: {String(approval.trusted)}</Text>
            </>
          )}
        </>
      )}

      <Heading as="h4">{EVIDENCE_LABELS.heading}</Heading>
      <SectionMessage appearance="information">
        <Text>{PANEL_COPY.ciEvidenceNotice}</Text>
      </SectionMessage>
      <Button onClick={loadEvidence} isDisabled={evidenceBusy}>
        Load CI evidence
      </Button>
      {evidenceBusy && <Text>Loading evidence...</Text>}
      {evidence && evidenceLines(evidence).map((line, i) => (
        <Text key={i}>
          {line.label ? `${line.label}: ` : ''}{line.text}
        </Text>
      ))}
    </>
  );
};

ForgeReconciler.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
