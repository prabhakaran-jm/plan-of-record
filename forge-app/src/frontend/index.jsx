import React, { useState } from 'react';
import ForgeReconciler, {
  Button,
  Heading,
  Text,
  useProductContext
} from '@forge/react';
import { invoke } from '@forge/bridge';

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
