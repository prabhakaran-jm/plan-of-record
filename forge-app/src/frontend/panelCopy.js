// Section-level wording for the issue panel. Kept in one place so tests can pin it.
//
// The panel has three separate parts, and each states what it does and does not show:
//  - demo scenarios: synthetic plans, illustrative only;
//  - draft contract and approval: a human claim, PROVISIONAL, trusted:false;
//  - CI plan evidence: authenticated producer, still not an inspection of the binary plan.
// There is deliberately no panel-wide "demo mode" statement: real CI evidence exists.

export const PANEL_COPY = Object.freeze({
  demoHeading: 'Demo scenarios',
  demoNotice:
    'Demo scenarios use synthetic Terraform plans. Their results are illustrative and are not verified CI evidence.',
  demoVerdictLabel: 'Demo verdict',
  ciEvidenceNotice:
    'CI evidence is authenticated using the pinned GitHub Actions workflow. Forge checks the producer identity, ' +
    'reported plan summary and approval binding. Forge does not independently inspect the binary Terraform plan.'
});
