# Plan of Record

Plan of Record checks a Terraform plan against the change a Jira issue actually
approved. It is a Forge app with a Jira issue panel.

A change contract on a Jira issue states which Terraform resource addresses may
change and whether destructive operations are allowed. A second person approves
that contract against a specific Terraform plan fingerprint. The deterministic
verifier then compares a plan with the approved contract and reports one of:

| Verdict | Meaning |
|---|---|
| `PASS` | Every changed resource is in scope, no prohibited destroy, same plan fingerprint |
| `BLOCKED` | A resource outside the approved scope, or a prohibited destroy |
| `REAPPROVAL_REQUIRED` | In scope, but the plan fingerprint differs from the approved one |
| `UNKNOWN` | Missing, malformed or unsupported evidence |

No AI is involved in any verdict or approval decision.

## Status (milestone M3.3)

| Capability | State |
|---|---|
| Deterministic plan verifier | Working; demonstrated in the panel with three synthetic scenarios |
| Draft contracts stored per Jira issue | Working (Forge Custom Entity Store) |
| Two-person approval bound to a plan fingerprint | Working; verified live with two Jira users |
| Trusted CI evidence for the fingerprint | **Not yet** (planned for M4) |
| Verifier reading stored approvals | **Not yet**; the panel verifier still uses its built-in demo contract |

## Limitation: the fingerprint is a claim

In M3.3 the approver types the plan's SHA-256 fingerprint into the panel. The app
checks that it is a well-formed 64-character lowercase hex digest and binds it to
the approved contract revision. It does **not** check where the plan came from.
Every approval is therefore stored and shown as `evidenceLevel: PROVISIONAL` and
`trusted: false`. It is a reviewed claim, not proof that a CI system produced the
plan. Trusted evidence ingestion is planned for M4.

## Repository layout

| Path | Contents |
|---|---|
| `forge-app/` | The Forge app: manifest, resolvers, storage, policy modules, UI Kit panel, tests |
| `scripts/extract-plan.py` | Reduces a Terraform plan to the resource changes the verifier needs and computes the plan fingerprint |
| `tests/` | Python tests for the extractor |
| `examples/terraform/basic/` | A minimal Terraform configuration for trying the extractor |

## Running the tests

```
cd forge-app && npm install && node --test tests/*.test.mjs
python3 -m pytest tests/ -q        # from the repository root
```

## Computing a plan fingerprint

```
terraform plan -out=plan.tfplan
terraform show -json plan.tfplan > plan.tfplan.json
python3 scripts/extract-plan.py --plan plan.tfplan --json plan.tfplan.json --output reduced-plan.json
```

`reduced-plan.json` contains `planFingerprint`: the SHA-256 of the binary plan
file. That is the value an approver enters. Plan files, JSON plans and the
reduced output are ignored by Git; do not commit them.

See [JUDGING.md](JUDGING.md) for the end-to-end review walkthrough and
[forge-app/README.md](forge-app/README.md) for the app's design.
