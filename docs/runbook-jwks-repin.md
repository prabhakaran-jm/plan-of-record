# Runbook: pin and re-pin GitHub OIDC signing keys

The Forge app verifies CI evidence against GitHub's OIDC signing keys that are pinned in
the `POR_TRUSTED_PRODUCERS` Forge variable. The app never fetches keys at run time. An
unknown `kid` is answered `unauthenticated`. This is public data: no private key, token or
secret is involved at any step.

## What is pinned

| Field | Value |
|---|---|
| Issuer | `https://token.actions.githubusercontent.com` |
| Repository id | `1489095680` |
| Repository owner id | `52810378` |
| Workflow (proposed) | `prabhakaran-jm/plan-of-record/.github/workflows/plan-evidence.yml@refs/heads/main` |
| Events | `push` only |
| Ref | `refs/heads/main` |
| `ref_protected` | exactly the string `"true"` |
| Token age / lifetime / clock skew | 300 s / 360 s / 60 s |
| Maximum variable size | 3,072 bytes |

The placeholder file `forge-app/config/trusted-producers.example.json` shows the shape.
It is a fixture and is never read at run time.

## Signing keys published on 2026-12-17

| `kid` | Type | Size |
|---|---|---|
| `cc413527-173f-5a05-976e-9c52b1d7b431` | RSA, RS256, sig | 2048 bit |
| `38826b17-6a30-5f9b-b169-8beb8202f723` | RSA, RS256, sig | 2048 bit |
| `38E9B30B3A023A1B72309921A69A42FCC496C42C` | RSA, RS256, sig | 2048 bit |
| `4F3E9AD8C9A6F5EB3173006F4FA630E28F43DCE9` | RSA, RS256, sig | 2048 bit |

The candidate configuration with all four keys is 2,289 bytes (783 bytes of headroom).
Only `kty`, `kid`, `n` and `e` are kept for each key. The `x5c` and `x5t` members are
dropped. Header `x5t` is optional and never used to select a key.

## Check for rotation (read only)

Run weekly, the day before a demo and before submission:

    curl -s https://token.actions.githubusercontent.com/.well-known/jwks

Compare the `kid` values with the table above. A new `kid` means GitHub may start signing
with it. A token signed by an unpinned key is rejected, so an unnoticed rotation causes
`unauthenticated` answers, never a false PASS.

## Re-pin procedure (add before remove)

1. Build the new configuration with every currently published usable RSA key. Increase
   `keySetVersion` by 1 and set `pinnedAt` to today.
2. Keep at most four keys. Never remove a key that GitHub still publishes or that may sign
   in-flight tokens. Remove a key only after it has left the published set.
3. Validate with the real loader and check the size is at most 3,072 bytes
   (`wc -c`). A key past its `notAfter` date is treated as not pinned.
4. The owner runs `forge variables set` (the agent never handles the value).
5. A new value is not visible to the function until the next `forge deploy -e development`.
   Deploy after EVERY variable change.
6. Confirm with a fresh evidence run. If GitHub or the pin is unavailable on demo day, use
   the recorded run.

## Notes

- Do not log tokens, claims, request bodies or the variable value.
- A mismatch between the variable and the deployed value is detected only by a fresh run.
