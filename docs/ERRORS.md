# Error and denial codes

Every refusal carries a stable code. The guard writes it to the audit log (`payment_denied`) and puts it in the error
the agent sees; the signer returns it in the JSON body and writes `sign_denied`.

## Guard and signer policy codes (`DenyCode`)

| Code | Meaning | What to do |
|---|---|---|
| `AUDIT_UNAVAILABLE` | the audit log cannot be written, so nothing is signed (guard: payment refused; signer: HTTP 503) | fix disk, directory or permissions; the next attempt works by itself |
| `HALTED` | the kill switch is on (`halt()`, the stop file, or the signer's admin route) | find out why; `resume()` only when sure and the audit write succeeds |
| `SCHEME_NOT_ALLOWED` | the server asked for a payment scheme outside `schemes` | usually a server change; do not widen without reading the scheme |
| `ASSET_NOT_ALLOWED` | token or network is not listed in `assets` | add it only if you mean to pay in it |
| `INVALID_AMOUNT` | amount is not a positive plain integer string | a hostile or broken server; investigate |
| `TIMEOUT_INVALID` | the requested validity is not a whole number of seconds, or is shorter than 10 s (or than the policy maximum when that is smaller), or signer validity start is at/after its end: the reservation would be born expired and the books would lose track of it | a server or client bug, or an attempt to hide a signature from the budget |
| `TIMEOUT_TOO_LONG` | the signed authorization would stay valid longer than `maxTimeoutSeconds` | a long-lived signature is a risk; keep the cap |
| `REQUEST_CONTEXT_MISSING` | the real request URL is unknown: the call did not go through `guard.fetch()` | route paid calls through `guard.fetch()` |
| `INSECURE_URL` | plain http, or an unparsable resource URL | use https; `allowInsecureLocalhost` is for local development |
| `HOST_NOT_ALLOWED` / `HOST_BLOCKED` | host is not on the allow-list / is on the block list | review the host; remember `evil.com` and `*.evil.com` are separate patterns |
| `RESOURCE_HOST_MISMATCH` | the 402 names a different host than the one requested | a spoofing attempt or a misconfigured server |
| `PAYEE_NOT_ALLOWED` / `PAYEE_BLOCKED` | recipient is not on the allow-list / is blocked | a changed recipient is worth a human look |
| `OVER_PER_PAYMENT` | one payment exceeds `maxPerPayment` | the price rose or the agent was steered |
| `OVER_GLOBAL_BUDGET` | the combined 24 h spend over all assets (`globalDailyBudgetUsd`, assets marked `usdPegged`) would be exceeded | raise it only after reading the audit log |
| `OVER_DAILY_BUDGET` / `OVER_TOTAL_BUDGET` | would exceed the rolling 24 h or the lifetime budget (reserved and signed-but-unconfirmed amounts count) | raise the budget only after reading the audit log |
| `RATE_LIMIT` | more than `maxPaymentsPerMinute` in 60 s | a loop or a burst |
| `DUPLICATE` | identical payment inside `duplicateWindowSeconds` (signer: same agent/network/asset/payee/amount; no URL, disabled by default) | a loop; slower loops are caught only by the rate and budget limits |
| `NEEDS_APPROVAL_NO_APPROVER` | the payment needs a human (above `approvalAbove`, or a new payee) and no approver is set | configure an approver |
| `APPROVAL_DENIED` / `APPROVAL_TIMEOUT` | the human said no / did not answer in time | none |
| `NONCE_REUSED` | (signer) this nonce was signed before | a replay or a buggy client |

## Signer-only codes

| Code | HTTP | Meaning |
|---|---|---|
| `TYPE_NOT_ALLOWED` | 403 | not exactly an EIP-3009 `TransferWithAuthorization` (Permit and everything else is refused) |
| `BAD_TYPED_DATA` | 400 | malformed typed data (bad address, nonce, integer, extra or missing field) |
| `FROM_MISMATCH` | 403 | the authorization is not from the signer's own address |
| `EXPIRED` / `VALID_AFTER_FUTURE` | 403 | `validBefore` already passed / `validAfter` too far ahead |
| `UNKNOWN_AGENT` | 401 | token is valid but the agent has no policy (should not happen) |
| `AUDIT_UNAVAILABLE` | 503 | the signer could not write its intent to the audit log first, so it did not sign |
| `SIGN_ERROR` | 500 | signing failed or timed out; an external outcome may remain charged |
| `DOMAIN_MISMATCH` | 403 | domain name/version differs from pinned asset |
| `OVER_WALLET_BUDGET` | 403 | aggregate wallet policy refused admission |
| `CLOCK_UNTRUSTED` | 403 | clock violates elapsed-time or persisted-floor check |
| `OUTSTANDING_LIMIT` | 403 | too many unresolved key operations |
| `INFLIGHT_LIMIT` | 429 | authenticated HTTP concurrency quota exhausted |
| `UNAUTHORIZED` | 401 | missing or wrong token |
| `FORBIDDEN` | 403 | right token, wrong route: an agent token on an admin route, an admin token on a signing route, a `halt` token on `/v1/resume` or `/v1/stats`, a `stats` token on `/v1/halt` or `/v1/resume` |
| `TOO_MANY_FAILURES` | 429 | too many bad tokens from this address; a valid token is never blocked |
| `BAD_JSON`, `BAD_CONTENT_TYPE`, `BODY_TOO_LARGE`, `NOT_FOUND`, `INTERNAL` | 400, 415, 413, 404, 500 | request-shape errors; bodies are limited to 16 KiB |

## Synthetic labels in the attack table

`OPTION_REMOVED_BY_POLICY` appears in `docs/ATTACKS.md`. It is not a refusal code: it counts payment *options* that
the policy filtered out of the 402 before the client chose one (audit event `options_filtered`).

## Signer start-up refusals

| Message starts with | Cause | What to do |
|---|---|---|
| `refusing to start: a key kept in a file or an environment variable (plaintext) may only serve test networks` | an agent's policy lists a network that is not a known testnet (unknown chain ids count as main networks) | use a testnet; or an `external` (KMS/HSM) account; or, for a small hot wallet you accept to lose, `acknowledgePlaintextKeyOnMainnet` / `--i-accept-plaintext-key-on-mainnet` |
| `cannot read the TLS files` | `config.tls` names a file that is missing or unreadable | fix the path or the permissions (`chmod 600` the key) |

## Operational probes

`GET /healthz` is liveness. `GET /readyz` returns HTTP 200 (`ready: true`) or 503 (`ready: false`) without sensitive details. It checks stop state access, not the key provider or audit write path. A signer halt observed during an asynchronous key operation returns `HALTED` without delivering the new signature; the budget remains charged.
