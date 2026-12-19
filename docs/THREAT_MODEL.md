# Threat model

Who can do what to whom, what stops it, and which test proves it. A threat with no test is marked **OPEN**: it is
either unhandled or handled without proof, and `docs/LIMITS.md` says which.

## Assets

| Asset | Why it matters |
|---|---|
| The signing key | whoever has it can move all the funds, with no limits |
| The budgets and the spend records | they are the limit; lose them and the limit resets |
| The audit log | the only evidence of what was paid and why |
| Agent and admin tokens | an agent token spends within its policy; the admin token can halt and resume |

## Trust boundaries

```
resource server  ->  facilitator   (outside our control; may lie, loop, overcharge, impersonate)
       |
   agent process  (LLM-driven, steerable by prompt injection; runs SpendGuard)
       |  bearer token, optional TLS/mTLS
   signer process (holds the key; its own limits per agent)
       |
   operator (halt/resume, tokens, files)
```

## Threats

Test names refer to files under `test/` and scenarios in `attacks/run.ts` (A1 to A11, L1) unless stated.

| # | Attacker and action | Control | Proof | Residual risk |
|---|---|---|---|---|
| 1 | Server lists a huge option first | options filtered by policy; per-payment cap | attack A1; `policy.test.ts` | none known |
| 2 | Agent loops on one URL | duplicate window; rate limit; daily budget | A2, A9; `guard.integration.test.ts` | a loop slower than the window is stopped only by rate and budget |
| 3 | Price rises call by call | per-payment cap; approval above a threshold | A3 | within the cap it is paid |
| 4 | Prompt-injected agent pays a new address | payee allow-list (guard and signer, both required unless an explicit `allowAnyPayee`); new-payee approval (guard only) | A4; `hardening.test.ts` P2; `strict-allowlists.test.ts` | an operator who passes `allowAnyPayee` accepts this; too-wide patterns are not judged |
| 5 | Server asks for a signature valid for 24 h | `maxTimeoutSeconds` | A5; `policy.test.ts` | none known |
| 6 | Server claims another host in its 402 | request host comes from the real request; mismatch check | A6; `guard.integration.test.ts` | needs `guard.fetch()` |
| 7 | Block-list bypass by spelling (`evil.com.`, case) | host normalisation | `hardening.test.ts` P1 (300 seeded cases) | patterns without `*.` do not cover subdomains (documented) |
| 8 | Server asks for an unlisted token | asset allow-list | A7 | none known |
| 9 | Many mid-size calls drain the budget | rolling 24 h budget, atomic reserve | A8; T2 to T5 in `guard.regressions.test.ts` | spend that looks legitimate is capped, not stopped (L1) |
| 10 | Parallel burst races the budget check | reserve and check in one atomic section | A9; parallel-request tests; `multiprocess.test.ts` (8 processes, exact 5) | none known |
| 11 | Operator must halt new spending | kill switch (`halt()`, stop file, admin route); signer checks before using the key and before releasing an in-flight result | A10; `operator-controls.test.ts` | already delivered authorizations are not revoked; cross-process races and a rapid halt/resume are not atomic with external key operations |
| 12 | Stolen agent token asks the signer for a Permit | signer signs only EIP-3009 `TransferWithAuthorization` with an exact field layout | `signer.test.ts`; T8 in `signer.regressions.test.ts` | none known |
| 13 | Stolen agent token pays itself | per-agent payee list is mandatory | `hardening.test.ts` P2 | an operator who sets `allowAnyPayee` accepts this |
| 14 | Stolen agent token spends up to the limit | per-agent budget kept in the signer; every signature counts for 24 h | T7; `signer.test.ts` | the agent's remaining budget is lost in the worst case |
| 15 | Brute-forcing tokens | tokens made by the CLI are 256-bit random (an operator can choose weaker ones; 16 characters is the minimum accepted), sha256 stored, constant-time compare, lockout of bad tokens per address | `signer.test.ts` lockout test | a valid token is never locked out, so lockout cannot be used to block an agent |
| 16 | Signer restarts to forget budgets | durable store and audit file are required; `--ephemeral` says so loudly | `hardening.test.ts` P3 | an operator who chooses `--ephemeral` accepts this |
| 17 | Typo in the config silently drops a rule | unknown keys are errors | `hardening.test.ts` P4; `signer-config.test.ts` | semantic mistakes (a too-high limit) are not caught |
| 18 | Several processes share one budget | `BEGIN IMMEDIATE`; open-time retry | `multiprocess.test.ts` | one file, one machine; no distributed lock |
| 19 | The resource server (which also holds the signed authorization) lies in the payment receipt: amount 0, a smaller amount, `success:false` | the receipt is evidence, not input: settled records carry the full reserved amount, `success:false` becomes `disputed` and keeps counting for 24 h | `untrusted-receipt.test.ts` (20 x 1 USDC against a budget of 5: 5 signed), T2, T3, attack A11 | an honestly failed payment holds its budget for 24 h; whether the chain really settled is not read (see the chain verifier, when configured) |
| 31 | Validity of 0, negative or fractional makes a reservation that is born expired | refused as `TIMEOUT_INVALID` (below 10 s or not a whole number) | `policy.boundaries.test.ts` (W3 block), `policy.test.ts` | |
| 32 | Two identical payments in flight, responses arrive out of order or are replayed | matched by authorization nonce; no cross-payment fallback for unknown nonces | `nonce-matching.test.ts` (red before correction) | schemes without a nonce use arrival order |
| 33 | The RPC node is down, lagging or lying when the guard asks whether a signature was spent | "unknown" releases nothing; only "finalized-unused" may release after `validBefore` + grace; "used" only adds to the books | `chain-reconcile` tests | a lying finalized RPC can falsely report unused after the grace window and release a real spend; RPC/finality trust is required |
| 34 | A signature is never resolved and leaves the 24 h window | presumed spent: moved to the lifetime totals | `chain-reconcile` tests | lifetime budget may be over-counted |
| 35 | The process is killed (or the machine loses power) in the middle of an audit write | one `write` per line, then `fsync`; a torn last line stops the writer (fail closed) and `AuditLog.repairTail` moves only that tail aside | `audit-durability` tests (SIGKILL at random moments, acknowledged entries all present) | power loss itself is not tested here; fsync depends on the disk and file system honouring it |
| 36 | The audit file grows without limit, or a rotated file is removed or swapped | `maxBytes` rotation keeps ONE hash chain across files; `AuditLog.verifyRotated` checks all files as one chain, plus a saved `head` | `audit-durability` tests | someone who can rewrite every file and has no HMAC key can still rebuild the chain; use `auditKey` and ship entries off-box |
| 37 | A hostile server puts instructions or terminal escapes into the 402 (scheme, asset, host, URL) hoping the refusal reaches the LLM or a human prompt | everything server-controlled passes `forDisplay` first: one line, no control or bidi characters, bounded length; the guard's own wording stays fixed | `sanitize` tests (every dangerous code point, fuzz, guard and approver paths) | a plain sentence from a server stays a sentence: the agent's own prompt must still treat tool errors as data |
| 38 | Unknown unknowns: histories nobody wrote a test for (lying receipts mixed with clock jumps, restarts, pruning, parallel guards) | an oracle that does not look inside the guard recomputes the 24 h and lifetime sums from what was allowed | `properties.test.ts` (I1–I6); `fuzz.test.ts` | random testing finds, it does not prove |
| 20 | Payment succeeds but no receipt arrives | counted for 24 h from the signature | T5; "no-receipt" test | the budget may be under-used for a while |
| 21 | Audit log edited afterwards | SHA-256 chain; optional HMAC key; remembered `head` for truncation | `audit.test.ts`; swap and duplicate pins; `audit-keyed.test.ts` (forgery accepted by the plain chain, rejected by the keyed one; 300 seeded byte flips; 6 mutants killed) | without a key a whole-file rewrite goes unnoticed; the key does not help against root on the signer host; file rotation is supported, key rotation requires a new chain |
| 22 | Two writers corrupt the log | re-sync before append | `audit.test.ts` | the window between size check and write is a race. **OPEN** |
| 23 | Audit file cannot be written (disk full, permissions) | write-ahead: no signature without a log entry; after a signature, keep the result and halt | `audit-failure.test.ts` (7 mutants of the behaviour all killed) | halted until `resume()`; a real full disk was not simulated |
| 24 | Redirect after payment forwards the payment header to another origin | the paid retry is redirected by hand, only within origins the guard judged; else `redirect_blocked` | `redirect.test.ts` (red before the fix, confirmed by reverting) | only through `guard.fetch()`; content of a cross-origin redirect is not delivered |
| 25 | Network attacker reads or alters guard-to-signer traffic | optional TLS 1.2+ with server verification and optional client certificates (mutual TLS); warning when listening off-loopback without it | `tls-and-keysource.test.ts` (wrong CA, no client certificate, foreign client CA, no downgrade to http; mutants on `rejectUnauthorized` and the client-certificate request killed) | off by default: without `tls` the bearer token travels in clear text. No revocation, no hot reload, client certificate not tied to an agent; tested with throw-away certificates only. **OPEN** unless `tls` is set |
| 26 | Host with the signer is compromised | container hardening; a plaintext key may only serve test networks (unknown chains count as main networks), unless acknowledged by name and audited; an `external` account seam for KMS/HSM | `tls-and-keysource.test.ts` (refusal, acknowledgement, fail-closed default, external account signs only what the policy allows, CLI exit 1) | root on the host still reads the key; no KMS/HSM adapter ships. **OPEN** for mainnet |
| 27 | Slow request flood against the signer | body limit 16 KiB, header timeout | `signer.test.ts` | no global rate limit or connection cap. **OPEN** |
| 28 | A leaked monitoring or watchdog credential is used to restart or read the signer | separate `halt` and `stats` tokens that can neither sign nor resume | `signer-roles.test.ts` (9 mutants killed) | the `admin` token still does everything on the admin routes; tokens never expire; behind a proxy the logged address is the proxy |
| 29 | Many source addresses or a dead connection make the signer or guard hold memory forever | failed-login table with a ceiling (expired first, then oldest); the guard forgets reservations once they expire | `maps-and-global-budget.test.ts` (10 mutants killed) | forgetting a login lockout only weakens a convenience; the in-flight record count is bounded by the rate limit, not by a hard cap |
| 30 | An agent drains several assets in one day, each within its own budget | `globalDailyBudgetUsd` across assets marked `usdPegged` | same file, including an end-to-end run | the guard cannot know prices: a de-pegged token breaks the sum; records of an asset removed from the policy are not counted; per-asset budgets in non-USD tokens are not summed |

## What this model does not cover

Smart-contract risk of the token, facilitator or chain failures, key generation quality, supply-chain attacks on
dependencies (dependabot and `npm audit` reduce this, they do not remove it), and legal or tax questions.

See [financial invariants](INVARIANTS.md) and [security test plan](SECURITY-TEST-PLAN.md) for open combinations, recovery, time and operational gates.


The second audit adds explicit threats for delayed provider responses, ambiguous external outcome, shared-wallet
overspend, replay of a pre-halt request after resume, missing audit segments, and process death during signing.
See [AUDIT2-STATUS.md](AUDIT2-STATUS.md) for regression evidence and remaining deployment assumptions.
