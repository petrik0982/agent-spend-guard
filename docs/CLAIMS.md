# What this project claims, and what stands behind each claim

Written for a reader who wants to know how far to trust it. Every row names the test that would fail if the claim stopped
being true. A claim without a test is listed as "not tested" and is not a promise.

**Status: tested on a public testnet by its author, with tools written by the same author and an AI assistant. Not audited by
a third party. Do not put real money behind it on the strength of this page.** Two independent reviews were done (by the
project owner, with another AI model); their findings and fixes are in `CHANGELOG.md` and `docs/MUTATION-LEDGER.md`. A review
that uses the same kind of tool as the author can share its blind spots: that is a reason to ask a human security reviewer
and to run a public testnet bug bounty, not something this repository can do for itself.

| # | Claim | Evidence | Limit |
|---|---|---|---|
| C1 | The guard admits within `dailyBudget` per asset in its tested rolling accounting window regardless of receipts | `properties.test.ts` I1, I2, I6 (random histories, lying receipts, clock jumps); `untrusted-receipt.test.ts` | assumes the supported hook lifecycle, trusted time and persistent storage. Delayed real SDK callbacks and provider-call crash retention tested; external outcome reconciliation remains open. Mainnet protection must also live on-chain |
| C2 | A receipt never frees budget; an unconfirmed signature counts 24 h; only a trusted finalized-unused observation after `validBefore` + grace gives it back | `untrusted-receipt.test.ts`, `chain-reconcile.test.ts` | the chain answer is as honest as your RPC node |
| C3 | Lifetime budget and "new recipient" survive restart and pruning | `store-v2.test.ts`, `properties.test.ts` I3 | SQLite store only; with `MemoryStore` a restart forgets |
| C4 | Parallel processes on one SQLite file share one budget | `multiprocess.test.ts`, `properties.test.ts` I4 | one machine / one file system; not a network database |
| C5 | The signer signs only EIP-3009 `TransferWithAuthorization`, one nonce once, within the agent's own policy | `signer*.test.ts`, `fuzz.test.ts` C | the key lives in a file (or your own `SignerAccount`); a stolen host means a stolen key |
| C6 | A failed write-ahead audit refuses signing; acknowledged log entries survive the tested process kills | `audit-failure.test.ts`, `audit-durability.test.ts` (kill -9) | power loss and exact DB/log/sign delivery atomicity are not tested |
| C7 | Editing, deleting or reordering audit entries is detected; cutting the tail is detected with a saved head | `audit.test.ts`, `audit-keyed.test.ts`, `audit-durability.test.ts` | without an `auditKey` someone who can rewrite the whole file can rebuild it |
| C8 | Text from a server cannot inject lines, escapes or bidi tricks into what the agent or a human reads | `sanitize.test.ts` | a plain sentence from a server is still a sentence; treat tool errors as data |
| C9 | Hosts are matched on the host the URL parser connects to, not on text elsewhere in the URL | `fuzz.test.ts` A, `policy.test.ts` | IDN and exotic URL forms rely on Node's WHATWG `URL` |
| C10 | Policies with a typo or a non-EVM chain fail at start-up | `signer-chain-facts.test.ts` | EVM only |
| C11 | Nothing generated or secret is tracked in git | `repo-hygiene.test.ts`, gitleaks workflow | history before the check is not rewritten |
| C12 | Safe against reentrancy, token bugs, facilitator bugs, chain reorgs | **not tested, not claimed** | out of scope |
| C14 | Unknown/replayed nonce cannot consume a different pending signature; unresolved records survive pruning until accounted | `nonce-matching.test.ts`, `store-v2.test.ts` | nonce-less arrival-order ambiguity remains |
| C15 | Signer observes halt before key invocation and before releasing an in-flight result; failed resume audit does not reopen | `operator-controls.test.ts` | durable halt epoch fences stale operations; already delivered signatures cannot be revoked |
| C16 | Both live policy and canonical typed-data schema are frozen | `policy-runtime.test.ts`, `signer.regressions.test.ts` | not a sandbox for hostile signer code |
| C17 | Two services sharing local SQLite admit exactly their configured per-agent budgets and retain nonce history across reopen | `signer-concurrent-budget.test.ts` | not a distributed store; optional wallet-wide admission cap is separately tested |
| C13 | Works with every x402 client/server | **not claimed**: tested against `@x402/*` 2.34 and the bundled mock server | see `docs/COMPATIBILITY.md` |

## What "mutation score" means here

Stryker breaks the code on purpose and counts how many breakages the tests notice. `policy.ts` 98 %, `audit.ts` 84 %,
`money.ts` 92 %. Those are historical Stryker measurements; the latest historical guard measurement was 85.5%. The separate focused mutation gate is not a full Stryker measurement. Coverage says the tests look at the code, not that the code is right; surviving mutants are listed and explained in
`docs/MUTATION-LEDGER.md`.

## Specification-level evidence

The independent test model predicts allowed **and** refused requests, budgets and key calls; generated histories and
provider schedules exercise selected interactions. A separate finite environment model falsifies five stronger product
hypotheses; see [SPECIFICATION-TESTING.md](SPECIFICATION-TESTING.md). No-witness results for alternative controls do
not establish that those controls are implemented or production-safe. The testnet-only scope is unchanged.

## Second audit follow-up evidence

See [AUDIT2-STATUS.md](AUDIT2-STATUS.md) for ASG-01 through ASG-09, the partial/open requirements and current candidate measurements. The tests establish scoped software behavior, not real chain-level settlement guarantees.

## P11–P18 candidate claims (bounded)

| Claim | Evidence | Boundary |
| --- | --- | --- |
| Finishing a sealed testnet scenario cannot issue new signatures | read-only checkpoint entry point and integrity tests | real new SHA testnet resume drill pending |
| Source financial transitions share transaction with opt-in outbox | SQLite trigger and rollback/restart/delivery checks | separate from keyed semantic JSONL; external sink and independent rollback anchor not supplied |
| Independent finalized RPC disagreement is never a refund | generated synthetic observations and directed agreement/fork/deadline cases | independence and real external RPC behavior must be qualified |
| CA-trusted leaf cannot use a mismatched bearer identity when pinned | TLS handshake integration, pin rotation and CRL fixture | external managed PKI and deployed revocation remain open |
| Unresolved liabilities remain charged with indexed projection | independent source oracle, migration/recovery and exact benchmark | one local writer authority; no multi-host backend or SLO promise |

The owner-reported P10 acceptance applies to its exact SHA. The new candidate requires fresh CI, actual
testnet/KMS and staging gates. No independent external security assessment has yet been performed.
