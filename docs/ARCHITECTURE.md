# Architecture

## Two barriers

1. **SpendGuard**, inside the agent's process. It plugs into the official x402 client through its hooks and decides
   before every signature. It protects against bugs, loops, prompt injection and hostile servers. It cannot protect against
   someone who controls the process, because the key is next to it.
2. **Signer**, a separate process or container. The key lives only there. The agent gets a URL and a token. The signer
   signs one kind of message and applies the agent's own limits, so even a fully compromised agent gets at most its
   remaining budget.

The policy functions (`src/policy.ts`) are pure and shared: the guard and the signer call the same `evaluate`. The pure rolling-day predicate and history horizon also live in policy.ts; the shared store helper provides the consistent transactional dashboard view. The tested import boundaries and public entries are unchanged.

## Modules

| File | Role |
|---|---|
| `src/policy.ts` | pure rules: `resolvePolicy` (validation, strict keys), `normalizeHost`, `hostMatches`, `evaluateStateless`, `evaluate` |
| `src/guard.ts` | glue to the x402 client hooks; real request host via `AsyncLocalStorage`; reserve, approve, record |
| `src/store.ts`, `src/store-sqlite.ts` | spend records: `MemoryStore`; `SqliteStore` (own entry point `/sqlite`) |
| `src/audit.ts` | JSON-lines log with a SHA-256 hash chain |
| `src/money.ts`, `src/types.ts` | strict atomic-unit integers (strings and `BigInt`), types |
| `src/signer/typed-data.ts` | strict parser for the one EIP-712 message the signer signs |
| `src/signer/service.ts` | tokens, per-agent policy, nonce memory, budgets, signing |
| `src/signer/server.ts` | small HTTP front: limits, lockout, admin routes |
| `src/signer/config.ts` | strict validation of `signer.config.json` |
| `src/remote.ts` (agent side), `src/signer/cli.ts`, `init.ts` | agent-side signer client; command line; one-time key split |

## Life of a payment record

```
signing --signature known--> signed --settled--> settled
   |                            |
   |                            +--negative receipt--> disputed
   +--unknown outcome--> ambiguous
   +--proved no signature--> failed
```

Unfinished or ambiguous operations continue consuming exposure across windows and restarts; elapsed time alone
cannot release them. Completed authorizations obey the admission window; lifetime accounting is monotonic. The
signer may enforce an additional wallet policy in the same transaction as per-agent admission. A durable halt
epoch fences previously admitted operations. See [AUDIT2-LEDGER.md](AUDIT2-LEDGER.md).

## Hook sequence in the guard

1. `registerPolicy`: drop payment options the stateless rules refuse (`options_filtered`), so the client can fall back to a fair one.
2. `onBeforePaymentCreation`: build the input (real request URL and host), run `evaluate`; if a human is needed, ask the
   approver (with a timeout); then **reserve inside the same atomic section that re-checks the budget** (`payment_reserved`).
3. `onAfterPaymentCreation`: correlate the operation identity and mark its reservation `signed` and remember the authorization nonce of that signature. Later responses are matched by nonce. Unknown/replayed nonces are ignored; a missing nonce can match only an already signed, nonce-less entry in arrival order. A repeated sign hook for a tracked nonce cannot claim another reservation.
4. `onPaymentCreationFailure`: retain it as `ambiguous` if a signature may exist; release only a proved pre-sign failure.
5. `onPaymentResponse`: the receipt is written by the resource server, which holds the signed authorization, so it is
   evidence and never an input to the books. `success` goes to `settled` at the full reserved amount (a different
   `amount` in the receipt is logged as `claimedAmount` and ignored); `success:false` goes to `disputed` and keeps counting
   for 24 h; no receipt keeps the record counted (`payment_unconfirmed`).

## Invariants

Any change that breaks one of these is rejected.

| # | Invariant | Where it lives |
|---|---|---|
| I1 | What is not allowed is refused: unknown asset, network, scheme, bad amount, missing approver, missing request context | `policy.ts`, `guard.ts` |
| I2 | Reserve and budget check are one atomic operation | `store.atomically` |
| I3 | The host comes from the real request, not from the 402 body | `guard.ts` |
| I4 | Amounts are strict integer strings and `BigInt` | `money.ts`, `typed-data.ts` |
| I5 | The signer signs only `TransferWithAuthorization` with the exact field layout | `typed-data.ts` |
| I6 | Completed signatures count in the admission window; unresolved operations do not age out | `signer/service.ts` |
| I7 | A nonce is signed at most once, across agents | `signer/service.ts` |
| I8 | A payment whose outcome is unknown (no receipt, or a receipt we do not believe) stays in the budget for 24 h | `guard.ts` |
| I9 | A resolved policy is frozen | `policy.ts` |
| I12 | Budget is given back only on a trusted finalized-unused chain answer after `validBefore` + grace; "unknown" never releases; a signature unresolved after 24 h is presumed spent | `guard.ts` (`reconcile`, `presumeSpent`) |
| I11 | Nothing a server says in a receipt lowers the books before the authorization expires | `guard.ts` (`afterResponse`) |
| I10 | Errors do not leak keys, stacks or tokens; tokens are stored hashed and compared in constant time | `signer/` |

## Failure behaviour

| Event | What happens | Tested |
|---|---|---|
| signing throws | external unknown outcome retains liability; proved no-signature failure releases it | yes |
| the process dies between reserve and signature | durable signing row survives; no timeout releases the exposure | SQLite restart tests | |
| the audit file cannot be written | before signing: refused with `AUDIT_UNAVAILABLE`, reservation released. After signing: result kept, spend counted, guard/signer halted, `onAuditFailure` called | yes (`audit-failure.test.ts`) |
| the database is busy | up to 5 s wait, then an error | open-time yes; in use partly |
| the signer is down | the agent's payment fails; uncertainty is retained unless proved no signature | via T4 |
| the clock jumps | injected clocks in generated histories; strict profile detects process-local skew and persisted rollback; forward steps during downtime remain open | partial (`properties.test.ts`) |

### Policy snapshot

Policy resolution checks runtime types as well as known keys. The resolved policy owns and freezes its arrays and asset rules; neither modifying the original configuration nor modifying the exposed snapshot is a supported hot-reload mechanism. See `test/policy-runtime.test.ts`.

For precise scoped guarantees and remaining lifecycle gaps, use [INVARIANTS.md](INVARIANTS.md). The operator probes and recovery steps are in [OPERATIONS.md](OPERATIONS.md).

### P17 signer lifecycle boundaries

The signing orchestration now calls a synchronous `reserveAuthorization` (atomic profile, epoch,
clock, quota, nonce and wallet/agent admission) and an asynchronous `callProvider` (deadline and
strict signature recovery). The enclosing signing lifecycle alone performs write-ahead audit,
reservation completion, ambiguous failure retention, post-sign confirmation and epoch fencing.
No public signature API, policy order, or store transaction boundary is changed. Provider and
audit orchestration are deliberately not separate microservices. The existing generated schedules
and independent signer contract verify observable behavior after this extraction.
