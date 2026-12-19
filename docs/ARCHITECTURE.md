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
reserved --signed--> signed --settled--> settled
   |                    |
   |                    +--(no receipt)--> stays counted for 24 h
   |                    +--(receipt success:false)--> disputed: counted for 24 h
   +--(signing throws)--> failed
```

A record counts as spent while it is `settled`, or `reserved` (until validity + 60 s: no signature exists yet) or `signed`/`disputed` (24 h from the signature: it may have been
spent without our knowledge). Only `failed` (a signature was never made) and records past those windows do not count. In the signer every signature counts for 24 h (`docs/MUTATION-LEDGER.md`, T7).

## Hook sequence in the guard

1. `registerPolicy`: drop payment options the stateless rules refuse (`options_filtered`), so the client can fall back to a fair one.
2. `onBeforePaymentCreation`: build the input (real request URL and host), run `evaluate`; if a human is needed, ask the
   approver (with a timeout); then **reserve inside the same atomic section that re-checks the budget** (`payment_reserved`).
3. `onAfterPaymentCreation`: mark the first unsigned reservation for this payment `signed` and remember the authorization nonce of that signature. Later responses are matched by nonce. Unknown/replayed nonces are ignored; a missing nonce can match only an already signed, nonce-less entry in arrival order. A repeated sign hook for a tracked nonce cannot claim another reservation.
4. `onPaymentCreationFailure`: mark it `failed` (`payment_failed_before_signing`).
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
| I6 | Every signature counts for 24 h | `signer/service.ts` |
| I7 | A nonce is signed at most once, across agents | `signer/service.ts` |
| I8 | A payment whose outcome is unknown (no receipt, or a receipt we do not believe) stays in the budget for 24 h | `guard.ts` |
| I9 | A resolved policy is frozen | `policy.ts` |
| I12 | Budget is given back only on a chain answer "unused" after `validBefore` + grace; "unknown" never releases; a signature unresolved after 24 h is presumed spent | `guard.ts` (`reconcile`, `presumeSpent`) |
| I11 | Nothing a server says in a receipt lowers the books before the authorization expires | `guard.ts` (`afterResponse`) |
| I10 | Errors do not leak keys, stacks or tokens; tokens are stored hashed and compared in constant time | `signer/` |

## Failure behaviour

| Event | What happens | Tested |
|---|---|---|
| signing throws (dead remote signer) | reservation released, `payment_failed_before_signing` | yes (T4) |
| the process dies between reserve and signature | by design the reservation stays counted until its expiry (SQLite store); a crash test does not exist | **no** |
| the audit file cannot be written | before signing: refused with `AUDIT_UNAVAILABLE`, reservation released. After signing: result kept, spend counted, guard/signer halted, `onAuditFailure` called | yes (`audit-failure.test.ts`) |
| the database is busy | up to 5 s wait, then an error | open-time yes; in use partly |
| the signer is down | the agent's payments fail and nothing is signed (same path as above) | via T4 |
| the clock jumps | injected clocks in generated histories; no production clock-skew/restore protocol | partial (`properties.test.ts`) |

### Policy snapshot

Policy resolution checks runtime types as well as known keys. The resolved policy owns and freezes its arrays and asset rules; neither modifying the original configuration nor modifying the exposed snapshot is a supported hot-reload mechanism. See `test/policy-runtime.test.ts`.

For precise scoped guarantees and remaining lifecycle gaps, use [INVARIANTS.md](INVARIANTS.md). The operator probes and recovery steps are in [OPERATIONS.md](OPERATIONS.md).
