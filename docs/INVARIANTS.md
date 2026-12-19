# Financial and security invariants

These are acceptance contracts, not a formal proof. Existing identifiers in THREAT_MODEL.md, ARCHITECTURE.md and
properties.test.ts are kept for historical continuity; IDs below refer to the operator's acceptance contracts.
The boundary is the supported EVM exact scheme, an honest signer host, explicitly configured policies and local SQLite.
Neither a resource-server receipt nor an agent's assertions are trusted to free authorized spend.

| ID | Contract | Evidence / remaining limit |
|---|---|---|
| FIN-01 | For each asset and agent the sum of active reservations and charged signatures plus the candidate cannot exceed the configured budget at admission. The signer admits atomically. | properties.test.ts I1/I4; multiprocess.test.ts; signer-concurrent-budget.test.ts (128 requests, 2 services, exact 5 + 3). Budget windows use local wall time, not block time. A real chain settlement window is not the same quantity. |
| FIN-02 | Each authorized signer request has a stored nonce/amount and a successful write-ahead audit operation before key invocation. | signer.regressions.test.ts; audit-failure.test.ts; operator-controls.test.ts. Database/log are not a distributed transaction. Crashes can leave conservative reservations. |
| FIN-03 | The schema, recipient, network, asset, amount and authorization validity checked by the signer are the facts supplied to its key provider. | signer.test.ts, fuzz.test.ts, signer.regressions.test.ts; canonical schema frozen. Adapter is trusted; domain name/version are not pinned to chain metadata; external KMS/HSM adapters untested. |
| FIN-04 | An already recorded signer nonce cannot be signed again across agents on that store. | signer-concurrent-budget.test.ts; signer.test.ts. Memory store restart and rollback of a DB backup are outside this guarantee. Do not prune signer history. |
| FIN-05 | A halted barrier refuses new admissions. Signer rechecks before key invocation and before releasing an in-flight signature; halt observed during key operation withholds result but charges it. | operator-controls.test.ts, signer-roles.test.ts, properties.test.ts I5. Not atomic with an external provider across processes; already delivered authorizations are not revoked. |
| FIN-06 | Untrusted receipts cannot lower the amount or release budget. Unknown/replayed nonce never consumes a different pending signature; only a signed nonce-less entry may use arrival-order fallback. | nonce-matching.test.ts, untrusted-receipt.test.ts, properties.test.ts I2/I6. Delayed SDK callbacks and nonce-less ambiguity remain open. |
| FIN-07 | Unresolved signatures that age out of the daily window do not disappear from lifetime accounting; guard pruning preserves retained unresolved records and settled totals. | store-v2.test.ts, chain-reconcile.test.ts, properties.test.ts I3. Signer counts its own full per-agent history. Restoring an old backup can break this; lost historical rows cannot be reconstructed by the migration. |
| FIN-08 | Failed mandatory write-ahead checks refuse payment; failed resume audit leaves halt in place. | audit-failure.test.ts, operator-controls.test.ts. Existing contract returns an already generated signature when the confirmation audit alone fails, then halts. This is not a guarantee that a confirmation entry always exists. |
| FIN-09 | Policy load fails on unknown keys and malformed runtime control types; nested resolved policy objects cannot be changed via the caller's config or snapshot. | hardening.test.ts P4; policy-runtime.test.ts; targeted mutations. Configuration changes require constructing a new instance/restart. |
| FIN-10 | Chain reconciliation may release funds only for unused nonce after validity plus grace. | chain-reconcile.test.ts. RPC trust/finality matters: a dishonest or stale node that falsely answers unused can free a real spend. Use trusted finality-aware verification or leave reconciliation disabled. |

## Critical open acceptance properties

- **Delay/crash between reservation and signer callback:** the guard's pre-sign reservation has a finite expiry. A delayed
  SDK signing hook or crash after key invocation but before afterSigned needs an operation-scoped correlation/commit
  protocol. Until then, use the separate persistent signer as the authority and do not claim that the guard alone
  provides a real-money invariant under arbitrary callback delays or a compromised process.
- **Time, restart and restore:** model tests move an injected time source; wall-clock jumps, suspend/resume and restoring an
  old filesystem snapshot are not hardened against in production. A durable high-water clock plus an explicit skew policy
  and independent restore reconciliation are required before making clock-independent claims.
- **Shared wallet across agents:** each agent has its own budget. The maximum aggregate exposure is the sum of the
  configured agent allowances, not a wallet-wide cap. The existing global USD budget is per policy; its peg is an operator
  assertion, not a market price. A signer-wide cap and cross-policy asset identity/decimals contract are a separate feature.
- **Audit evidence:** distinguish intent, produced signature, delivered signature and chain settlement. A local HMAC chain
  with an external saved head helps detect tampering but is not externally immutable or an exactly-once delivery ledger.

## Independent specification challenge

See [SPECIFICATION-TESTING.md](SPECIFICATION-TESTING.md) for the separate product oracle, generated provider schedules,
and bounded counterexamples to admission vs settlement time, aggregate wallet caps, wall-clock assumptions, the halt
epoch and ambiguous provider outcomes. They must not be read as new guarantees. In addition to FIN-01/03/05/08, the
oracle predicts positive admissions, so a deny-all policy cannot accidentally satisfy acceptance. FIN-01 is defined
on a strict admission-time window and the stats endpoints now use the same boundary. Signer duplicate protection is
opt-in and has no resource URL. Empty authorization intervals are refused before the key is called.
