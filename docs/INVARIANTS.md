# Financial and security invariants

These are acceptance contracts, not a formal proof. Existing identifiers in THREAT_MODEL.md, ARCHITECTURE.md and
properties.test.ts are kept for historical continuity; IDs below refer to the operator's acceptance contracts.
The boundary is the supported EVM exact scheme, an honest signer host, explicitly configured policies and local SQLite.
Neither a resource-server receipt nor an agent's assertions are trusted to free authorized spend.

| ID | Contract | Evidence / remaining limit |
|---|---|---|
| FIN-01 | For each asset and agent the sum of active reservations and charged signatures plus the candidate cannot exceed the configured budget at admission. The signer admits atomically. | properties.test.ts I1/I4; multiprocess.test.ts; signer-concurrent-budget.test.ts (128 requests, 2 services, exact 5 + 3). Budget windows use local wall time, not block time. A real chain settlement window is not the same quantity. |
| FIN-02 | Each authorized signer request has a stored nonce/amount and a successful write-ahead audit operation before key invocation. | signer.regressions.test.ts; audit-failure.test.ts; operator-controls.test.ts. Database/log are not a distributed transaction. Crashes can leave conservative reservations. |
| FIN-03 | The schema, recipient, network, asset, amount and authorization validity checked by the signer are the facts supplied to its key provider. | signer.test.ts, fuzz.test.ts, signer.regressions.test.ts; canonical schema frozen. Adapter is trusted; strict profile requires operator-pinned domain name/version; on-chain contract metadata is not independently attested; AWS KMS testnet acceptance is owner-reported for earlier candidates; other HSMs and current deployment require qualification. |
| FIN-04 | An already recorded signer nonce cannot be signed again across agents on that store. | signer-concurrent-budget.test.ts; signer.test.ts. Memory store restart and rollback of a DB backup are outside this guarantee. Do not prune signer history. |
| FIN-05 | A halted barrier refuses new admissions. Signer rechecks before key invocation and before releasing an in-flight signature; halt observed during key operation withholds result but charges it. | operator-controls.test.ts, signer-roles.test.ts, properties.test.ts I5. Not atomic with an external provider across processes; already delivered authorizations are not revoked. |
| FIN-06 | Untrusted receipts cannot lower the amount or release budget. Unknown/replayed nonce never consumes a different pending signature; only a signed nonce-less entry may use arrival-order fallback. | nonce-matching.test.ts, untrusted-receipt.test.ts, properties.test.ts I2/I6. Official SDK operation identity is tested with delayed callbacks; synthetic nonce-less fallback remains a limited compatibility path. |
| FIN-07 | Unresolved signatures that age out of the daily window do not disappear from lifetime accounting; guard pruning preserves retained unresolved records and settled totals. | store-v2.test.ts, chain-reconcile.test.ts, properties.test.ts I3. Signer counts its own full per-agent history. Restoring an old backup can break this; lost historical rows cannot be reconstructed by the migration. |
| FIN-08 | Failed mandatory write-ahead checks refuse payment; failed resume audit leaves halt in place. | audit-failure.test.ts, operator-controls.test.ts. Legacy contract returns an already generated signature when only confirmation audit fails; strict profile withholds it. Both halt. This is not a guarantee that a confirmation entry always exists. |
| FIN-09 | Policy load fails on unknown keys and malformed runtime control types; nested resolved policy objects cannot be changed via the caller's config or snapshot. | hardening.test.ts P4; policy-runtime.test.ts; targeted mutations. Configuration changes require constructing a new instance/restart. |
| FIN-10 | Chain reconciliation may release funds only for trusted finalized-unused nonce after validity plus grace. | chain-reconcile.test.ts. RPC trust/finality matters: a dishonest or stale node that falsely answers unused can free a real spend. Use trusted finality-aware verification or leave reconciliation disabled. |

## Stronger scoped properties and remaining assumptions

- **Delay and crash:** official SDK call identity and durable signing/ambiguous rows keep exposure charged across windows.
  A process killed inside the provider call leaves a durable signing row; a new signer cannot reuse the nonce or admit
  another agent beyond the wallet cap. Recovery of an unknown external provider operation still requires evidence.
- **Time, restart and restore:** strict mode checks process elapsed time and a persistent wall-clock floor. It cannot
  prove the elapsed time over downtime or detect joint rollback without independently retained checkpoints.
- **Shared wallet:** optional wallet policy is atomically enforced across agents on the same ledger. It does not cap
  spend outside that ledger or change chain settlement economics. Global USD accounting assumes the configured peg.
- **Audit evidence:** exact HMAC checkpoints and append locking detect several history failures; they do not provide
  external immutability, an atomic transaction with the JSONL file, or an exactly-once delivery ledger. The opt-in financial transition outbox is atomic with SQLite, not the entire semantic JSONL log.
- **Performance:** Exact signer lifetime projections avoid full historical scans in supported SQLite admission paths; unresolved-heavy workloads and alternative store paths still require measurement. Do not use a synthetic benchmark as a
  production capacity guarantee. See [AUDIT2-STATUS.md](AUDIT2-STATUS.md).

## Independent specification challenge

See [SPECIFICATION-TESTING.md](SPECIFICATION-TESTING.md) for the separate product oracle, generated provider schedules,
and bounded counterexamples to admission vs settlement time, aggregate wallet caps, wall-clock assumptions, the halt
epoch and ambiguous provider outcomes. The abstract witnesses are not implementation bugs by themselves; the new scoped controls have separate implementation tests. In addition to FIN-01/03/05/08, the
oracle predicts positive admissions, so a deny-all policy cannot accidentally satisfy acceptance. FIN-01 is defined
on a strict admission-time window and the stats endpoints now use the same boundary. Signer duplicate protection is
opt-in and has no resource URL. Empty authorization intervals are refused before the key is called.
