# Second audit response — qualification and residual risk

Baseline: 8b3dc9e0e1c0c89fd51f48023d1c4bc64ed998c8 (owner-confirmed main). Review date: 2026-12-19.
This file is the historical scope ledger for the second audit, not an external security certificate. See [AUDIT3-STATUS.md](AUDIT3-STATUS.md) for the next candidate. The candidate retains the
public npm entries and existing default client workflow where consistent with safety; see intentional changes in
CHANGELOG.md. All three branches are successive integration stages, not independent cherry-picks.

## Nine reproduced findings

| Audit ID | Candidate mitigation and evidence | Residual qualification |
|---|---|---|
| ASG-01 | Verify rotated audit from genesis with exact checkpoint; reject missing prefix, corrupt history, missing active after rotation, and short writes. audit2-regressions.test.ts, audit-durability.test.ts, M-AUDIT-EXACT-HEAD. | Independent external checkpoint still required against joint rollback or whole-tail deletion. No power-loss claim. |
| ASG-02 | Official SDK call-scoped identity, stored signing liability and payload correlation; pending/unknown operations do not age out. Real SDK delayed-call regression and outstanding mutant. | Agent key/process and registered schemes are trusted. Synthetic hook-only fallback is not a security boundary; no external request reconciliation protocol. |
| ASG-03 | Terminal record states cannot reopen, amount immutable after reservation, settled totals update once; shared store contract tests and terminal mutant. | Historical data lost before migration cannot be recovered. |
| ASG-04 | External errors retain nonce and ambiguous exposure; only trusted DefinitelyNotSignedError releases. Provider timeout and quota, generated schedules, wallet and ambiguity mutants. | Adapter trust is explicit; no real KMS/HSM or durable vendor reference/outbox yet. |
| ASG-05 | Persisted halt epoch, rechecks before invoking and delivering; independent halt/resume and delayed provider tests. | Cannot revoke already delivered authorization or atomically cancel an external key request. |
| ASG-06 | Optional shared wallet policy atomically checks aggregate exposure with agent, bound wallet/policy fingerprint. Wallet regression, restart and independent two-agent models. | Separate ledgers or outside-wallet transfers are not controlled. Policy rotation requires offline migration. |
| ASG-07 | Strict booleans, frozen/snapshotted policy and role hashes, explicit payees and domain identity in strict mode; regression and policy mutations. | Operator must choose correct assets, limits and allow-lists. |
| ASG-08 | Recheck stop/epoch after write-ahead audit, refuse if no reservation inserted; audit callback and approval digest regression. | A stop from another process is not an atomic transaction with a remote provider. |
| ASG-09 | MemoryStore rollback, unique IDs, synchronous scoped transactions, state transition constraints and SQLite parity. | Custom adapters must meet the same contract; remote SQL isolation not specified. |

## Audit PR plan (P0-1 through P2-9)

| Requested item | Disposition |
|---|---|
| P0-1 CI/audit truth | Exact checkpoint and full-history validation; pipeline failure propagation; real file paths in Stryker inventory; targeted gate clean baseline + exact failed test name + assertion marker. Full new Stryker scores, lock for Stryker transitive dependencies and complete runner pin remain open. |
| P0-2 Lifecycle | Durable signing/ambiguous and monotonic terminal decisions; async SDK call identity and approval digest. Delivered/settled-on-chain evidence and external provider operation IDs need a separate protocol. |
| P0-3 Economics | Agent and wallet admission/exposure separated from chain settlement, lifetime caps, independent model; optional pinned asset domains. No market oracle or on-chain settlement-window cap. |
| P0-4 External provider/halt/time/finality | Conservative errors, durable epoch, bounded key wait, process-skew/floor check, finalized-unused verification. Real provider faults, downtime clock continuity, independent RPC/contract verification remain open. |
| P0-5 Ledger/recovery | SQLite v3, rollback semantics, FULL sync, locked strict audit append, durable local exact checkpoint + optional external checkpoint; SIGKILL after provider entry and existing audit kill tests. No atomic audit+DB outbox, full crash-point matrix, power-loss/backup recovery or measured RPO/RTO. |
| P0-6 Transport | Strict profile mTLS and signature verification, bounded remote HTTP response and deadline, redirect rejection, authenticated concurrency quota, frozen role hashes, explicit domains. No real PKI rotation, DNS/IP allow-list control, distributed token revocation/flood defense or real KMS. |
| P1-7 Operations/performance | Configuration dry run, minimal independent lockfile (14 runtime packages), Docker CI and SBOM job, read snapshot/stats, offline workload benchmark. Image scan, signed provenance, verified immutable action/base digests, metrics exporter, full capacity/SLO matrix remain open. |
| P1-8 Rollout | Offline regression/attack/model/mutation and runbook; owner Docker + Node CI verification required then isolated testnet canary. No new network, real facilitator, externally scoped bug bounty or mainnet exercise performed. |
| P2-9 Protocol/DB | Deliberately keep current EVM exact/local SQLite and public module boundaries. PostgreSQL/other protocols premature until economic and recovery gates are met. |

## Measurements on this candidate

Node 24.24.0, Linux x64, mock providers, no real funds. At full coverage: 44 test files, 751 tests passed.
Statements 95.49%, branches 91.36%, functions 97.89%, lines 97.03%; existing coverage floors unchanged.
All 21 targeted security mutants killed with the strengthened assertion gate; not a fresh Stryker score.
Extended seed 20261219 / 1000 histories per generated campaign: 20 specification tests passed. The mixed synchronous
histories had 12,053 steps per store; the separate schedule campaigns add asynchronous obligations and window changes.
Attack table regenerated with the Node tsx loader and unchanged. The sandbox disallows the tsx CLI IPC listener, so
node --import tsx attacks/run.ts was used rather than npm run attacks; owner Docker runs the ordinary command.

### Admission benchmark

Synthetic half-recent/half-old signed records, lifetime caps enabled, no network/KMS/TLS/audit fsync. Measurements include
synchronous admission and store work; concurrent samples share one JS process. Small run 100 requests, large run only 10
requests, so large-run tail percentiles are descriptive rather than stable SLO estimates. RSS is process-wide (SQLite
runs after MemoryStore). These are measurements, not capacity guarantees.

| Store | Rows | Agents | Concurrency | p50 ms | p95 ms | p99 ms | admissions/s |
|---|---:|---:|---:|---:|---:|---:|---:|
| Memory | 1,000 | 10 | 10 | 5.02 | 9.66 | 13.40 | 1,020.0 |
| SQLite | 1,000 | 10 | 10 | 38.50 | 66.93 | 71.06 | 146.6 |
| Memory | 100,000 | 100 | 10 | 865.18 | 2,533.16 | 2,533.16 | 3.95 |
| SQLite | 100,000 | 100 | 10 | 5,724.19 | 14,232.54 | 14,232.54 | 0.70 |

The large-history workload is not acceptable for a latency-sensitive service; its observed RSS also exceeds the
default 256 MiB container limit. Full history scans under lifetime policies need a separately verified aggregate
projection and bounded work before this scale can be supported. The 1M-row run and sustained contended workloads
are intentionally not declared passed. See npm run benchmark and tune from evidence, not marketing.

The 14 locked packages were independently copied from installed exact-version packages into an isolated directory;
signer and viem imports succeeded. This is not an npm registry clean install: the offline cache lacked a tarball.
The CI runtime job performs the actual lockfile install, audit, SBOM and image smoke test when executed on GitHub.

## Acceptance

Run the commands in OPERATIONS.md in a fresh checkout, including Docker, then review GitHub CI and full Stryker.
Never run acceptance against a real wallet or existing ledger. Do not force-push; review migration on a disposable copy.
A green suite is necessary but not enough for real funds. The documented residual gates are release blockers for
a service that promises the stronger guarantees, even if this candidate is accepted for testnet.
