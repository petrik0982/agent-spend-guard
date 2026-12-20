# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versioning: [SemVer](https://semver.org/).
Before 1.0, any change to a default that loosens or tightens what a policy allows is marked **BREAKING**, even in a minor version.

## [Unreleased]

### P19–P30 adversarial candidate

- Optional durable policy-generation fencing and conservative wallet settlement-window exposure. Preserve the legacy admission-window semantics unless explicitly enabled. The exposure reference scan requires retained rows.
- Bind guard reservations to resource requirements and the halt epoch; strict signer withholds an expired provider result while retaining its liability.
- Reject a retreat of the faster finalized RPC even above the common height; optional finalized age limits and restart clock-gap checks.
- Bound authenticated request-body time and expose local, bounded-cardinality saturation counters.
- Add isolated loopback boundary, independent digest, signed collector, process-death and composed state-histories checks. The collector is an optional example, not a runtime dependency or a remote production service.
- Run existing release workflows on audit4 release candidates, capture the tested package and digest, and include the extracted security modules in mutation scope. See [adversarial qualification](docs/ADVERSARIAL-QUALIFICATION.md) for limitations and required external evidence.

### P18.2 projection mutation hardening

- Extend the exact SQLite projection suite with mixed-scope, mixed-precision aggregation, lifetime-only unresolved storage, underflow rollback, exact expiry and non-finite timestamp cases. Retain the existing mutation score and inventory thresholds; no runtime or schema change.

### P18.1 container acceptance correction

- Correct the stale SQLite v4 assertion in the actual-image smoke probe to the independently expected v6 contract and require the v5/v6 schema objects. Exercise the same read-only probe against compiled storage (old, future and incomplete schemas must fail).
- Include the SLO and probe tests in the disposable Docker acceptance build and the CI tooling gate; the production runtime closure, vulnerability gate and application code are unchanged.

### P11–P18 assurance candidate

- P11: observable finality polling and sealed, read-only continuation of completed testnet scenarios; no repeated payment.
- P12: single assurance entry point, trust-boundary diagram, production requirements, compatibility and migration guide.
- P13: opt-in SQLite financial transition outbox (schema 5); acknowledged exact-prefix delivery with durable retries. Existing keyed audit is unchanged.
- P14: independent two-RPC finalized agreement, conservative disagreement/timeout handling.
- P15: optional mTLS leaf-to-principal pins, controlled rotation and PEM CRL support; external PKI remains the operator's responsibility.
- P16: schema 6 exact unresolved projection and indexed bounded quota, unresolved-heavy workload and configurable SLO gate.
- P17: separate atomic admission and provider deadline/verification within signer lifecycle.
- P18: expanded exact-candidate release gates and independent staging penetration-review charter. Not a production authorization.

### P8–P10 qualification follow-up

- Opt-in real Base Sepolia x402/KMS qualification with finalized receipt, transfer and nonce proof, exact payer/receiver balance reconciliation, isolated 0.002 testnet USDC cap, persistent private ledgers and refusal/restart evidence. Legacy demo remains available.
- Mixed high-cardinality million-row stress and measured anchored recovery campaigns, deterministic ambiguous provider failures, independent exact ledger census and release CI artifacts. No new runtime dependencies or schema change.
- Exact-candidate evidence consistency gate and independent reviewer charter. Actual external execution, staging storage qualification and independent review remain release requirements.

### Mutation and KMS qualification follow-up (P6.1, P6.2, P7)

- Strengthen existing signer, recovery, SQLite, transport and KMS tests against documented original survivors; preserve the independent product contracts.
- Pin current GitHub Actions releases and enforce fresh per-module mutation score, killed-only, coverage and inventory floors based on actual owner reports. Correct duplicate checkout inputs in the secrets workflow and add strict workflow YAML validation in CI.
- Reject empty prepared SQL at the common SQLite boundary, include the boundary in Stryker and remove all native-crash exceptions from the mutation gate. Existing score and inventory floors are unchanged.
- Fix canonical bigint handoff from SignerService to KMS without changing JSON wire syntax or uint256 bounds.
- Extend isolated real KMS acceptance with response-loss, late-response and actual access-denied scenarios, persistent ledger and keyed audit checks. The actual AWS/CloudTrail and new CI results remain external acceptance gates.

### Container hardening (P6)

- **Container operator change:** the signer runtime now uses shell-free Node 22 Distroless Debian 13. No global npm/Yarn/Corepack tools or compiler; UID/GID 1000, CLI commands, volume paths and HTTP healthcheck semantics are retained. Debugging through `sh` inside the signer is no longer supported.
- Pin current runtime and builder digests for acceptance; CI verifies the runtime vendor signature, runs the actual image with a disposable volume and tests a synthetic signature and restart budget/nonce persistence.
- Preserve the HIGH/CRITICAL CVE gate and reject every detected secret; CI report strips raw snippets and image configuration. A failed Stryker, container smoke or scan remains a blocker. Actual P6 Docker/Trivy evidence must be supplied by owner or CI.

### Audit follow-up (third review)

- **BREAKING:** SQLite schema 4 adds exact transactional signer accounting projections. One-way migration; take an offline backup and stop all writers before upgrade. Wallet-wide and per-agent accounting preserve strict time boundaries and arbitrary-precision amounts.
- Optional programmatic AWS KMS secp256k1 adapter, with real-provider and Base Sepolia acceptance commands; no AWS SDK dependency or mainnet certification.
- Offline pinned-anchor backup/restore, projection integrity check and fail-closed stale checkpoint rejection. Actual physical storage qualification and independently authenticated checkpoint retention are operator requirements.
- Expanded load profiles and multiprocess wallet lifetime test; fresh Stryker matrix and container vulnerability/secret scan; external acceptance remains separate. See docs/AUDIT3-STATUS.md.

### Audit follow-up (second review)
- **BREAKING:** durable signing and ambiguous records, monotonic terminal transitions, conservative handling of external provider errors and exact operation identity for the official x402 client. SQLite schema 3 is an in-place, one-way migration. Do not downgrade or prune signer history.
- **BREAKING:** complete audit history and exact checkpoint validation, short-write rejection, finalized-unused refunds only, stricter remote HTTP response limits and runtime configuration.
- Optional wallet-wide policy, durable halt epochs, production-profile downgrade protection, domain pins, provider/HTTP concurrency limits and strict clock checks.
- Strict profile requires an external account, durable ledger, keyed audit and mTLS; it checks returned signatures and refuses unmatched audit checkpoints. The later AWS adapter is a separate programmatic integration, not mainnet certification.
- Isolated signer runtime lockfile, offline config validation, admission benchmark, runtime CI/SBOM job, independent two-agent provider model and abrupt process-death recovery test. See docs/AUDIT2-STATUS.md.

### Fixed
- **BREAKING (explicit duplicate policy):** signer duplicate detection now works when enabled; identical agent/network/asset/payee/amount requests inside the configured window are refused even with a new nonce. Default remains disabled. Older signer ledger rows continue to work.
- **BREAKING (long duplicate windows):** guard and signer look back over the configured duplicate window even when it exceeds one day. Guard operators must retain that history when pruning.
- **BREAKING (validity):** the signer refuses an empty or inverted authorization interval with `TIMEOUT_INVALID` before invoking the key.
- Guard and signer statistics match admission accounting at the exact 24-hour endpoint.
- Freeze the canonical EIP-3009 type descriptor at runtime so a parser consumer or account adapter cannot modify the schema used to validate later requests.
- **BREAKING (operator control):** an empty halt reason still stops spending; a resume whose audit write fails leaves the flag set. The signer rechecks halt before invoking the key and withholds an in-flight result if a halt is observed while the provider is signing (the signature remains charged). Already delivered signatures cannot be revoked.
- SQLite pruning retains unresolved signed/disputed rows until the guard has folded them into lifetime totals. Pruning before the next payment or after a shutdown no longer forgets those signatures.
- **BREAKING (hook correlation):** unknown, replayed or missing authorization nonces no longer consume another payment's reservation. The nonce-less arrival-order fallback applies only to signatures that had no nonce; a failed write-ahead audit removes its own reservation, not the oldest one.
- **BREAKING (runtime configuration):** policy controls reject non-boolean values, non-array lists and null numeric limits; the resolved policy is an immutable snapshot, including nested arrays and asset rules. Change config by creating a new guard or signer, not by mutating a live policy.
- A failure before signing released the OLDEST pending payment with the same URL, payee and amount, even one that was already signed and waiting for its receipt. That signature could still be spent, yet its budget was freed. Found by the new property tests; now only an unsigned reservation is released. Also: refusal messages no longer throw on typed data whose `primaryType` is an object without a prototype.

### Added
- Shared independent test fixtures and shared rolling-window rules within the existing policy/store module boundaries, without removing behavior assertions or changing public entry points.
- Independent product-contract model, generated mixed histories for MemoryStore and SQLite, and randomized asynchronous provider schedules, with seed/path replay and outcome telemetry.
- Bounded falsification of five product assumptions, with alternative model controls and a positive liveness check; see docs/SPECIFICATION-TESTING.md. Five stronger production guarantees remain open, not silently enabled.
- Five distinct additional targeted code mutations and a separate CI specification-exploration campaign.
- Offline Docker Compose `acceptance` service: typecheck, build, coverage floors, mock attack table and targeted mutations with no external network after image build.
- Focused security mutation gate: eight isolated deliberate regressions must fail their named assertions; separately keep Stryker for overall module scores.
- Signer `GET /readyz` reports 503 when halted or the stop state cannot be read, without exposing details. `/healthz` remains a liveness probe. Reject invalid request/auth bounds and reject `listen()` on bind errors.
- Mutation round: `src/money.ts` 78.4 → 91.9 %, `src/audit.ts` → 84 % (see docs/MUTATION-LEDGER.md).
- Text that a server controls (scheme, network, asset, host, URL in a 402) is cleaned before it appears in a refusal that the agent reads or in an approval prompt: control characters, ESC, bidirectional and zero-width characters and line breaks are replaced, length is bounded (`src/sanitize.ts`). Audit lines keep the raw value as JSON-escaped data.
- Property and fuzz tests (fast-check, dev dependency): random histories with lying/missing/late receipts and clock jumps, restarts and pruning, parallel guards, kill switch; metamorphic host tests; fuzzed amount and typed-data parsers. Replay a failure with `FC_SEED`, scale with `FC_RUNS`.
- Policies are validated at load: networks must be `eip155:<id>` and addresses 0x plus 40 hex digits (BREAKING for typos and non-EVM chains, which used to be accepted and case-folded). The signer stores nonce, payer and validity of each signature as columns.
- Repository hygiene: `coverage/` is no longer tracked (it was, despite being ignored), a test fails if generated files, env/key files or database/audit files are ever tracked, a `secrets` workflow scans history with gitleaks (test TLS keys allow-listed).
- Audit log durability: every entry is flushed (fsync) before `append` returns, the last line is read from the end of the file instead of the whole file, optional rotation (`auditMaxBytes`, signer config `auditMaxBytes`) with one continuous hash chain across files and `AuditLog.verifyRotated`, and `AuditLog.repairTail` for a line torn by a crash. A last line without its newline now stops the writer too. Option `fsync: false` exists for tests.
- `chainVerifier` option and `guard.reconcile()`: ask the token contract whether a signature was spent; settle it if so, give the budget back only for "unused" after `validBefore` + grace. `viemChainVerifier` adapts a viem public client without importing viem. Nonce, payer and `validBefore` are stored with each signature.
- A signature that nobody resolved is presumed spent after 24 h so it stays in the lifetime budget. A late receipt with a known nonce is matched for as long as its record counts.

### Changed (store schema v2)
- SQLite schema is now version 2. Running totals (settled amount per network and asset, set of paid recipients) make the lifetime budget and the "new recipient" rule independent of history length; the decision reads only the last 24 h of rows. Old files upgrade in place and the totals are computed from their settled rows. `prune()` no longer loses the lifetime memory.
- Records carry `nonce`, `payer`, `validUntil` (needed by the coming chain check). A file written by v2 is refused by older versions, by design.

## [0.1.0] - 2026-12-18

First tagged version. Testnet only, not audited by third parties. The package is not on npm; the unscoped name `agent-spend-guard` there belongs to
someone else's unrelated project.

### Security (second independent audit, 2026-12-18)

- **Unconfirmed payments count 24 h, BREAKING:** the first fix released a refused or unanswered payment when its authorization expired, but the server could have submitted it before then and never said so, so "expired" proved nothing about the money. Now a payment with a signature and no believable outcome counts for the full 24 h window, like the signer does. Test T5 was rewritten for that.
- **W4, fixed:** responses are matched to reservations by the authorization nonce, not by the order they arrive in; with two identical payments in flight the receipts could land on each other's records.
- **W3, fixed, BREAKING:** a validity below 10 s (or below the policy maximum when that is smaller), a fraction, NaN or a non-number is refused as `TIMEOUT_INVALID`; before, a reservation could be born already expired and stop counting while its signature existed.

- **High, fixed:** the guard believed the resource server's payment receipt. A server holding a signed authorization could report `amount: "0"` or `success: false`, the guard freed the budget, and the server kept signing opportunities: 20 USDC signed against a daily budget of 5 in the reproduction. Now the receipt never lowers the books: a settled record counts at the full signed amount (a different claimed amount is only logged), and `success:false` leaves the record counted as the new state `disputed` until the authorization expires. BREAKING for anyone who relied on a failed or smaller settlement returning budget at once. Attack A11 added (bare client $8, guarded $2); the combined attack totals are now $108.05 and $6.01. The old test T2 pinned the wrong behaviour and was rewritten.

### Security (found by an independent audit, 2026-12-18)

- **P1** Hosts are normalised everywhere (case, trailing dots, IPv6 brackets): `evil.com.` no longer slips past a block list.
- **P2** BREAKING: the signer refuses an agent without a non-empty `allowedPayTo` unless `allowAnyPayee: true` (written to the audit log). `signer:init` no longer defaults to a burn address.
- **P3** BREAKING: the signer CLI requires `dbPath` and `auditPath`; `--ephemeral` and `--stdout-audit` exist for development.
- **P4** BREAKING: unknown keys in a policy, an asset rule, an agent entry or `signer.config.json` are errors, with a "did you mean" hint.
- **P5** BREAKING: `SqliteStore` moved to `@petrik0982/agent-spend-guard/sqlite`; importing the package root no longer loads `node:sqlite`. Minimum Node is now 22.13.

### Added (audit)

- **P9 (part 2):** optional HMAC-SHA-256 audit chain (`auditKey` for `SpendGuard` and `SignerService`, `auditKeyEnv` in `signer.config.json`, minimum 32 bytes, never written to the log). `AuditLog.verifyFile(path, { key, head })`, `audit.head`, tail-truncation check against a remembered head. The signer CLI warns when no key is configured. A keyed log cannot be opened without its key, and a plain log cannot be opened with one: start a new file when switching.

### Changed (entry points, BREAKING)

- **PR-5 (as entry points, not as three packages):** the package root is now the agent side only (`SpendGuard`, policy, audit log, stores, `createRemoteSigner`). Everything that holds or uses a signing key (`SignerService`, `createSignerServer`, `sha256Hex`, `tokenMatches`, `parseTransferAuthorization`, `SignerDenied`, the key-source helpers and their types) moved to `@petrik0982/agent-spend-guard/signer`. `test/boundaries.test.ts` fails the build if the root ever reaches the signer files, `viem/accounts` or `node:sqlite`, or if the signer imports the guard. A split into separate npm workspaces was deliberately not done: it changes the Docker image and the lockfile and cannot be verified without Docker; the import-graph test enforces the same boundary.

### Added (signer transport and key handling)

- **P7:** optional TLS for the signer (`tls.certFile/keyFile`, optional `clientCaFile` for mutual TLS; TLS 1.2 or newer) and `createRemoteSigner({ tls: { ca, cert, key } })`. Off by default; a warning is printed when listening on a non-loopback address without it.
- **P8:** BREAKING for anyone serving a main network from a key file: the signer refuses to start when a plaintext key would serve a network that is not a known testnet, unless `acknowledgePlaintextKeyOnMainnet` (config) / `--i-accept-plaintext-key-on-mainnet` is given; the choice is audited in `signer_started`. `SignerOptions.account` is now any `{ address, signTypedData }` and `keyProtection: "external"` marks a KMS/HSM-style account. No KMS/HSM adapter is included.

### Changed (BREAKING)

- **P6:** `SpendGuard` refuses to start without a non-empty `policy.allowedHosts` and `policy.allowedPayTo`, unless `allowAnyHost: true` / `allowAnyPayee: true` is passed. The choice is written to the audit log (`guard_started.anyHost/anyPayee`) and warned on the console. Code that relied on the old permissive default must add one of the two. Attack scenarios and demos opt out explicitly; the attack table is unchanged.

### Added (store)

- **P10:** the SQLite file records its schema version (`PRAGMA user_version = 1`). Files made by earlier builds are upgraded in place (rows and flags kept); files from a newer version are refused and left untouched. Many processes opening one old file together migrate it once. `SqliteStore.prune(olderThanMs)` removes expired history (never automatic). Statements are prepared once instead of per call.

### Added (signer access)

- **P12:** token lists for rotation without downtime (agents and admin, up to 4 hashes each); narrow `haltTokenSha256` (can only stop signing) and `statsTokenSha256` (read-only) roles; start-up refuses a token hash shared by two owners; `x-request-id` on every response and request id plus caller address in the audit entries a request causes, with the role on `halted`/`resumed`. Existing configs keep working unchanged. `halted`/`resumed` entries now carry extra fields.

### Changed (tooling)

- **P14:** ESLint (type-aware: floating promises, misused promises, `any`, exhaustive switches) and Prettier run in CI; the tooling lives in `tools/` with its own lockfile so it never enters the signer image. Stricter `tsconfig` (`exactOptionalPropertyTypes`, `noUnusedLocals/Parameters`, `noImplicitReturns`, `noImplicitOverride`, `isolatedModules`). The whole code base was reformatted once (no behaviour change; 299 tests unchanged). The signer's HTTP handler can no longer turn a failure while answering into an unhandled rejection.

### Added (budgets and memory)

- **P13:** `globalDailyBudgetUsd` (one rolling 24 h ceiling over all assets marked `usdPegged`, new code `OVER_GLOBAL_BUDGET`). The signer's failed-login table has a ceiling (`maxTrackedAddresses`, default 10000). The guard forgets reservations that have expired.

### Fixed

- A payment that was signed but never answered used to stay in the guard's queue and was matched to the NEXT identical payment, which then settled the wrong record. Found while bounding the queue (P13).

- **P9 (part 1):** an audit log that cannot be written no longer produces undefined behaviour. The signer writes `sign_authorized` before it signs (new event; `signed` is now the confirmation). Before a signature: refuse with `AUDIT_UNAVAILABLE`. After one: keep the result, keep counting it, halt, call `onAuditFailure`. `AuditLog.append` throws `AuditWriteError` and refuses to append after a torn last line. BREAKING for log consumers: new event `sign_authorized`, and a guard or signer may now halt itself.

- **P11 (confirmed, then fixed):** a redirect answering the paid request sent the signed `PAYMENT-SIGNATURE` header to the other origin. It is now followed only within the origins the guard evaluated; otherwise the 3xx is returned and `redirect_blocked` is logged.

- Opening one SQLite file from many processes at once failed with "database is locked" (found by the Node 22.13 CI job).
- Parallel identical payments could be matched to the wrong reservation.
- The audit chain broke when several writers shared a file (reduced; see `docs/LIMITS.md`).
- A legitimate agent sharing an IP address with an attacker could be locked out of the signer.
- `signer` with `approveNewPayees` always denied; it is now rejected at start-up.

### Added

- Hardened signer container image (compiled code only, user `node`, read-only filesystem, no capabilities, limits).
- Regression tests for every audit finding, a multi-process race test, `docs/MUTATION-LEDGER.md`, coverage floor, Node 22.13/22/24 CI matrix, packed-install check, CodeQL, dependabot, a daily Stryker run.
- `SECURITY.md`, `CONTRIBUTING.md`, `docs/THREAT_MODEL.md`, `docs/ARCHITECTURE.md`, `docs/LIMITS.md`, `docs/ERRORS.md`.

### Changed

- The package is named `@petrik0982/agent-spend-guard`.
