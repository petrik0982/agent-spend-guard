# Limits

What this project does **not** protect against. If one of these matters to you, do not rely on it yet.

## Not verified

- **No external security audit.** An independent review exists (the 2026-12-18 audit; its findings are tracked in the
  pull requests and in `CHANGELOG.md`), but it was a review of the code, not a penetration test of a deployment.
- **Test network only.** Run live against Base Sepolia with testnet USDC. Mainnet, Solana, the `upto` scheme and facilitators
  other than the public testnet one are untested.
- **Mock-based attack suite.** `npm run attacks` plays hostile behaviour against a server we wrote. It shows what the
  guard does in those scenarios, not that no other attack exists.
- **Coverage and mutation score** are published in `docs/COVERAGE.md` and `docs/MUTATION-LEDGER.md`; the mutation
  scores are historical module-specific measurements, not a score of every new commit. The focused targeted-mutant gate is separate.

## By design

- **A legitimate-looking spend cannot be told from an attack.** An allowed recipient, a fair price, spread out in time:
  the guard only caps it with the budgets (row L1 of the attack table).
- **Budgets are in token units, not dollars.** There is no price oracle; use stablecoins. Each asset has its own
  budget, so three assets can spend three budgets.
- **Audit durability is tested against kill -9, not against power loss.** Entries are fsynced, but whether the disk really persists them is up to the hardware and file system. Rotation does not archive or delete old files; do that yourself, and keep a recent `head` somewhere else.
- **We cannot see the chain.** A signed authorization may be settled any time before it expires, so the signer counts completed signatures in the rolling admission window; unresolved signing/ambiguous obligations remain charged until safely resolved. This can
  under-use the budget. This accounting assumes reliable time, storage, and the supported signer/hook lifecycle.
- **We read the chain only if you give the guard a `chainVerifier`.** The receipt is written by the resource server, which
  holds the signed authorization and can submit it itself, so the guard ignores what it says about the amount or the outcome:
  an unconfirmed signature counts in full for 24 h, like every signature in the signer. With a verifier, `guard.reconcile()`
  asks the token contract (`authorizationState`) and either settles the record (used) or gives the budget back only upon a
  trusted finalized-unused observation strictly after `validBefore` plus a grace period. An RPC that fails or lags answers "unknown", which releases nothing. A
  signature nobody resolved after 24 h is presumed spent and stays in the lifetime totals. The verifier is only as honest as your RPC node.

## Not built yet

- **Live KMS/HSM certification.** A programmatic AWS KMS secp256k1 adapter is included; see [AWS-KMS.md](AWS-KMS.md).
  Owner-reported AWS/testnet acceptance and provider response-loss/deadline/IAM denial drills exist for earlier candidates. Renew evidence for the exact new candidate; independent deployment qualification remains pending. Google, Azure and hardware module
  adapters are not supplied. The standalone CLI still reads a key from the environment or a file. Do not use a
  mainnet key. The strict application integration needs external credentials, mTLS and persistent independent audit checkpoints.
- **TLS has no certificate management.** The signer can serve HTTPS and demand client certificates, but it does not
  reload certificates without a restart or fetch revocation lists automatically. Optional configured CRLs and leaf pins bind a
  certificate to the bearer principal; without pins a trusted CA certificate plus a valid token works. It was tested with throw-away certificates, not against a
  production PKI. Without `tls` it speaks plain HTTP: keep that on loopback or a private network.
- **Audit log integrity.** Without `auditKey` the chain is plain SHA-256: it detects edits and deleted lines, not a
  rewrite of the whole file (measured in `test/audit-keyed.test.ts`). With `auditKey` (HMAC-SHA-256, at least 32 bytes) a
  rewrite needs the key. The key protects against someone who can change the file but cannot read the process
  environment (a backup, a shared volume, another account); it does **not** protect against root on the machine that
  runs the signer, which can read both. A cut-off tail is detected only if you kept the last position
  (`audit.head`) somewhere else and pass it to `verifyFile(path, { head })`. There is no key rotation: a new key means
  a new log file. The key is not stretched or derived; use random bytes. Ship entries off the machine (`onAuditEvent`) for more.
  The strict signer locks each append and checks the durable head; use one file per signer process. Schema 5 offers an opt-in transactional financial transition outbox, not atomic delivery of every semantic JSONL event. See [FINANCIAL-OUTBOX.md](FINANCIAL-OUTBOX.md).
- **When the audit log cannot be written** (tested with injected failures and one real deleted directory): before a
  signature exists the payment is refused (`AUDIT_UNAVAILABLE`) and the reservation is given back. After a signature
  exists the spend stays counted, and the guard or signer halts (strict signer withholds the signature); it stays halted after the disk
  recovers until an operator successfully audits `resume()`, and `onAuditFailure` (default `console.error`) is called. A half-written
  last line is never appended to: the next write fails with `AuditWriteError` until the file is repaired. Not tested:
  a disk that fills mid-line on the real file system, and a log on a network drive.
- **Tokens.** Static bearer tokens: rotation means editing the config and restarting the signer (two hashes may be valid at
  once, so no agent is cut off), there is no expiry, no per-token rate limit and no revocation list apart from removing the
  hash. Roles are agent, admin, halt-only, and stats-only. The address in the audit log is the TCP peer,
  which behind a proxy or a Docker bridge is the proxy; `x-forwarded-for` is deliberately not trusted.
- **Allow-lists are required, but their content is yours.** `SpendGuard` refuses to start with an empty `allowedHosts` or
  `allowedPayTo` unless `allowAnyHost` / `allowAnyPayee` is passed (audited, with a warning). A list that is too wide
  (`*.com`) is accepted; the guard cannot judge it. Wildcards match subdomains only, never the bare domain.
- **Redirects of the paid request (audit item P11, confirmed and fixed):** plain `fetch` forwards the payment header to a
  different origin on a redirect. `guard.fetch()` now follows redirects of the paid retry by hand, only to the origin
  that was asked and the origin the 402 came from (at most 5 hops); anything else is returned as the 3xx response and
  logged as `redirect_blocked`. This covers only requests made through `guard.fetch()`; a client wired up without it is
  not protected. A cross-origin redirect after a payment means the paid content is not delivered (the money may still
  be spent); the caller sees a 3xx. A redirect that changes a POST into a GET drops the body. Not tested: HTTP/2,
  proxies, a non-Node `fetch`.
- **SQLite store:** synchronous (a busy database blocks the event loop for up to 5 s) and it relies on `node:sqlite`,
  which Node still marks experimental. The file carries a schema version (`PRAGMA user_version`, currently 6); a file
  from before versions existed is upgraded in place on first open, a file from a newer version is refused. There is no
  downgrade. Records are kept until you call `SqliteStore.prune(olderThanMs)` (minimum 2 days; removes only records whose
  creation and validity both ended before the cut-off, excluding unresolved signing/ambiguous/signed/disputed rows); it is never called for you.
  The guard preserves settled lifetime totals and known payees. Do not use pruning as a retention policy on a signer's database: per-agent history and nonce memory must be retained. Not tested: a file on a network drive, a database beyond the measured million-row synthetic workload, a power cut during migration (the step runs in one transaction, which SQLite guarantees).
- **No metrics endpoint**, no dry-run (shadow) mode. Signer requests have IDs in HTTP responses and relevant audit events. Liveness and readiness are distinct probes; readiness is not a write or key-provider test.
- **Clock and crash gap:** injected time is tested, but the strict profile fences process-local clock jumps and persisted clock rollback; forward jumps across downtime, joint backup rollback and real provider reconciliation need further controls. See INVARIANTS.md.

### Product assumptions challenged by independent models

The authorization admission cap is not a cap on debits settled in a later rolling window; per-agent allowances alone are not wallet-wide allowances. Optional aggregate wallet policy, durable halt epochs and unknown-outcome retention now address three earlier witnesses within a shared ledger. Wall-clock changes across downtime can still alter budget windows. An external provider exception is not proof that a signature never escaped. See [SPECIFICATION-TESTING.md](SPECIFICATION-TESTING.md) for bounded witnesses and
proposed stronger requirements. Do not use those proposed controls as current guarantees.

- **Container supply chain.** The minimal signer image removes global build tools, uses current Debian 13 Distroless and is subject to a digest-specific scan and vendor signature gate. This does not prove no embedded runtime bugs, no build-time dependency risk or a clean host. A new image or scanner DB requires new evidence; see [CONTAINER-SECURITY.md](CONTAINER-SECURITY.md).
