# Security test plan and release backlog

This is the continuation of the two supplied audit proposals. P0 gates are required for any real-funds claim, not merely
for a testnet PR. Tested below means a test exists and is run by the suite; it does not mean the entire attack category is
closed. Existing behavior is retained except the explicitly documented fail-closed corrections in CHANGELOG.md.

| Audit category | Existing/new evidence | Next work (open unless stated) |
|---|---|---|
| A: identity/spoofing | policy, hardening, fuzz, redirect, signer typed-data, policy-runtime tests | P0: DNS rebinding/egress policy, trusted origin lifecycle, immutable exact payment operation, pin/verify token domain where possible |
| B: time | injected time in properties and signer regressions | P0: persistent clock high-water and clock-skew policy; test monotonic vs wall clock, restart, NTP jumps, validity edges |
| C: budget/nonce | amount BigInt, maps, untrusted-receipt, store-v2, signer concurrent burst + prune; per-agent budgets | P0: delayed signing/settlement race and wallet-wide cap design; model mixed assets, independent signer history, restore rollback; no price oracle |
| D: loops/idempotency | attacks A2/A3/A8/A9, rate/duplicate policy | P0: idempotent operation IDs; retry storms and delayed callback harness; P1: SDK compatibility under retries |
| E: crashes/recovery | audit-durability SIGKILL, SQLite migration/open tests, unresolved retention across reopen | P0: kill signer at reserve/key/audit/delivery boundaries, disk full and snapshot rollback tests; preserve audit/DB consistency |
| F: overload | body limits, tracker bounds, 128 signer burst, 8-process guard; readiness | P0: timeouts/slow bodies, bounded response reading, budgeted concurrency; P1: load/SLO/capacity, event-loop delays and storage stress |
| G: injection/supply chain | typed-data parser fuzz, sanitized display, runtime config, strict keys, gitleaks/CodeQL workflows | P0: lockfile review, actual container SBOM/scan, protect deployment, threat-model all trusted callbacks |
| H: transport | TLS/mTLS fixture tests, role checks | P0: enforce transport for remote production profile, TLS deployment/cert lifecycle, credential revocation and identity; SSRF belongs in deployment egress policy too |
| I: audit | HMAC, saved head, rotation, torn-tail, fail-closed resume, write-ahead tests | P0: external durable sink/checkpoints, fault injection after DB commit/after key; single writer until concurrent audit protocol exists |
| J: human approvals | approval timeout/error, recheck budget, sanitized prompt | P0: bind approval to immutable operation; test overlapping approvals, late/replayed approvals, cancellation |
| K: combined vectors | generated histories, seeded fuzz, 21 targeted mutations, independent signer oracle, provider schedules | P1: independent state-machine oracle combining clock/HTTP/DB failures, pairwise coverage, own mock-only adaptive red team |
| L: platform/ops | node matrix CI, migrations, roles, readiness; new offline Docker acceptance | P0: owner-run Docker gates, dependency, package + independent review; P1: metrics, traces, DR, load, multi-tenant isolation; P2: external integrations and upstream RFC |

## Testing strategy

1. Red test for each discovered invariant violation, then the smallest production change. Test both allow and deny edges.
2. Preserve deterministic fixtures and seeds. Use FC_SEED + FC_RUNS for fast-check; record seed, shrunk counterexample,
   commit and runtime in the private issue. The same test must pass after the fix.
3. Targeted security mutation gate (`npm run test:security-mutations`) deliberately reintroduces named regressions in
   an isolated copy. The named assertion must fail; compiler failures, timeouts and infrastructure failures do not count.
4. Full Stryker per module per mutation workflow. Targets from the supplied audit, **not measured here**:
   policy/money/typed-data/signer-service >=95%; guard/audit/remote >=90%. Classify survivors as real gap,
   equivalent, uncovered, infrastructure-only or requires fault-injection. Do not hide survivors or game score floors.
5. Local Linux/Docker and supported Node versions, tarball consumer, lockfile and dependency audit, SBOM/container scan,
   memory and throughput benchmarks under configured limits. Tests against a real facilitator only on a throwaway testnet
   key with explicit approval. Separate permission for any external service testing.
6. Independent human review and staging recovery exercise before real value. A PR merge is not a security certification.

## Suggested subsequent PRs

- Guard operation state machine and SDK contract tests (admission, signer result, response/reconcile, exact identity,
  expiration and retries); do not expand protocol support simultaneously.
- Durable time and recovery protocol, process-kill/disk-fault harness and external audit checkpoints.
- Remote signer credentials and transport (dedicated production flag/profile, KMS/HSM adapter after provider chosen,
  revocation, maintenance runbook, bounded timeouts and buffering).
- Wallet-wide budget and separate PostgreSQL adapter (requires a deliberate transaction/locking contract and real database
  integration tests; current synchronous StoreTx interface must not pretend an async remote database is local).
- Metrics, SLOs, alerts, shadow mode and privacy review. Only then evaluate a minimal upstream PR with an RFC and
  compatibility contract, not a wholesale replacement of another project's security boundary.

Keep the pull requests small, pin each from its named base, and do not publish or merge any candidate before the owner
has completed offline Docker acceptance.

## Specification validation and generative exploration

The independent signer contract, mixed-asset history model, provider completion scheduler and requirement
falsification engine are implemented in `test/specification/`. See [SPECIFICATION-TESTING.md](SPECIFICATION-TESTING.md).
This closes the initial "no independent signer oracle" gap for the bounded fixture, **not** the broader real provider,
chain, clock or restore guarantees. The five product hypotheses have minimal abstract counterexamples; owner review
and the P0 gates remain required. A scheduled CI campaign varies seeds and retains evidence. New production behavior
must be designed and independently accepted, not inferred from the implementation under test.


## Second audit status

The historical plan above describes the risk categories. The current implementation/evidence and unclosed items are
tracked at [AUDIT2-STATUS.md](AUDIT2-STATUS.md). In particular, clock floor/skew checking, official SDK operation
identity, optional atomic wallet cap, provider timeout/outstanding quota, strict mTLS, audit checkpoint and lock,
approval digest, and process-kill during external-provider invocation now have implementation evidence. The
large-history benchmark found a significant capacity constraint; it is a real release gate, not an open-ended
test-count goal. External reviews, real provider/testnet and recovery matrix remain required.

## P6.1–P7 release proof

Review the original complete Stryker inventory and the measured non-regression gate
([MUTATION-LEDGER.md](MUTATION-LEDGER.md)). Aspirational per-module targets above are not reported
achievements. Each fresh candidate must pass the eight gates and retain raw outcome artifacts;
timeouts and native worker errors are not ordinary assertion kills.

For the exact external-provider candidate, use the same scenario runner locally and against the
isolated AWS test key ([AWS-KMS.md](AWS-KMS.md)). Require successful signature recovery, response
loss after actual Sign, late response after the service deadline, actual IAM denial corroborated by
CloudTrail, persisted ambiguous liability, audit integrity and no subsequent key call after restart
for replayed nonces or an exhausted budget. Neither offline fixtures nor synthetic response delay
prove that the real infrastructure has been qualified. Keep the physical storage outage, external
checkpoint and actual chain settlement gates separate.
