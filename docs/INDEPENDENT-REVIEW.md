# Independent review scope and evidence

An author or coding assistant cannot self-certify this implementation as externally audited. Commission a separate
reviewer with no implementation involvement; record their identity, scope, candidate SHA, environment and dated
findings. All tests must use authorized disposable wallets, test accounts, mocked resources or isolated staging.

## Falsify the claims, rather than exercise only expected paths

- Derive independent monetary invariants from the authorization protocol: admission versus settlement, wallet
  versus agent caps, exact amount arithmetic, overlapping validity/clock movement, nonce reuse, unknown outcomes,
  provider timeout, delayed completion, halt/resume fencing and positive legitimate throughput.
- Compare raw immutable ledger histories with projected totals after migration, signed/settled transitions,
  transactional failure, concurrent writers and restore. Challenge hourly edge density, >6-decimal rounded
  obligations, sparse/dense agents, uncertain obligations and unbounded retention. Reproduce performance using
  the target filesystem and realistic KMS/audit latency; report p50/p95/p99 and error distribution, not averages alone.
- Exercise actual AWS test key IAM denial, unavailable endpoints, timeout/response loss and service restart;
  correlate provider request evidence and signer ledger without exposing secrets or signatures. Confirm that the
  workload cannot administer the key and agents have no KMS credentials. Review DER, recovery and EIP-712 identity.
- Independently test Base Sepolia positive settlement and refusal paths, on-chain balance/nonce evidence, expiry
  and finality assumptions. Do not generalize a testnet success to mainnet.
- Attempt rollback of SQLite/WAL and audit, independently pinned checkpoint, corrupted/partial backups and disk
  failures. Check that refusal is durable even when an operator tries to resume. Test real staging storage faults,
  not a production disk. Define RTO/RPO and verify externally authenticated checkpoint retention.
- Inspect actual image digest, non-root runtime closure, SBOM, scanner database timestamp and HIGH/CRITICAL
  findings; resolve findings or obtain documented acceptance. Check trusted build and dependency provenance.
- Run fresh Stryker on the exact candidate; inspect all surviving, no-coverage, timeout, compile and ignored
  mutants in the raw reports. A high score alone is not evidence that the intended product contract is correct.
  Run the independent generated histories with several seeds and examine shrunk failures; add reproducible
  counterexamples and useful acceptance tests, not duplicate assertions.

Use the [P10 evidence checker and independent finding template](RELEASE-QUALIFICATION.md) to establish exact-candidate artifact consistency before review. Deliver a finding ledger with severity, affected claims, reproducible evidence, operational effect, proposed
repair and independent retest. Identify unsupported claims explicitly. Do not declare production/mainnet readiness
on the basis of this checklist, self-review, coverage, or mocked tests alone.
