# Third audit follow-up — acceptance ledger

Baseline: owner-confirmed main dab0664ea74d4ef391bff5fce0ba2415dba4c1b8. Date: 2026-12-19.
The initial six stages and P6/P7 follow-ups are successive integration branches under petrik0982/audit3/; merge in order, not as independent
cherry-picks. Source, lockfile, existing public imports, defaults and original tests are retained except
documented intentional schema and safety changes. No new production dependency is introduced.

| Stage | Implemented and locally exercised | External qualifications still required |
| --- | --- | --- |
| P0 SQLite projection | Exact text/BigInt lifetime and whole-hour totals, atomic changes, migration from v3, independent raw-ledger oracle, conservative unresolved exposure. | Upgrade a representative backup; measure actual storage and worst-case workloads. |
| P1 AWS KMS | Programmatic pinned secp256k1 account, DER/low-S and signature recovery, conservative provider errors. CLI-based isolated real-provider smoke and testnet harness. | Real KMS public key/Sign/CloudTrail, real IAM-denial and response-loss drills, actual infrastructure outage. Standalone CLI is unchanged. |
| P2 recovery | Halted, checkpoint-pinned source snapshot, integrity and projection check, rotated HMAC audit; restore into fresh directory. Source file deletion, stale head, corruption, wrong key and actual SQLITE_FULL tests. | External checkpoint service and real disk/power failure staging qualification; RPO/RTO, source events missing after backup cannot be recovered. |
| P3 load and validation | 1k–1M history load, dense boundary and audit profiles, independent two-backend specification, multiprocess wallet lifetime conservation, additional targeted mutations. | Real provider latency, sys/fsync and process contention on deployment hardware; no distributed SQLite support. |
| P4 release gates | Fresh Stryker matrix includes new modules; raw outcome summaries and artifacts; signer image Trivy vulnerability and secrets gate. | Actual GitHub workflow execution on candidate, all reports reviewed; scores and scanner findings unknown until run. |
| P5 docs and acceptance | Updated runbooks, limits, compatibility, evidence, clean git bundle and owner-run commands. | Independent audit by a separate reviewer and resolution/retest of findings. |
| P6 container hardening | Owner scan found 45 HIGH/CRITICAL finding records in the prior image; distroless Debian 13 runtime, preserved UID, verified-digest CI build and shell-free smoke/gates. | Owner reported P6 acceptance passed. Rebuild and rerun all gates for each candidate/platform. |

| P6.1 mutation hardening | All eight owner-supplied full Stryker reports reviewed, targeted independent assertions strengthened; 121/127 selected original survivors killed by direct replay. | Fresh full campaign on final candidate, not extrapolation from sample. |
| P6.2 CI and mutation floors | Pinned current action releases; per-group non-regression score, killed-only, coverage and inventory gates, tested against original reports and rejection fixtures. | Confirm the new workflows on GitHub, inspect artifacts and review surviving/no-coverage mutants; configure required checks and branch protection. |
| P7 KMS qualification | Fix direct canonical bigint typed-data handoff; shared production-profile response-loss, deadline and access-denied scenarios, cryptographic local fixtures, CLI subprocess checks. | Actual isolated AWS KMS/CloudTrail evidence, all new CI/Docker/scan gates; actual physical outage and Base Sepolia settlement remain separate. |

## Evidence

Local Node 24.24.0, Linux x64. All real keys in the test suite are disposable local cryptographic fixtures.
No funds, AWS API or chain were accessed. Local typecheck, lint, build, format check, 47 files / 767 tests, and unchanged coverage floors passed. Statements 94.67%, branches 90.86%, functions 96.60%, lines 96.92%. With FC_SEED=20261219 and FC_RUNS=1000, 21 specification tests and three projection tests passed, including 12,053 steps per store in the mixed history model. The mock attack table was reproduced unchanged using the Node tsx loader; npm pack dry run succeeded (85,377 bytes compressed, 49 files). Docker acceptance is still an owner-run gate. See [scaling measurements](AUDIT3-SCALING.md),
[AWS KMS acceptance](AWS-KMS.md), [recovery](RECOVERY.md) and [independent review](INDEPENDENT-REVIEW.md).

The prior main's CI/CodeQL/secrets/specification were confirmed by the owner. Do not apply those conclusions to
this candidate. All 27 targeted mutants were killed by their named assertions; these are deliberate named security regressions, not a Stryker score.
The complete fresh Stryker campaign is configured without incremental reuse. Installation in the local sandbox
failed because the registry packages are not in the offline npm cache; GitHub or the owner's network is required.
Docker and Trivy are not installed here. The owner passed the initial local Docker acceptance and provided a Trivy scan for the P5 image (45 HIGH/CRITICAL records); The owner subsequently reported passing P6 acceptance; no new Docker or Trivy execution occurred in this sandbox. See [CONTAINER-SECURITY.md](CONTAINER-SECURITY.md).
The scan uses a checksum-pinned scanner release and freshly retrieved vulnerability DB; P6 rejects HIGH/CRITICAL vulnerabilities and findings from the secret scanner at any severity. A failed scan is not waived.
No new independent external audit has been performed. The explicit independent reviewer charter is a deliverable,
not a completed audit.

## P6.1–P7 candidate evidence

On Node 24.24.0 Linux x64, 47 files / 809 tests passed; statements 96.08%, branches 92.57%,
functions 96.86%, lines 97.51%. Typecheck, build, lint, format and four report-gate fixture tests passed.
With FC_SEED=20261219 and FC_RUNS=1000, all 21 specification tests passed (12,053 mixed-history steps
for each backend, and generated asynchronous schedules). The existing mock attack table is unchanged. All 28 targeted security mutants were killed by
their named assertions, including the new canonical KMS integer handoff regression.
The programmatic KMS path accepts canonical bigint within uint256 bounds; tests reproduced the prior
failure before the fix. Offline qualification exercises the same scenario as the operator entrypoint, but
the provider is a cryptographic local fixture; the CLI boundary test uses a disposable fake executable.
The only shipped source change in this follow-up is the typed-data integer parser; no new dependencies,
schema migration, network calls or policy-default changes. See [coverage](COVERAGE.md),
[mutation ledger](MUTATION-LEDGER.md) and [AWS acceptance](AWS-KMS.md).
The owner reports P6 acceptance passed, not that this new candidate has passed CI or real AWS.
The external gates are still outstanding; do not merge on the basis of local results alone.

## Release decision

This is an offline-tested candidate, not production/mainnet certification. Run Docker and fresh Stryker, review
all job outcomes and surviving/no-coverage mutants, build and scan the actual signer image digest, run the KMS
and Base Sepolia test-only checks, perform staging recovery drills and obtain separate independent review before
trusting real funds. Do not weaken the policy or delete outstanding records to satisfy any gate.
Migration v4 is irreversible for the old binary. Halt all writers and make a consistent, independently
verified pre-upgrade backup. Do not run a v3 signer on a v4 database.

### P6.2 workflow validation follow-up

After publishing P7, the owner observed zero-duration failures of the secrets workflow. The checkout step
contained a second `with` mapping; this was a CI configuration defect in P6.2, not evidence of a discovered
secret. Combine the options in one mapping, preserving full-history checkout and disabled credential
persistence. A strict CI-only YAML checker rejects duplicate mapping keys and invalid YAML across workflow
files; the original published broken file fails, the six fixed workflow files pass. The checker is not a full
GitHub Actions semantic validator. Fresh GitHub evidence is required at the corrected candidate SHA.


### P6.2 SQLite statement safety follow-up

The next owner Stryker campaign passed seven groups but money-audit-store failed on a new empty-SQL
native crash. The shared statement-preparation boundary rejects blank SQL, all original score and inventory
floors remain fixed, and every RuntimeError now fails the gate (including former exceptions).
Local evidence: 812 tests, five report-gate tests, 21 extended specification tests, 29/29 targeted mutants,
mock attack suite, lint, format, typecheck and build passed on Node 24.24.0. All three original crash mutants
were replayed separately and rejected before reaching native SQLite. See [MUTATION-LEDGER.md](MUTATION-LEDGER.md)
for the failed report and scope of the repair. Fresh CI on the follow-up SHA, scan and real KMS qualification
remain mandatory; do not interpret this repair as successful release acceptance or an independent audit.


## P8–P10 integration candidate

Owner confirmed P7 merged on 7311bca9dbded831888aefd72d7c0dea857a6b5b and successful prior AWS/CI acceptance;
raw provider and CI artifacts were not independently retrieved here. P8 adds a real external qualification
mode to the existing live SDK test, with private durable ledgers, exact sign/refuse checks, finalized receipt
proof and a sanitized exact-commit report. P9 adds mixed high-cardinality large-scale stress and measured
anchored recovery, plus an automatic release candidate scale workflow. P10 provides a fail-closed structural
evidence checker for the exact candidate SHA, not an independent certification. Details and owner commands:
[TESTNET-QUALIFICATION.md](TESTNET-QUALIFICATION.md), [AUDIT3-SCALING.md](AUDIT3-SCALING.md) and
[RELEASE-QUALIFICATION.md](RELEASE-QUALIFICATION.md). No shipped src/ changes or new dependencies in these
stages; all actual external runs on the integration candidate remain pending before promotion.

Local integration evidence: 831 Vitest tests across 48 files, 18 Node report-gate tests, 21 extended
specification tests (seed 20261219, 1000 runs), existing attack suite, build, typecheck, lint and formatting.
Coverage: statements 96.09%, branches 92.58%, functions 96.87%, lines 97.51%. See the scaling document
for measured million-row workload and recovery; these are not target-production SLO results.
