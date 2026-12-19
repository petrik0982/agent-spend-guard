# P11–P18: candidate development and qualification status

Base: `53cb6a6ea50205531c953d8db47e5d45c3985509`, owner-confirmed main after P0–P10.
The previously accepted testnet, KMS and CI evidence is not transferable to a new SHA.

| Stage | Candidate change | Remaining external acceptance |
| --- | --- | --- |
| P11 | Live finality progress, sealed scenario checkpoint, read-only resume | Fresh finalized Base Sepolia run, independent receipt and CloudTrail verification |
| P12 | Single assurance entry point, architecture/trust boundaries, production guide, compatibility and migration matrix | Review against the actual deployment and supported integration tuple |
| P13 | Opt-in transactional financial transition outbox, ordered idempotent delivery and acknowledgement | Separate durable collector, external checkpoints, recovery/rollback and sink outage drills |
| P14 | Two independent finalized RPC observations with canonical block and authorization-state agreement | Distinct trusted RPC operators, live disagreement and reorg rehearsal |
| P15 | Explicit mTLS leaf-to-principal mapping, CRL, controlled restart/rollover | Actual separate signer host, PKI issuance/rotation/revocation, KMS least privilege and CloudTrail |
| P16 | SQLite schema 6, exact unresolved liability projection, bounded indexed admission checks, workload/SLO gate | Capacity on target storage and target workload; backup/restore migration rehearsal |
| P17 | Separate atomic admission and provider operations inside signer service | Fresh mutation matrix and regression pipeline; no API redesign |
| P18 | Qualification evidence checker, expanded mutation inventory and independent review charter | Nine fresh Stryker groups, exact-SHA release evidence and independent penetration test/sign-off |

## Performance observations

Local Linux x64, Node v24.24.0, 9 logical CPUs. Audit enabled; synthetic 3 ms provider;
100 agents, concurrency 10. Before/after the P16 optimization, same 100,000 history rows,
every second row initially ambiguous, 200 admissions, 171 signed and 29 ambiguous.
Exact lifetime and outstanding totals matched. These are measurements, not SLA claims.

| Metric | Before | After |
| --- | ---: | ---: |
| p50 ms | 2693.288 | 35.799 |
| p99 ms | 5938.170 | 70.364 |
| Admissions/s | 2.011 | 148.519 |
| RSS bytes | 688553984 | 122601472 |
| Stats ms | 352.610 | 13.842 |
| Seed ms | 3757.676 | 5857.684 |
| Disk bytes | 104582424 | 105212800 |

Projection adds write/index/storage cost. The after measurement preceded P17 (working
P16 tree). Separate pre-final P17 measurement, one million history rows with every
second row initially ambiguous, 1000 admissions: 857 signed, 143 ambiguous, exact
totals matched, p99 1417.767 ms, 14.457 admissions/s, RSS 157900800 bytes, disk
992121284 bytes. It ran alongside local verification jobs and is not comparable to
the earlier P10 ordinary-mix workload. High unresolved exposure is a distinct workload,
not a production capacity guarantee. The expanded scale job checks both distributions;
the operator must define latency, throughput, RSS and storage limits for the deployment.

The local pre-final P17 million-row recovery drill restored 1,000,001 rows, required
34.072 s to reach the halted state, rejected stale restore, and verified replay/exhausted
budget denial with zero rows missing at the pinned checkpoint. Backup 41.256 s,
restore 26.354 s, 764281516 bytes; disposable local storage, with concurrent verification
jobs. This is not the target-environment recovery time or a post-checkpoint RPO claim.

## Testing evidence and boundaries

- Final regression: 51 files / 843 tests passed; 96.10% statements, 92.79% branches,
  97.09% functions, 97.65% lines. Typecheck, build, lint, formatting, workflow YAML,
  mock attack campaign and 22 tooling tests passed locally. Docker/hosted CI remain
  owner-run acceptance.

- Independent generated specification: 1000 histories per store with seed 20261219,
  generated asynchronous provider schedules, hypothetical counterexamples.
- All 37 targeted security mutations detected, including five new checks; not a Stryker score.
- Local automated Stryker for the new financial outbox (P17 source, before one additional
  response-loss test): 49 killed, 26 survived, 2 uncovered, 17 compile-error mutants;
  63.64% of 77 valid mutants. This measured floor is not a quality target. Review all
  survivors and consider stronger independent assertions. Existing eight measured floors
  are retained; fresh nine-group campaign is required on the candidate.
- The original semantic keyed audit remains synchronous and mandatory in strict mode.
  Opt-in outbox is atomic for the recorded database transitions only; it cannot make a
  separate JSONL file atomic. An independent collector is not shipped in this library.
- SQLite remains a single-node store. No physical disk/power failure, distributed HA,
  production PKI integration, mainnet or externally certified security claim.
- External audit and penetration testing have not been performed. See
  [review charter](INDEPENDENT-REVIEW.md) and [qualification gates](RELEASE-QUALIFICATION.md).


## P18.1 acceptance correction

Run 50542140379 on original P18 passed Trivy (41 vulnerability records, 0 HIGH/CRITICAL,
0 secrets) but failed the actual image smoke because its independent schema contract
was stale (expected v4, actual v6). The correction changes test/tooling/acceptance
packaging and documentation only. The probe now requires v6 and its required schema
objects and rejects incompatible or incomplete layouts. A compiled-store probe
preflight and negative controls are in CI and Docker acceptance. Docker acceptance
also receives the SLO tools it invokes. There is no change to signer code, financial
semantics, dependency locks or gate thresholds.

The supplied owner qualification for P18 (2026-12-19, SHA 94e17c4b17c24ba1c9d48edc3e1c819822684498)
reported two finalized Base Sepolia payments totaling 2000 atomic units, two provider
calls, verified keyed audit and a halted signer. Preserve that evidence unchanged.
The exact-candidate qualification gate still requires evidence on the new SHA;
no old report may be relabeled. New hosted checks, actual-image smoke, and independently
reviewed chain/CloudTrail and external staging evidence remain mandatory.

## P18.2 projection mutation follow-up

P18.1 run 50543475777 passed eight groups; signer-projection failed the retained
81.54% baseline (79.73%, 118 killed of 148 valid mutations). The expanded valid
inventory is not an excuse to regress the mutation rate. New deterministic tests
verify financial scope isolation, mixed-precision wallet sums, lifetime-only
unresolved buckets, underflow rollback, invalid timestamp rejection and strict expiry. See
[MUTATION-LEDGER.md](MUTATION-LEDGER.md) for the exact gate and scope of the tests.

Local Node 24.24.0/Linux x64: all 847 tests in 51 files passed on the separate
regression rerun (96.18% statements, 92.89% branches, 97.09% functions, 97.65% lines).
Typecheck, lint and formatting passed. An earlier concurrent regression and Stryker
run hit the existing 20-second generated-test limit; the standalone rerun passed
without changing timeouts or reducing generated cases. No runtime source, dependency
lock, schema or release gate was changed. Owner Docker and fresh exact-candidate
CI, including all nine mutation groups, remain required before merge; independent
review and staging qualification remain release blockers.

The full local projection campaign before the final exact-expiry assertion passed the
unchanged gate (85.81% detected, 85.14% assertion-killed; 126 killed, 15 survived,
6 uncovered, 40 compile errors, 1 timeout). An exact replay of surviving mutant 117
then failed the new expiry equality assertion on the final test. The full local score
is a pre-expiry snapshot; fresh exact-candidate hosted evidence remains required.
Final expiry regression: full coverage suite rerun with `--maxWorkers=3` passed all
847 tests. A default-worker attempt hit the same pre-existing generated test timeout;
only local worker concurrency was bounded, not the timeout or scenario count.
