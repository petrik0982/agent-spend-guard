# Coverage baseline

## P8–P10 candidate, 2026-12-19

Local Node 24.24.0, Vitest 5.1.2: 48 files, 831 tests passed. Statements 96.09%, branches 92.58%, functions 96.87%, lines 97.51%; existing floors unchanged. The separate Node report-gate suite passed all 18 tests; the 1,000-history specification campaign passed all 21 tests. The real testnet proof tests use synthetic observations and are not live chain evidence. See [RELEASE-QUALIFICATION.md](RELEASE-QUALIFICATION.md).

## Third audit candidate, 2026-12-19

Node 24.24.0, Vitest 5.1.2: 47 files, 767 tests passed. Statements 94.67%, branches 90.86%, functions 96.60%, lines 96.92%; unchanged floors. The expanded code covers new security and recovery paths and the new coverage denominator is larger than the earlier candidate. See [AUDIT3-STATUS.md](AUDIT3-STATUS.md).

## Earlier specification candidate, 2026-12-19

Measured locally on Node 24.24.0, Vitest 5.1.2, with `FC_SEED=20261219 FC_RUNS=300 npm run coverage`: **40 files, 729 tests passed**. The v8 coverage floors were not lowered.

| Metric | Measured | Existing floor |
|---|---:|---:|
| Lines | 98.87 % | 95 % |
| Statements | 97.87 % | 92 % |
| Branches | 95.02 % | 85 % |
| Functions | 99.23 % | 95 % |

The original main commit `918eace` passed 678 tests; the previous candidate passed 711. The new independent contract,
falsification and schedule suites add 18 tests; common test fixtures were extracted without removing assertions.
Guard branch coverage: 89.23%; remote: 75.75%; signer service: 93.75%. A separate campaign with seed 20261219 and 1000
runs per property passed 3000 generated histories/schedules. The 13 distinct targeted mutants were killed, including
two shared-control mutations which fail both service-specific assertions. These are local results, not a Node matrix,
Docker acceptance, general Stryker score or real-funds assurance. See SPECIFICATION-TESTING.md.

## Historical baseline (kept for comparison)

Measured with `npm run coverage` (v8 provider) on 2026-12-18, 200 tests:

| Metric | Measured | Enforced floor (`vitest.config.ts`) |
|---|---|---|
| Lines | 98.4 % | 95 % |
| Statements | 95.6 % | 92 % |
| Branches | 88.6 % | 85 % |
| Functions | 99.4 % | 95 % |

The floor sits a little under the measurement so harmless refactors do not fail the build; it is raised when the
measurement rises, never lowered to make a build pass.

## What is not measured, and why

- `src/signer/cli.ts` and `src/signer/init.ts` are excluded. Their tests start them as separate processes
  (`test/hardening.test.ts`), which the coverage tool cannot see. The rules they apply live in `config.ts` and
  `service.ts`, which are measured. Excluding them says something about the tool, not about their importance.
- Files outside `src/` (examples, attacks, tests) are not measured.

## Historical weak spots (branches)

| File | Branches | Gap |
|---|---|---|
| `guard.ts` | 80 % | error paths of the approval flow and the hooks the SDK may not call |
| `remote.ts` | 75 % | timeouts and malformed answers from the signer |
| `typed-data.ts` | 87 % | rare malformed-input combinations |

Coverage only says a line ran. Whether a test would notice a wrong result on it is a different question; that is
what mutation testing answers (`stryker.config.json`, `docs/MUTATION-LEDGER.md`).

## Second audit candidate (2026-12-19)

Node 24.24.0, 44 files, 751 tests passed. Statements 95.49%, branches 91.36%, functions 97.89%, lines 97.03%.
The existing floors (92%, 85%, 95%, 95%) were not lowered. The changed scope adds security paths; this is not an
assertion that new behavior is fully covered or that the original coverage percentages were preserved.
See AUDIT2-STATUS.md for remaining release gates.

## P6.1–P7 follow-up (2026-12-19)

Node 24.24.0 Linux x64, 47 files, 809 tests passed. Statements 96.08%, branches 92.57%,
functions 96.86%, lines 97.51%. The existing thresholds are unchanged. Separate Node test
runner: four mutation-report gate tests passed. See MUTATION-LEDGER.md and AUDIT3-STATUS.md
for the original measured full campaign, replay subset, and pending external checks.


## P6.2 SQLite statement boundary follow-up (2026-12-19)

Node 24.24.0 Linux x64: 47 files / 812 tests passed; statements 96.09%, branches 92.58%,
functions 96.87%, lines 97.51%. Five separate mutation-report gate tests passed. Coverage floors
are unchanged. With FC_SEED=20261219 and FC_RUNS=1000, 21 independent specification tests passed
(12,053 mixed-history steps per backend); 29/29 targeted mutants were killed. The replay of the
three native crash variants and the owner-supplied failed report are documented in MUTATION-LEDGER.md.
These results are not the full Node 22 Stryker matrix.
