# Exact signer accounting at scale

The v4 SQLite migration builds a transactional read projection over retained signed/settled obligations, keyed by
network, asset, agent, state and hour; a lifetime bucket is also updated. Source rows remain authoritative for
nonces, investigations, duplicate/rate decisions and recovery. Amounts use decimal text and BigInt; no SQLite
floating-point or int64 amount summation. Whole-hour buckets accelerate rolling budgets; the strict partial-hour
edge is computed from source records and exact whole-bucket totals. Outstanding signing/ambiguous and expiring records retain their exact semantics.
For USD assets with more than six decimals, per-payment rounding is retained via source-row iteration.
The shared policy still owns refusal ordering, limits and approval decisions. Memory/custom stores use the existing
row-based reference path. A user-controlled SQLite adapter must maintain the projection atomically with writes.

Schema v4 is one-way. Stop every process and make a consistent backup before upgrading. Migration time and disk usage
grow with history. Do not downgrade or prune a signer's ledger. Guard pruning updates the projection for deleted
settled rows while retaining the historical guard totals. The added indexes/projection trade disk and insertion cost
for read latency; do not deploy with disk limits chosen for v3 without measurement.

## Initial P0 measurements (Node 24.24.0, Linux x64)
100 agents, ten concurrent admissions, 100 samples each, mock provider and in-memory audit; 50% of source history
within a rolling day, 50% older. History generated in batches, SQLite synchronous FULL; no network or real funds.

| History rows | p50 ms | p95 ms | p99 ms | Admissions/s | RSS MiB | Disk MiB |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1,000 | 4.04 | 6.99 | 8.17 | 1,438.76 | 55.3 | 4.9 |
| 100,000 | 4.23 | 7.07 | 7.81 | 1,404.08 | 62.6 | 83.9 |
| 1,000,000 | 4.04 | 7.39 | 8.07 | 1,374.39 | 67.1 | 764.3 |

The prior v3 100,000-row run used only ten admissions (p50 5,724 ms); this is indicative, not an exact controlled
speedup ratio. An adversarially dense partial-hour boundary, high-precision USD rounding, large outstanding
liabilities, per-minute rates, audit fsync, real KMS latency, disk capacity and contention can still dominate.
Test these independently before promising SLOs. SQLite remains single-writer, local disk only. No distributed
database or horizontal throughput guarantee is claimed.

The source-ledger property compares arbitrary states, transition/rollback schedules, exact time boundaries,
large BigInt amounts, per-agent and aggregate wallet metrics. Existing independently generated signer histories
and real multiprocess tests remain unchanged. New security mutations deliberately omit outstanding exposure,
include the excluded daily boundary, or shorten the SQLite duplicate window.

## Final implementation, repeated baseline

Re-run after the partial-hour improvement, concurrent with other verification processes. Samples remain
100 per profile; CPU and RSS depend on the environment and concurrent tests.

| History rows | p50 ms | p95 ms | p99 ms | Admissions/s | RSS MiB | Disk MiB |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1,000 | 4.96 | 9.61 | 11.47 | 1,089.88 | 77.8 | 4.9 |
| 100,000 | 5.04 | 8.64 | 9.57 | 1,115.79 | 106.7 | 83.9 |
| 1,000,000 | 4.94 | 8.80 | 9.91 | 1,139.69 | 145.0 | 764.3 |

## Expanded profiles

Same 100,000-row, 100-agent, concurrency-10 SQLite setup. The boundary profile has 50,000 recent rows just after
the cutoff; the distributed profile spreads recent timestamps over the rolling window and uses an actual local
keyed audit file with fsync (the signatures remain mocks). The first boundary run exposed a residual scan;
the improvement groups identical nominal amounts with exact BigInt multiplication, and reads the shorter temporal
side of the partial hour, subtracting excluded amounts from the exact bucket where appropriate.

| Profile | Samples | p50 ms | p95 ms | p99 ms | Admissions/s |
| --- | ---: | ---: | ---: | ---: | ---: |
| Boundary, before follow-up | 20 | 744.09 | 1513.47 | 1685.24 | 6.46 |
| Boundary, after follow-up | 20 | 11.66 | 21.83 | 26.17 | 443.25 |
| Distributed + keyed audit, after follow-up | 100 | 30.82 | 56.61 | 64.75 | 177.47 |

These are separate warm runs, not a statistically controlled experiment or production SLO. Diverse amounts,
edge rows concentrated on the chosen scan side, and high-precision USD requests can still increase latency.
Group-by uses count, never SQLite SUM on an amount; per-payment rounding is multiplied by each group's count.
Reproduce after building:

```sh
ASG_BENCH_ROWS=100000 ASG_BENCH_AGENTS=100 ASG_BENCH_RUNS=20 ASG_BENCH_STORES=sqlite ASG_BENCH_PROFILE=boundary node tools/benchmark.mjs
ASG_BENCH_ROWS=100000 ASG_BENCH_AGENTS=100 ASG_BENCH_RUNS=100 ASG_BENCH_STORES=sqlite ASG_BENCH_PROFILE=distributed ASG_BENCH_AUDIT=1 node tools/benchmark.mjs
```

The multiprocess test races eight independent agent identities against a wallet with 1,000 old signed rows,
a remaining lifetime budget of five units, and a deliberately non-binding daily wallet cap. Exactly five
new signatures are admitted, while the original per-agent race remains in place.

## P9: mixed provider outcomes and measured recovery

The existing benchmark has a new opt-in `mixed` profile. It seeds distinct decimal TEXT amounts
above Number.MAX_SAFE_INTEGER, dense partial-hour boundary rows and older history, then runs
concurrent mock provider admissions with configurable bounded delay and a deterministic ambiguous
failure every seventh request. A raw source-row scan and independent amount formula must agree
with the lifetime and rolling-day exposures, outstanding balances, provider calls and predicted outcomes.
A new nonce after exhausting the lifetime cap must not invoke the provider. Neither the default
benchmark profile nor the production code or dependency list changes.

```sh
npm run build
ASG_BENCH_ROWS=1000000 ASG_BENCH_RUNS=1000 ASG_BENCH_AGENTS=100 ASG_BENCH_CONCURRENCY=10 \
  ASG_BENCH_STORES=sqlite ASG_BENCH_PROFILE=mixed ASG_BENCH_AUDIT=1 node tools/benchmark.mjs
ASG_RECOVERY_ROWS=1000000 node tools/recovery-drill.mjs
```

Use TMPDIR on the intended staging filesystem, with ample free space for source, the older and current
backup, restored DB and WAL (at least 5 GiB for this drill; measure actual growth). No live database path
can be supplied. The recovery drill uses a generated local cryptographic fixture under strict profile,
synthetic history and one actual fixture signature, rotates audit, refuses a stale checkpoint, deletes its
own active directory, restores to a new halted directory and independently scans rows. Resume in the
fixture proves old nonce and exhausted wallet lifetime budget cannot be used. It reports backup,
restore and time to verified halted recovery (not time to production service availability), bytes and
missing rows **at the pinned checkpoint**, not zero RPO after the checkpoint. No physical storage or power
failure is induced. The existing real SIGKILL and SQLITE_FULL fault tests remain mandatory.

The release-p10 candidate triggers `scale qualification` on GitHub with 1 million history rows,
1,000 admissions, 100 agents and concurrency 10 plus a million-row recovery. Exact candidate SHA,
results and logs are attached as scale-recovery-evidence. CI also exercises a small smoke sample.
These are separate from external AWS latency and target filesystem qualification. Do not assert a
latency or throughput SLO without owner-chosen target environment and sustained workload/latency thresholds.

Local Node 24.24.0 mixed run: 100,000 SQLite rows, 100 admissions, 100 agents, concurrency 10,
keyed fsync audit, 3 ms synthetic provider delay: 85 signatures and 15 ambiguous outcomes, p50 30.911 ms,
p95 56.988 ms, p99 58.773 ms, 169.184 admissions/s. Exact liability and cap checks passed. On the
same sandbox default temporary filesystem (tmpfs), 100,000-row recovery restored 100,001 rows:
backup 3,174 ms, restore 1,161 ms, verified halted recovery 1,317 ms. These are measurements, not SLOs.


For the separate million-row mixed run, TMPDIR was moved from the default tmpfs to the workspace's
mounted virtual disk (not the owner's deployment storage). Node 24.24.0, 100 sampled admissions,
100 agents, concurrency 10, fsync audit: 85 signed, 15 ambiguous, p50 241.478 ms, p95 415.196 ms,
p99 467.966 ms, 21.181 admissions/s; RSS ~159 MiB, disk ~939 MiB. This reveals a material latency
limit under this heavier workload; comparison with the 100k tmpfs run is not controlled. Million-row
anchored recovery on the mounted disk: 1,000,001 rows restored, backup 41.306 s, restore 15.189 s,
time to verified halted state 17.073 s after source deletion, backup ~729 MiB; zero missing rows at
the pinned head, stale head refused. These measurements are not production SLOs and do not prove
zero post-checkpoint RPO. The 1,000-sample CI and owner/staging campaign remain required.

### P16 unresolved-heavy ledger

Schema 6 stores exact lifetime-only totals for signing/ambiguous liabilities in the transaction that
changes the source row. Exposure no longer scans every unresolved row. An indexed bounded count
checks the per-agent outstanding cap without materializing other agents' records. The source oracle
still evaluates all states, including unknown outcomes from days before the current window, arbitrary
precision amounts, state transitions and rollback. The per-payment rounding path for assets with
more than six decimals still needs source-row information; this is not a distributed store.

The same benchmark can specifically seed a high unresolved inventory:
```sh
npm run build
ASG_BENCH_ROWS=1000000 ASG_BENCH_RUNS=1000 ASG_BENCH_AGENTS=100 \
ASG_BENCH_CONCURRENCY=10 ASG_BENCH_STORES=sqlite ASG_BENCH_PROFILE=mixed \
ASG_BENCH_AUDIT=1 ASG_BENCH_PENDING_EVERY=2 node tools/benchmark.mjs
```

This is a synthetic failure stress profile, not a recommended production configuration; the cap is
deliberately non-binding during benchmarking. Existing exact mixed campaign remains unchanged.
Use `node tools/scale-slo.mjs stress.jsonl operator-slo.json` with explicit
`maxP99Ms`, `minAdmissionsPerSec`, `maxDiskBytes`, `maxRssBytes`,
`minHistoryRows`, `minSamples` positive values. Set limits for the deployed workload before the
test; changing them after failure is not qualification. CI reports metrics but does not claim your
production SLO. Local SQLite is one writer authority, not horizontal consensus; a distributed backend
requires a separately reviewed atomic admission, nonce, halt, failover and recovery contract.
