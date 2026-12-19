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
