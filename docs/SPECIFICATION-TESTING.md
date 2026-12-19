# Specification testing: challenge the design, not just the implementation

Status: **testnet candidate; not a real-funds assurance**. A passing test can show conformance to a bad requirement. The
goal of this layer is to make assumptions falsifiable before accepting them as product guarantees. The tests do not
constitute an independent human audit or proof that all unknown failure modes have been discovered.

## Three independent questions

| Question | Mechanism | Interpretation |
|---|---|---|
| Is the rule useful, safe and meaningful to the operator? | Independent environment model and bounded search; competing policy hypotheses; safety **and** usefulness | A counterexample challenges the product requirement, not necessarily a line of code. |
| Does the implementation behave like the independently stated contract? | `signer-model.ts` predicts both approvals and refusals from an abstract ledger before invoking production. | Compare signature delivery, key invocation count and dashboard balances after every generated step; an unexpected exception fails. |
| What happens in interactions nobody explicitly scripted? | Generated histories, adversarial inputs, exact boundary times, asynchronous provider completion schedules; independent checks and outcome coverage. | Reproduce and shrink failures; add the smallest witness to the permanent regression set. A new observation is not automatically a bug or automatically safe. |

The specification oracle **does not import production code**. The adapter/test constructs the public API input, while the
model uses bounded integer arithmetic, its own budget formulas and its own event ledger. Rules in the fixture represent
operator objectives and the documented product contract: permit legitimate payments, charge authorizations conservatively,
deny unauthorized recipients and payers, preserve nonce use and halted state, enforce daily/total/cross-asset limits,
prevent enabled duplicate loops and show the same rolling budget used for decisions. The second asset has eight decimals:
every authorization is rounded up independently to a microdollar under an explicitly assumed USD peg. The model does not
learn the expected answer from `evaluate()`, its audit events or the database rows.

### Unknown scenarios and evidence

- `test/specification/signer-contract.test.ts`: two storage implementations, two agents plus an unknown agent, two
  allowed assets plus an unknown asset, wrong payer/payee/network, zero and boundary amounts, approval thresholds,
  time-window endpoints, repeated nonces, definite provider failure, halt/resume and service restart. SQLite is really
  closed and reopened; MemoryStore is retained across service reconstruction, not a simulated durable process restart.
- `test/specification/provider-schedule.test.ts`: dynamically interleaves starts, out-of-order key results, errors,
  stop/resume and service replacement over a shared MemoryStore. The independent model charges pending operations and
  checks successful as well as unsuccessful outcomes. This controls promise completion explicitly, not OS thread
  scheduling or volatile memory after a real crash.
- `test/specification/assumptions.ts`: breadth-first exploration of an abstract environment. It tracks elapsed vs wall
  time, authorizations, external exposure, settlement time and halt epochs separately. Search returns the shortest
  counterexample in the chosen alphabet at the stated depth. Alternative controls are compared on the same model and
  must permit an ordinary valid admission. "No witness" is bounded evidence, not a proof about the real signer.

Default: 160 generated histories for each of three properties (480 total, plus deterministic scenarios). The model reports
the count of steps, observed result codes/actions and distinct adjacent outcomes for each storage backend. This is
exploration telemetry, **not** a completeness metric. Histories have up to 65 or 70 operations; the generator weights valid
inputs as well as malformed inputs, otherwise most histories would be trivial denials.

```sh
npm run test:specification
FC_SEED=20261219 FC_RUNS=1000 npm run test:specification
# Replay a failure with the reported seed and path, selecting exactly the failed property:
FC_SEED=236711 FC_PATH='REPLACE_WITH_REPORTED_PATH' npm run test:specification -- -t 'generated mixed histories.*memory'
npm run test:security-mutations
```

On failure, fast-check emits a shrinkable counterexample, seed and path; the contract assertion also prints the backend and
offending action prefix. Keep command, commit, Node version, seed, path and minimal trace with the issue. CI runs the
default properties on every supported Node version, uses another seed on Node 24, and has a separate weekly/manually
triggered exploration workflow using a date-derived seed (or an explicit one). It uploads witnesses and logs even on
failure. The weekly workflow starts only after the repository owner installs/merges it and GitHub Actions is enabled.

## Product assumptions: five disproved implications

These are **model-level findings**, not five newly proven exploits of the actual binary. The current contractual
limitations in the existing implementation motivate the baseline hypotheses. Real-chain/fault reproductions and
operator decisions are required before implementing stronger contracts. The numbers below use abstract unit budgets
and ticks, not real money or real chain time.

| Hypothesis (not a guarantee) | Shortest witness in model | Alternative control to review | Acceptance gate |
|---|---|---|---|
| C1: admission-time cap implies settlement-time cap | Two compliant authorizations admitted in different windows are settled in the same later window. Depth 10; shortest 9 actions. | Track maximum open liability plus independently verified settlement-window consumption. | Decide whether product limits authorizations, actual debits, or both; real testnet/chain-finality oracle. |
| C2: per-agent cap implies wallet-wide cap | Two agents individually admit one unit each. Depth 4; shortest 2 actions. | Wallet-wide shared atomic reservation plus per-agent sublimits and explicit canonical asset identity. | Define aggregate scope, asset/FX accounting and atomicity; cross-policy stress test. |
| C3: wall-clock cap implies elapsed-time cap | Admit, advance wall clock without elapsed time, admit again. Depth 6; shortest 3 actions. | Durable time high-water/skew barrier; independently sourced monotonic elapsed clock. | NTP/VM suspend, restart and restore test; define availability behavior when time is uncertain. |
| C4: halt latch revokes all pre-halt in-flight work | Admit, halt, resume, complete old provider request. Depth 6; shortest 4 actions. | Persistent generation/epoch fence for results, distinct from active halt flag. | Decide whether resume may release prior work; already delivered/settled signatures cannot be revoked. Test process races. |
| C5: provider exception proves no signature escaped | Admit, provider error with an exposed signature, admit again. Depth 5; shortest 3 actions. | Fail closed on **ambiguous** provider outcomes, retain liability/nonce, require reconciliation; distinguish definitive pre-sign error. | Define adapter guarantees and error classes; synthetic and real KMS/HSM fault tests. |

The existing signer releases a definitively failed reservation and keeps its nonce. For an external provider this is
safe only if the adapter guarantees no usable authorization escaped on that error. The current generic provider interface
does not distinguish ambiguous errors. No KMS/HSM integration or on-chain settlement was executed in this layer.

The search also rejects the "deny everything" specification: a deny-all rule trivially has no unsafe admissions yet
fails an ordinary valid admission. Test design must include legitimate work, availability and recovery, not safety alone.

## Changes discovered while comparing implementation and intent

The first independent test run failed six tests (four named mismatches plus two generated backend properties).
A follow-up long-window guard test also failed on the prior behavior. The fixes now tested are:

1. When signer duplicate detection is explicitly enabled (default remains 0), match same agent, network, asset, payee
   and amount, without pretending to know a URL. Different nonces do not bypass that rule. Longer windows read the
   required signer history. No ledger migration is needed; historical `agent:<id>` URLs are normalized only for evaluation.
   Legitimately identical operations may be denied; keep it off if the workflow requires those payments.
2. Signer and guard dashboards now exclude admissions exactly 24 hours old, consistent with the existing strict rolling
   admission window. The underlying store's inclusive query contract stays unchanged.
3. Refuse an authorization whose start is at or after its end (`TIMEOUT_INVALID`), without invoking the provider or
   consuming the nonce. A nonempty mathematical interval still does not guarantee a usable block or actual settlement.
4. Guard duplicate detection now reads retained history over the configured window, including when it exceeds one day.
   For pruned stores the operator must retain at least the configured duplicate window; removed records cannot be reconstructed.
5. Conservative fractional-microdollar rounding is independently checked with a combined asset limit; the old code
   already satisfied it. Five distinct added targeted mutants cover duplicate matching, the shared history horizon, the shared stats boundary,
   empty interval and rounding. The two shared-control mutants require both the guard and signer named assertions to fail. They complement, not replace, general mutation testing.

## Review and acceptance process (required before a stronger production claim)

For every new or changed guarantee, maintain a short requirements record: owner intention and economic/security quantity,
threat and failure model, assumptions about external dependencies, acceptable availability loss, independent oracle,
counterexample/negative case, expected positive case, mitigation and residual risk. Ask the product owner and an
independent reviewer to challenge it before choosing implementation details. A changed requirement must not be silently
encoded as an implementation regression. Separate bug fixes from product behavior decisions and record each in
CHANGELOG.md and INVARIANTS.md.

Prioritize the five challenges above and delayed guard callbacks / backup rollback. Add independent models for full
guard/SDK lifecycle (including untrusted receipts and exact correlation), transport/egress, real external key providers,
audit persistence, distributed time/faults and chain reconciliation. Include process kills, resource exhaustion, partial
writes and cross-process schedules with observed liabilities. Unknown failure modes remain open: bounded search and
statistical exploration show evidence under our chosen abstraction, not universal absence of defects.

## Developer and product-owner quality gate

The product has two audiences: an agent integrator who needs correct, predictable payments and an operator who needs
bounded financial exposure, observable service health and recovery. A red-team win is not sufficient to ship. Before
accepting a feature or a new default, check all of these:

| Aspect | Evidence to collect before claiming readiness |
|---|---|
| Economic correctness | Define the quantity at risk (admissions, exposure, settlements, wallet vs agent); compare independent ledger and chain evidence where appropriate. |
| Useful behavior | Positive admission cases, clear refusals, recovery after a genuinely definitive failure, SDK compatibility and no unrelated breaking change. |
| Scaling | Benchmark p50/p95/p99 admission latency, throughput, saturation, SQLite lock waits, audit fsync, history growth, memory/CPU and restart/restore duration with realistic mixed traffic. Publish workload, hardware, policy and results; choose SLOs and budgets with the owner from those measurements. |
| Reliability and operations | Process-kill/disk/provider/clock failure experiments, recovery runbooks, health vs readiness, sustained load and backpressure; never hide degraded states. |
| Distribution and adoption | Clean tarball import, supported Node/Docker matrix, examples and operator docs, migration/rollback plan, small reviewable PRs. |
| Maintainability | Existing module boundaries and naming, strict TypeScript, minimal dependencies, reuse shared production logic and test fixture builders. Avoid copying tests when a parameterized contract suffices. Keep intentional independent oracles separate from the code they challenge. |

No throughput SLO, horizontally scalable deployment or real-funds certification is asserted here. SQLite remains a
synchronous local store; moving to a remote/shared database needs a deliberate atomic transaction contract, contention
and recovery tests, and capacity sizing rather than claiming scalability from test count.

The refactor keeps the existing policy/store modules and public entry points. Common rolling-window logic is shared;
guard and signer each retain a distinct integration assertion for it. Wire-layout, captured SDK hooks and policy fixture
builders are test-only, and build fresh mutable inputs where needed. No test assertions were deleted to reduce counts.
A text comparison of cross-file exact eight-meaningful-line windows is only a coarse duplication check: identical imports,
declarations and short config setup may be legitimate, and semantic clones require review. Never merge separate
trust-boundary checks merely because they look similar, or use a production helper as its own oracle.


## Second audit campaign

The asynchronous schedule suite now shares one independent model across MemoryStore and SQLite. It generates two agents,
mixed amounts, provider success/definitive failure/unknown outcome, out-of-order completion, window advances, restart and
halt/resume. The oracle calculates liabilities, admission and lifetime limits from its own obligation set; compares
provider invocation count, exact refusal, outstanding and daily wallet/agent totals after each event; and retains a
positive behavior check. The SQLite subprocess test kills the signer after an observable provider-entry barrier, then
checks persisted outstanding liability and nonce/wallet admission after reopening. This is not a power-loss simulation.
Replay with FC_SEED=20261219 FC_RUNS=1000 npm run test:specification.
