# Mutation ledger

A mutation test breaks the code on purpose (change `>` to `>=`, delete a check) and asks whether any test notices.
A change that no test notices is a *surviving mutant*: that line is not really tested. This file records every
surviving mutant we know of and what answered it. A new surviving mutant in a pull request needs a row here, or a
test that kills it.

Origin: independent audit of 2026-12-18 (36 hand-made mutants, 11 survived). Each row below was re-checked by us:
the mutation was applied again to the current code, the named test failed, and the code was restored.

| # | Where and what was broken | Verdict | Answered by |
|---|---|---|---|
| T1 | `guard.ts` afterSigned: dropped the "not signed yet" filter | killed | `guard.regressions.test.ts` T1 (two distinct `payment_signed` ids) |
| T2 | `guard.ts` afterResponse: dropped `settled amount <= reserved amount` | killed | T2 (cap, lowering, five malformed amounts) |
| T3 | `guard.ts` afterResponse: `settle?.success` became `settle` | killed | T3 (record ends `failed`, reason logged) |
| T4 | `guard.ts` release: no longer marks the record `failed` | killed | T4 (budget returned, immediate retry works) |
| T5 | `guard.ts` `EXPIRY_GRACE_MS = 60_000` became `0` | killed | T5 (+119 s counts, +121 s released, injected clock) |
| T6 | `store-sqlite.ts` `BEGIN IMMEDIATE` became `BEGIN` | killed, 3 of 3 runs, as database errors in the workers | `multiprocess.test.ts` (8 processes, 5-signature budget) |
| T7 | `signer/service.ts`: signed records no longer count for 24 h | killed | `signer.regressions.test.ts` T7 (+2 h, +24 h minus 1 ms, +24 h) |
| T8 | `signer/typed-data.ts`: dropped "exactly two keys per field" | killed (6 tests) | T8 (extra key on each of the six fields) |
| E1 | `hostMatches`: `host.length > suffix.length` is redundant | equivalent | kept; the suffix starts with a dot so the apex can never match |
| E2 | `authenticateAgent`: order of `tokenMatches` and `!found` | equivalent by output (timing only) | pinned by "checks every agent" test |
| E3 | `AuditLog.verifyEntries`: dropped the `prevHash` comparison | equivalent (seq and hash already catch it) | pinned by swap / duplicate / delete test |

## Limits of this ledger

- The 36 mutants were chosen by hand by one person. An automated tool (Stryker) will find more; it is planned and
  its survivors will be added here.
- T6 fails under the mutant as errors, not as overspending: SQLite's snapshot rules refuse the second writer instead
  of letting it through. That still proves the transaction mode matters; it does not prove a real overspend.

## Automatic run (Stryker): first measurement

2026-12-18, `src/policy.ts` only, Stryker 10.2.0 with the vitest runner and the TypeScript checker:

| Mutants | Killed | Timed out | Survived | No coverage | Compile errors | Score |
|---|---|---|---|---|---|---|
| 483 | 272 | 2 | 83 | 4 | 122 | 75.9 % (first run) |

The 83 survivors were triaged on the same day (`test/policy.boundaries.test.ts`, 42 tests). The re-run on the same file:

| Mutants (valid) | Killed | Timed out | Survived | Compile errors | Score |
|---|---|---|---|---|---|
| 425 | 415 | 2 | 8 | 144 | 98.1 % |

Of the 8 remaining survivors, 5 were killed by a second round of tests (final run after them not repeated in full;
the file's tests were run and each mutant re-applied by hand is listed as "killed by" below). The others are equivalent.

| # | Where and what was broken | Verdict | Why / answered by |
|---|---|---|---|
| P-1 | `policy.ts:32` `startsWith("*.")` became `endsWith("*.")` in `normalizePattern` | killed (second round) | "a pattern that merely ends in '*.' is not a wildcard" |
| P-2 | `policy.ts:71` row 0 of the edit-distance table became `[i]` only | **equivalent** | every cell `d[i][j]` with `j >= 1` is assigned in the loops before it is read |
| P-3 | message of the "usdPegged" refusal emptied | killed (second round) | test reads the message |
| P-4 | combined budget: `createdAt > now - DAY` became `>=` | killed (second round) | record exactly 24 h old is out; one ms younger is in |
| P-5 | message of `OVER_GLOBAL_BUDGET` emptied | killed (second round) | test reads limit and spent |
| P-6 | `duplicateWindowSeconds > 0` became `true` / `>= 0` | killed (second round) | a record dated in the future would be a duplicate with a window of 0 |
| P-7 | `toUsdMicro`: `decimals <= 6` became `< 6` | **equivalent** | at 6 decimals both branches multiply or divide by 10^0 = 1 |

The second-round tests were written from the survivors' list and pass on the current code. Their kill effect was not
re-measured by a third Stryker run; the next scheduled run of `mutation.yml` will show it, and a survivor then needs a
row here. Most first-round survivors were not logic: they were error and denial messages that no test read, and
boundaries (`>` against `>=`) at the 24 h edge, the one-minute edge and the duplicate window.
`stryker.config.json` has no `break` threshold yet, because failing a build on a score nobody has triaged would only
teach people to ignore it. The target stays 85 % overall and 90 % for `policy`, `typed-data`, `signer/service` and `guard`.

## Second audit: money.ts and audit.ts (2026-12-19)

The second independent audit measured `money.ts` 78.4 %, `audit.ts` 74.0 % (and `guard.ts` 65.7 %). Both were re-run after new tests.

| File | Before | After | Survivors left | What they are |
|---|---|---|---|---|
| `src/money.ts` | 78.4 % | 91.9 % | 3 | **equivalent**: `typeof atomic === "bigint" ? atomic : BigInt(atomic)` gives the same value either way |
| `src/audit.ts` | 72.7 % (first run on the rewritten file, 68 survivors) | 84.0 % | 43 | see below |

`audit.ts` survivors that remain, by kind:
- **fsync and directory fsync** (`fsyncSync`, `syncDir`, the `fsync !== false` tests): the only visible effect is what survives a
  power cut, which a test process cannot cause. Not killed on purpose; `audit-durability.test.ts` covers kill -9 instead.
- **Redundant detection**: damage that changes `prevHash` is also caught by the hash check, so removing the first of two
  checks that both fire is not observable (`verifyEntries` line 324).
- **Read-chunk arithmetic** (`64 * 1024`, `nl >= 0` against `nl > 0`): behaviour is the same except for the size of a read.
- **Cleanup** (`finally { closeSync }`): a leaked file descriptor is not seen by a short test.
- **Error text of internal `Error("no newline at the end")`**: only the cause of a public error.

All survivors were read one by one; the ones that were behaviour (canonical form, key length, verdict lines, boundary of rotation,
names of repaired files, 10 000-entry cap, long lines, `verifyRotated` reasons) are pinned in `test/audit-mutants.test.ts`.
### `src/guard.ts` (second audit: 65.7 %; measured 66.9 % on 2026-12-19 with 191 survivors; after this round 85.5 %)

New tests: `test/guard-redirects.test.ts` (every redirect status and method, the 5-hop limit, trusted origins, the older
`x-payment` header) and `test/guard-mutants.test.ts` (stats, halt/resume, kill switch, the lifetime of a reservation, the approval
race, what receipts may write into the log, the facts stored with a signature, which records `reconcile` asks about, the edges of
the queue of unanswered payments).

Remaining survivors, by kind:
- **Defence in depth that cannot be seen from one process**: the budget check inside the reservation (`ok = ...`, lines 345-347)
  repeats the one made a moment earlier by `decide`. Between the two there is no `await`, so another payment in the same process
  cannot get in; the case it exists for is a second PROCESS on the same SQLite file, which `multiprocess.test.ts` exercises but
  Stryker's per-test coverage cannot attribute. Left in place on purpose.
- **Bookkeeping clean-up** (`signedIds.delete`, `pending.delete` on an empty queue, `byNonce.delete`): a missed clean-up leaks a few
  bytes, it does not change a decision. The memory-growth test (`does not grow when responses never arrive`) bounds the total.
- **Message and label text** of internal fallbacks (`"UNKNOWN"`, `"not allowed"`, the console warning, the default `onAuditFailure`).
- **Three `url: ""` / `""` fallbacks** that only matter for malformed hooks input.
- `finally { clearTimeout }` of the approval timer: a leaked timer is not seen by a short test.


## Targeted security gate (candidate, 2026-12-19)

Run `npm run test:security-mutations`. The harness runs the named tests both before and after each deliberate edit
in a disposable copy, and only accepts a failing named assertion. An invalid run or survivor is a failing gate.
Local result: **8/8 killed**. This is not an aggregate mutation score and does not supersede historical Stryker results.

| Mutant ID | What was regressed | Test |
|---|---|---|
| M-POLICY-BOOL | remove runtime boolean validation | policy-runtime.test.ts |
| M-POLICY-SNAPSHOT | alias the caller's schemes array | policy-runtime.test.ts |
| M-RECEIPT-NONCE | fall back to a different tracked authorization | nonce-matching.test.ts |
| M-PRUNE | delete unresolved signature history | store-v2.test.ts |
| M-HALT-EMPTY | truthiness rather than presence for halt admission | operator-controls.test.ts (only denial was insufficient; pin absence of intent as well) |
| M-RESUME-ORDER | clear halt before auditing resume | operator-controls.test.ts |
| M-SCHEMA | allow mutation of canonical EIP-3009 type field | signer.regressions.test.ts |
| M-READY | report ready while halted | signer-ops.test.ts |

The previous full Stryker output is historical. New full module runs and survivor classification against this candidate
remain pending. Do not raise reported scores by inferring them from coverage or this hand-selected gate.

## Independent contract mutants

The focused security gate now has thirteen targeted regressions (eight existing, five new distinct controls). The new mutations
reintroduce broken signer duplicate matching, truncated shared duplicate history, inclusive shared stats boundary,
missing empty-interval validation, and rounding down a fractional microdollar. The independent oracle or direct
requirement test must fail by name. The shared cutoff and stats mutants each require **both** service-specific assertions to fail; two duplicate mutation definitions were consolidated. Separately, five flawed product-level hypotheses have shortest bounded model
witnesses (plus the deny-all liveness control), as described in [SPECIFICATION-TESTING.md](SPECIFICATION-TESTING.md).
This is not a new Stryker score.

## Second audit candidate (2026-12-19)

21/21 targeted mutants were killed. The gate restores and tests the clean baseline first, identifies full test names
and requires failure of the named assertions, not only a process exit code. Timeouts and unrelated exceptions do not count.
This is separate from Stryker. The historical module-level Stryker measurements above have not been refreshed.


## Third audit follow-up

The fresh Stryker matrix now covers projected accounting, AWS KMS and recovery in addition to the earlier
modules. Incremental reuse is disabled; each job publishes raw counts and HTML/JSON evidence, including
survivors and uncovered mutants. The targeted gate exercises the independent legacy and SQLite paths,
group counts and exact boundaries, provider ambiguity and backup manifest integrity.
See [AUDIT3-STATUS.md](AUDIT3-STATUS.md). The historical Stryker scores above do not certify this candidate.

## Audit3 follow-up (P6.1): full campaign evidence and product-contract hardening

Owner run 50478124723 at d29f6ae223209c77772ef73a39673260e2515dae, all eight reports supplied; all
reported source and test file bytes matched the accepted P6 candidate. Of 5,522 mutants, 2,792 were
killed, 26 timed out, 860 survived, 175 had no coverage, 1,667 did not compile and 2 were runtime errors.
Detected/valid score (including timeouts, excluding invalid mutants): 73.14%; killed-only: 72.46%.

| Group | Detected score | Killed | Survived | No coverage |
|---|---:|---:|---:|---:|
| policy | 94.04% | 503 | 30 | 2 |
| guard | 78.73% | 445 | 97 | 24 |
| money-audit-store | 72.78% | 514 | 157 | 42 |
| signer-service | 64.45% | 417 | 188 | 42 |
| signer-parsing | 71.65% | 363 | 126 | 18 |
| signer-server | 67.26% | 188 | 81 | 11 |
| signer-projection | 81.54% | 106 | 16 | 8 |
| signer-kms-recovery | 57.11% | 256 | 165 | 28 |

P6.1 strengthens existing test suites, without changing shipped code or adding runtime dependencies:
- KMS: independently validate each provider metadata field, correct-payer contract, malformed DER grammar/scalars,
  both low/high-S input and canonical recovered address. An error from the wrong layer must not satisfy the parser test.
- Recovery: independent anchor components, exact inventory/hash/size, strict profile, schema version, symlinks,
  missing projection rows, permissions and writer-lock denial. Recomputed synthetic manifest digests exercise the
  semantic checks rather than being stopped by the outer hash every time.
- Signer: isolate every prerequisite (otherwise a second invalid option conceals a removed check), wallet registry
  identity, exact validity bounds, runtime option types and credential limits.
- SQLite: actual PRAGMA values, temporary vs durable files and migration of unresolved reservations.
- Parsing/transport: exact unsigned integer/domain/address boundaries and per-option/response-shape rejection.
  Distinguish redirects from HTTP errors. Existing independent mixed-history and concurrency test models remain intact.

Replayed a selected subset of the supplied Survived mutants directly against the named focused Vitest suite,
using the original Stryker replacement/location on isolated copies. This is a reproducible **subset replay**, not a
fresh Stryker score: the evidence package includes the per-mutant records and replay script. Review remaining
survivors by their security effect, not by number. For example, removing SQLite's explicit synchronous setting
can be observationally equivalent on a runtime whose default is already FULL; that is not proof of durability
on all supported platforms. Real disk failure remains a separate qualification.

The two original RuntimeError mutants replace the constant flag INSERT/DELETE SQL with empty strings
(store-sqlite.ts IDs 787/788 in this run). Both caused a native SIGSEGV in the mutated test worker after reattempts.
That is not an ordinary assertion kill or evidence that unmutated SQLite crashes. Keep them visible, never count
them as detected; no new runtime error should pass by default. Most timeouts originated in deliberately mutated
loops/retry or audit history processing. Report them separately from assertion kills.

No claim that 90% was achieved before a fresh full campaign. The next stage gates against the observed
baseline and ratchets after reviewed campaigns, not by suppressing survivors. The remaining 860 survivors and
175 no-coverage results in the original report are not 1,035 proven production defects.

### P6.2: enforce a measured non-regression floor

The subset replay finished with **121/127** prior survivors made observable by the named focused tests
(6 still survived). This is not the whole 1,035-gap campaign. The included evidence has the original IDs.
Three remaining schema helper variants overlap later field checks for ordinary JSON; investigate non-JSON direct
API semantics. Removing the nonnegative numeric pre-check is redundant with the unsigned decimal grammar.
Two SQLite mutants remove the explicit FULL setting (observed runtime default is FULL) or make an already-WAL
file reapply WAL. Retain the explicit production controls; do not add meaningless assertions to inflate the score.

The eight module floors are the exact observed ratios in tools/mutation-baseline.json (including killed-only
and uncovered fractions). The gate rejects a drop in either score, increased uncovered fraction, a shrunk
mutant inventory, missing/stale source, duplicate or unsupported statuses and unexpected runtime errors.
At the time of P6.2, the only narrowly recognized runtime errors were the two original empty flag-query SIGSEGV cases, by exact
source span, replacement and status reason; they were excluded from numerator and denominator and
reported. That exception has since been removed (see the follow-up below). A changed toolchain or an intentional refactor that reduces inventory needs a fresh reviewed
baseline update, never a silent downgrade. No fixed 90% break threshold yet: 90%+ remains the product goal,
but imposing it before a measured fresh campaign would fail known baselines without showing what changed.
The generic Stryker threshold remains unset because the stricter per-group postprocessor is authoritative.
The gate's fixtures test both acceptance and rejection; all eight original reports were also processed successfully.
Release candidates and relevant PRs run the full non-incremental campaign; ordinary development branches
can run it manually. Repository branch protection must still be configured by the owner; a workflow by itself
cannot prevent an administrator's direct push. Store and review each artifact, bump the floor only from actual
reviewed evidence.

### P7: canonical provider input

An integration regression was reproduced before fixing the typed-data parser: SignerService passes
canonical bigint fields to the KMS adapter, which previously accepted only string/safe-number uint inputs.
The same positive contract now covers direct bigint and string input, independent signature recovery, and
exactly one provider invocation. M-KMS-CANONICAL-INTEGERS deliberately removes nonzero bigint acceptance
and is killed by both named positive assertions; all 28 targeted mutants passed on the final candidate.
This does not replace the next full eight-group campaign or the actual AWS qualification.


### P6.2 follow-up: native SQLite statement boundary

Owner run 50503618809 at 16296a36da648f53b14def5cef0c29d2c406c420 passed seven groups. The supplied
money-audit-store JSON report contained 1,055 mutants: 529 killed, 15 timeouts, 144 survivors, 42 uncovered,
322 compile errors and 3 runtime errors. The detected score improved from 72.78% to 74.52%, but the group
correctly failed its gate: a third native SIGSEGV appeared and the valid inventory fell from 731 to 730.
The old flag INSERT/DELETE empty-string mutants (IDs 787 and 788) were joined by ID 810, which empties the
pruning SELECT. These are crashes of mutated code, not normal production failures or assertion kills.

The shared internal `prepareSql` rejects blank or whitespace-only SQL before `DatabaseSync.prepare`.
Both SqliteStore and SignerLedger use it at every prepared-statement creation, including migrations and
pruning. No SQL, schema, transaction, public contract or runtime dependency is changed. It is a narrow
programming-error guard, not a general SQL parser or an SQL-injection defence. Replaying all three exact
empty-query variants on Node 24.24.0 produced the deliberate JavaScript error before the native call.
The new boundary test intercepts the native method, so a guard-removal mutant cannot crash the test
worker; it also verifies a real statement with a bound arbitrary-precision decimal string.

M-SQLITE-EMPTY-STATEMENT is killed by the named boundary regression. The full matrix includes the new
internal module, retains all original per-file and group minimums, and rejects **every** RuntimeError with
no exception. The gate fixture verifies the positive path with a full synthetic baseline inventory plus
the new module, then rejects the very same previously allowed empty-query crash. The fixture is not a
substitute for an actual report. The prior measured floors remain unchanged. New fresh Linux/Node 22
CI evidence on this exact commit is required for release, including the unchanged inventory and all eight gates.

### P8–P10: external qualification evidence

The targeted security mutation campaign passed 32/32 on Node 24.24.0. Three new deliberate proof
weakening mutations remove finalized-block bounds, exact transfer amount, or matching authorization
nonce; the corresponding negative proof tests reject each weakened predicate. The tests are
synthetic observations and do not prove an external RPC or facilitator is honest. The 32/32 result
is not a Stryker score. Fresh complete eight-group mutation evidence remains required for this SHA.

## P18 incremental evidence

The existing eight audit3 group floors remain unchanged. A separate local full Stryker
measurement for `src/financial-outbox.ts` on P17 (`52ee9a2b1f8b52177f23bf653e666ae55f35cf35`)
reported 94 generated mutants: 49 killed, 26 survived, 2 no coverage, 17 compile errors,
0 timeouts and 0 runtime errors. Valid mutation score and killed-only both 63.64%.
The baseline records that source SHA separately. The new group's gate must not regress
from measured evidence; it does not certify the remaining 28 executable undetected mutants.
A further response-loss test was added after this measurement. The raw report belongs
to the local measurement, not the final candidate. Full fresh nine-group CI and survivor
triage remain open. The targeted campaign detected 37/37 separately, including the new
transactional outbox, independent observation, mTLS identity and projection checks.

### P18.2: signer projection gate failure and additional invariants

Owner run 50543475777 (P18.1, `119c0512ef85efc8a4c750704fb25adb10839ca5`)
passed eight of nine Stryker groups. Its signer-projection group actually completed;
the independent threshold script rejected 118 killed / 148 valid mutants (79.73%,
22 survived, 8 uncovered, 40 compile errors, no timeouts or runtime errors).
Compared with the 106 / 130 baseline (81.54%), the valid inventory expanded by 18.
At the same valid inventory, at least 121 assertion kills are necessary. No threshold,
mutation inventory rule or production code is changed by this follow-up.

Four deterministic tests complement the existing generated source-ledger oracle:

- scope-isolated candidate exposures and exact wallet aggregation across agents,
  networks, case-normalized assets and differing token precisions;
- lifetime-only unresolved projection buckets (including amounts beyond int64),
  without hourly allocation or projection of failed/reserved states;
- transaction rollback when a deliberately inconsistent projection would underflow;
- refusal and rollback of non-finite projected timestamps.

The underflow test uses an intentionally damaged disposable SQLite file. It does not
claim arbitrary storage tampering is detected or repaired. Six separately injected
faults were detected: three cache-scope substitutions, hourly allocation of unresolved
obligations, removal of the underflow check and removal of the timestamp check. These
are targeted controls, not a full Stryker score. The owner supplied the aggregate
failed gate output, not the original per-mutant report; original individual statuses
are not inferred from these controls.

Fresh local Stryker 10.2.0 on Linux x64 / Node v24.24.0, after the four new tests and
before the final exact-expiry row additions: 188 generated mutants, 126 killed, 15 survived,
6 uncovered, 40 compile errors, 1 timeout and 0 runtime errors. The unchanged gate
returned `passed: true`, detected score 85.81%, assertion-killed score 85.14% (148 valid).
The one timeout is not counted as an assertion kill. This is a local group measurement,
not a fresh nine-group hosted report on the final commit.

Review of the new report found mutant 117 (`now < expiry` to `now <= expiry`) still
survived. The mixed-scope oracle now also contains reserved and disputed obligations
whose expiry equals the observation timestamp: neither may be charged. Replaying
that exact substitution against the final test in a disposable copy failed the
financial assertion (86 expected lifetime atomic units vs 126 mutated); the original
code passed. This extra assertion does not change the measured 85.81/85.14 figures
above or justify claiming a new full score. The raw local report is preserved as the
pre-expiry snapshot; the fresh hosted run must measure the final test suite.

The six uncovered mutants lie in `knownPayee`; strict signer configuration rejects
`approveNewPayees` for agents and the shared wallet because interactive approval is
not supported. This does not establish correctness of that helper for any future
caller. Remaining survivors include alternative equivalent-looking partial-hour
paths, cache and query-bound optimizations, and decimal conversion branches; full
semantic equivalence has not been established. Performance-contract tests and review
of the remaining variants belong in continuing assurance, not a fabricated higher
score. Do not infer original per-mutant outcomes from aggregate owner evidence.
