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
| 483 | 272 | 2 | 83 | 4 | 122 | 75.9 % |

The 83 survivors are not yet triaged. A first look shows two groups: assertions on message wording that tests do not
read (low value) and conditions inside `evaluate` such as the "new payee" check (real gaps). Triage, killing tests and
the equivalent-mutant explanations will be added here. The workflow `mutation.yml` runs every file group daily;
`stryker.config.json` has no `break` threshold yet, because failing a build on a score nobody has triaged would only
teach people to ignore it. The target stays 85 % overall and 90 % for `policy`, `typed-data`, `signer/service` and `guard`.
