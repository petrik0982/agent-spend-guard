# Coverage baseline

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

## Known weak spots (branches)

| File | Branches | Gap |
|---|---|---|
| `guard.ts` | 80 % | error paths of the approval flow and the hooks the SDK may not call |
| `remote.ts` | 75 % | timeouts and malformed answers from the signer |
| `typed-data.ts` | 87 % | rare malformed-input combinations |

Coverage only says a line ran. Whether a test would notice a wrong result on it is a different question; that is
what mutation testing answers (`stryker.config.json`, `docs/MUTATION-LEDGER.md`).
