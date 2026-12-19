# Contributing

Thanks for looking. This is security-sensitive code: small, well-argued changes with a test are the ones that get merged.

## Set up and run everything

Node 22.13 or newer.

```bash
npm ci
npm run typecheck
npm run tools:install    # once: lint and format tooling lives in tools/ so it never reaches the signer image
npm run lint
npm run format:check     # npm run format fixes it
npm test                 # unit and integration tests (starts a few child processes)
npm run coverage         # same, with the coverage floor
npm run test:security-mutations # focused security mutants, separate from Stryker score
npm run attacks          # the 12-scenario attack table; add -- --md to regenerate docs/ATTACKS.md
docker compose run --rm --build test        # the same tests in the project's container
```

Mutation testing (slow; the daily workflow does it for you):

```bash
npm i --no-save @stryker-mutator/core@10.2.0 @stryker-mutator/vitest-runner@10.2.0 @stryker-mutator/typescript-checker@10.2.0
npx stryker run --mutate "src/policy.ts"
```

## Rules

1. **A bug fix starts with a failing test.** Name the finding in the test (`P1:`, `T3:`), show it red, then fix.
2. **One topic per pull request**, on its own branch (`fix/...`, `test/...`, `docs/...`, `ci/...`). `main` changes only by merged pull request.
3. **Do not weaken a limit to make something pass.** A threshold, a default or a check that gets looser needs its reason written in the pull request.
4. **Behaviour of defaults changes are breaking.** Mark them `BREAKING` in `CHANGELOG.md`, even in a minor version.
5. **Comments say why**, not what: which attack or failure a line prevents, the hypothesis a test checks, what it expects.
6. **Commit messages** follow Conventional Commits: `fix(policy): ...`, `test(signer): ...`, `docs: ...`.
7. **Claims need proof.** Do not write "secure", "safe" or "protects against X" in the README or a comment unless a test or `docs/THREAT_MODEL.md` backs it. Say what was tested and what was not.
8. **Never commit secrets.** `.env`, `.signer.env`, `.agent.env`, `.admin.env` and `signer-data/` are git-ignored on purpose. Use throwaway testnet keys only.

## Before you open the pull request

- [ ] typecheck, tests, `npm run attacks` pass locally
- [ ] a new or changed behaviour has a test that failed before the change
- [ ] `CHANGELOG.md` updated
- [ ] README and `docs/` do not contradict the change
- [ ] the description lists what you did **not** verify

## Reporting a vulnerability

Not here: see `SECURITY.md`.

## New guarantees and product-level review

Use [docs/SPECIFICATION-TESTING.md](docs/SPECIFICATION-TESTING.md) to record the operator's objective, independent
oracle, plausible environment failures, positive case and shortest counterexample. Review safety, usability, economic
correctness, resource usage, concurrency, recovery and compatibility together. Reuse established shared modules and
test-support fixtures, without letting the production evaluator determine its own expected results. Preserve behavior
unless a documented bug or an explicitly agreed contract change requires otherwise; mark breaking changes.
