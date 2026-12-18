## What and why
One paragraph. Which problem it closes (link the audit item or issue: P1, T3, #12).

## How to check
- `npm ci && npm test`
- `npm run attacks`
- the specific test that was red before this change:

## Risks
- Changes a default or what a policy allows? (yes / no, what)
- Changes the store or audit-log format? (migration?)

## What I did not verify
-

## Checklist
- [ ] test written first and failing without the change
- [ ] `CHANGELOG.md` updated (BREAKING marked)
- [ ] README and `docs/` agree with the change
- [ ] no secrets, no unrelated reformatting
