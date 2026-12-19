# Releasing

1. Everything on `main` passed CI (Node 22.13 / 22 / 24, lint, CodeQL, gitleaks, packed-tarball install).
2. `CHANGELOG.md`: move "Unreleased" under the new version and date it. BREAKING changes go first.
3. `npm version <x.y.z> --no-git-tag-version`, commit, open a PR, merge.
4. Tag the merge commit: `git tag -a vX.Y.Z -m "..." <sha> && git push origin vX.Y.Z`.
5. Optional GitHub Release marked "pre-release" while the project is unaudited.
6. npm publishing is not set up. If it ever is: use `npm publish --provenance` from a GitHub Actions run, with an automation
   token stored as a repository secret, never from a laptop.

Do not describe a release as audited, secure or production-ready unless someone outside the project has said so in writing.
