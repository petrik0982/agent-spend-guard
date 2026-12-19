# Releasing

1. Everything on `main` passed CI (Node 22.13 / 22 / 24, lint, CodeQL, gitleaks, packed-tarball install).
2. Owner-run offline Docker acceptance, digest-pinned signer image build, vendor signature verification, shell-free container restart smoke and current Trivy vulnerability/secret scan on the exact image and platform. See CONTAINER-SECURITY.md. Review the current evidence in COVERAGE.md, MUTATION-LEDGER.md and SPECIFICATION-TESTING.md. Record owner decisions on unresolved product assumptions.
3. `CHANGELOG.md`: move "Unreleased" under the new version and date it. BREAKING changes go first.
4. `npm version <x.y.z> --no-git-tag-version`, commit, open a PR, merge.
5. Tag the merge commit: `git tag -a vX.Y.Z -m "..." <sha> && git push origin vX.Y.Z`.
6. Optional GitHub Release marked "pre-release" while the project is unaudited.
7. npm publishing is not set up. If it ever is: use `npm publish --provenance` from a GitHub Actions run, with an automation
   token stored as a repository secret, never from a laptop.

Do not describe a release as audited, secure or production-ready unless someone outside the project has said so in writing.
