# Releasing

1. Everything on `main` passed CI (Node 22.13 / 22 / 24, lint, CodeQL, gitleaks, packed-tarball install). CI also rejects duplicate keys and malformed YAML in all workflows via the CI-only PyYAML checker. It does not replace GitHub’s workflow schema validation.
2. Owner-run offline Docker acceptance, digest-pinned signer image build, vendor signature verification, shell-free container restart smoke and current Trivy vulnerability/secret scan on the exact image and platform. See CONTAINER-SECURITY.md. Review the current evidence in COVERAGE.md, MUTATION-LEDGER.md and SPECIFICATION-TESTING.md. Record owner decisions on unresolved product assumptions. Require a fresh complete mutation.yml run for the exact release-candidate SHA, all eight postprocessed gates green. Never promote just because the Stryker process exited successfully; inspect surviving, uncovered and runtime-error inventories. Do not lower the measured per-group floors to pass a candidate.
3. Require [P10 candidate qualification](RELEASE-QUALIFICATION.md) on the exact SHA, including P8 real testnet and P9 scale/recovery artifacts. The structural evidence gate is not an external audit or release authorization. For the P7 provider qualification, execute the isolated real KMS drills and corroborate CloudTrail outcomes (AWS-KMS.md). Actual chain settlement, physical storage failure/restore and independent review remain required before real-funds use. Configure required status checks / branch protection in GitHub (owner action); confirm no stale Node 20 action warnings.
4. `CHANGELOG.md`: move "Unreleased" under the new version and date it. BREAKING changes go first.
5. `npm version <x.y.z> --no-git-tag-version`, commit, open a PR, merge.
6. Tag the merge commit: `git tag -a vX.Y.Z -m "..." <sha> && git push origin vX.Y.Z`.
7. Optional GitHub Release marked "pre-release" while the project is unaudited.
8. npm publishing is not set up. If it ever is: use `npm publish --provenance` from a GitHub Actions run, with an automation
   token stored as a repository secret, never from a laptop.

Do not describe a release as audited, secure or production-ready unless someone outside the project has said so in writing.
