# Signer container qualification (P6)

Owner-provided Trivy 0.77.0 output for the P5 image, on 2026-12-19:
10 OS finding records (nine HIGH, one CRITICAL) in Debian 12.15 and 35 records (34 HIGH, one CRITICAL) in the
global npm tree; the app-local node package results had zero HIGH/CRITICAL findings. A finding record is not
necessarily a unique CVE or evidence of an exploitable signer path. The secret scanner was enabled and the
provided output showed no secret findings. The scan failed. The old image must not be promoted.

The OS critical finding CVE-2023-45853 was reported as will_not_fix in Debian 12, while the Debian Security Tracker
lists trixie as fixed: https://security-tracker.debian.org/tracker/CVE-2023-45853.
The critical cross-spawn and other npm findings were in the inherited global npm tree, not the application
runtime lockfile. Removing the entire package manager from the final image is better than patching tools the
signer does not execute. This does not prove those CVEs are exploitable, or that the new image is vulnerability-free.

## Runtime boundary

Build stages stay on the Node 22 line, now explicitly Debian 13 trixie-slim. The final image is the official
`gcr.io/distroless/nodejs22-debian13:nonroot`; it contains no shell/package manager or compiler, unlike the former
Node/Debian 12 image. This distinction matters: deleting npm in a later layer of the old image would still carry its
bytes in the lower layers. No builder image filesystem is inherited. The image receives only the compiled output,
locked runtime dependency directory, package metadata, minimal user/group data and empty home/state directories.

The named node account (UID/GID 1000), existing state paths, port, CLI entrypoint arguments, Node 22 major version,
application lockfiles and SQLite v4 were preserved by P6 (the subsequent P13/P16 migrations bring the current schema to v6). Applications remain root-owned; data and home directories belong
to uid/gid 1000. The compose read-only root, capability drop, tmpfs, PID/CPU/memory limits remain in place.
On Linux ensure existing bind mounts are readable/writable by uid 1000. Do not recursively change ownership of a
live production volume. There is intentionally no interactive shell/npm inside the image. Use external logs,
`docker inspect` and an isolated debug image if needed; never replace the deployed signer with a :debug tag.
The HTTP healthcheck remains loopback-only; TLS deployments still need a certificate-verifying TLS probe.

## Build and actual-image smoke

Run from the repository root. Requires Docker; not Homebrew or a host Node install.

```sh
bash tools/build-signer-image.sh asg-signer:p6 reports/container
bash tools/signer-container-smoke.sh asg-signer:p6
```

The helper pulls and records immutable runtime and builder references, builds from those exact references, verifies
labels and records final image ID, architecture, size and runtime configuration. The normal Dockerfile defaults are
refreshable tags, not immutable release inputs. CI installs Cosign, checks the official runtime vendor identity and
OIDC issuer before building (ASG_VERIFY_BASE_SIGNATURE=1) and publishes signature evidence. If locally installed,
the owner can use the same flag, or verify the recorded runtime digest before promoting the image:

```sh
cosign verify "$(cat reports/container/signer-base-ref.txt)" \
  --certificate-oidc-issuer https://accounts.google.com \
  --certificate-identity keyless@distroless.iam.gserviceaccount.com
```

References: https://github.com/GoogleContainerTools/distroless and https://github.com/GoogleContainerTools/distroless/blob/main/nodejs/README.md.
A digest identifies content, not a vendor identity. A local digest-only build is not a vendor-signature verification.
CI verifies the runtime base; the official Node builder digest is recorded, not vendor-signature verified by this step.
Build-time npm tooling remains a separate supply-chain exposure; controlled builds, reviewed lockfiles, dependency
audit, registry restrictions and trusted runners still matter. Review Node upstream security releases in addition
to the OS/package vulnerability scanner: a scanner is not exhaustive for embedded runtime binaries.

The smoke test runs the actual default CLI under the compose-equivalent isolation flags, with no external network,
no host mount, no shared Docker socket, no .env and a fresh anonymous throwaway volume. It checks the actual
nonroot identity, absent build tools and shell, root-owned code, write denial and state-volume ownership. It
generates a disposable local signing key and tokens; the synthetic contract is not an actual token. It waits for the
Docker healthcheck, obtains and recovers one local test signature, restarts the same container against the same
volume, refuses nonce replay and exhausted lifetime budget and verifies SQLite schema and the keyed audit.
The probe is not shipped in the production image. It removes its disposable container and volume on exit. Successful
host analogue tests are not a substitute for running the whole Docker smoke, especially on both amd64 and arm64.

## Scan the same image, not a tag rebuilt later

```sh
scan="$HOME/Downloads/asg-audit3-p6-scan"
mkdir -p "$scan"
docker save asg-signer:p6 -o "$scan/signer.tar"
docker run --rm -v "$scan:/scan:ro" aquasec/trivy:0.77.0 image \
  --input /scan/signer.tar --scanners vuln --severity HIGH,CRITICAL --exit-code 1
docker run --rm -v "$scan:/scan:ro" aquasec/trivy:0.77.0 image \
  --input /scan/signer.tar --scanners secret --exit-code 1
```

Check exit status for each command separately. A nonzero scanner status, missing DB/report, failed smoke or
signature failure is a release blocker. There is no ignore list or --ignore-unfixed. The two local invocations
are intentionally distinct vulnerability and secret checks; CI does both in one scan across all severities,
then applies the explicit gate to the report: zero HIGH/CRITICAL vulnerability records and zero detected secrets
at ANY severity. Neither gate claims absence of vulnerabilities below the configured threshold.
The public CI report retains CVE/status/version/severity information and secret finding IDs/counts only; raw
secret snippets and image env/history are not uploaded. Do not share raw values. The gate's own test checks
all five CVE severities, lower-severity secret rejection, redaction and malformed report refusal.

P6 local evidence: Node 24.24.0 host typecheck, lint, build and 47 files / 767 tests passed; 27/27 targeted mutants
killed. P6 coverage: statements 94.67%, branches 90.76%, functions 96.60%, lines 96.92%. The new actual-image probe's signature, SQLite, audit and restart logic was also exercised against the
compiled CLI in a disposable host analogue (image-layout/identity assertions excluded). The report gate fixtures
passed. No application source code or production npm dependency was changed. Docker/Trivy are unavailable in
the coding sandbox: P6 image build, vendor signature and scan are still external acceptance gates. The previous
failed report is evidence of the need for P6, not proof P6 fixed every CVE. Re-scan the digest on both Mac's actual
platform and Linux CI before merging; investigate any remaining findings, do not waive them automatically.

## Follow-up P6.1–P7

The owner reported P6 acceptance passed. This is owner-reported evidence, not a fresh scan of the P7 image.
The release candidate still needs the exact-digest current vulnerability/secret scan, vendor verification and
container restart smoke on the deployment platform. The P6.2 workflows use pinned current action releases.


## P18.1 container smoke correction

Owner-supplied CI evidence: run 50542140379, candidate
`94e17c4b17c24ba1c9d48edc3e1c819822684498`, 2026-12-19.
The base signature, exact-image build and Trivy report gate passed (41 vulnerability
records, zero HIGH/CRITICAL and zero secrets). The actual-image probe then failed
after recovering a valid synthetic signature: it still required SQLite v4 while
the released store correctly created v6. The full workflow failed; the scan
result alone is not release acceptance.

P18.1 corrects the explicit version contract, checks required v4–v6 schema objects
read-only on both initial signing and restart, and tests the identical probe on
the compiled store with valid, old, future and missing-object controls. The Docker
development/acceptance target now includes previously omitted SLO tooling and the
new probe tests. No production code, runtime dependency lockfile, scanner
severity threshold, secret gate, identity or isolation requirement is relaxed.
The full container workflow must run freshly on the corrected candidate; the
41 previous findings still require risk review at their reported severity.
