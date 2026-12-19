#!/usr/bin/env bash
# Resolve the current official distroless tag once; build and record the exact immutable base reference.
# Run from the repo root. CI requires vendor signature verification; local digest-only builds are not certification.
set -euo pipefail
image=${1:?usage: bash tools/build-signer-image.sh IMAGE [EVIDENCE_DIR]}
evidence=${2:-reports/container}
runtime=gcr.io/distroless/nodejs22-debian13:nonroot
builder=docker.io/library/node:22-trixie-slim
mkdir -p "$evidence"
# Do not let evidence from an earlier build appear to qualify this one.
rm -f "$evidence/signer-base-ref.txt" "$evidence/signer-builder-ref.txt" "$evidence/signer-image.json" "$evidence/signer-base-signature.json"
docker pull "$runtime"
base=$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$runtime" |
  grep -E '^gcr\.io/distroless/nodejs22-debian13@sha256:[a-f0-9]{64}$' | sort -u)
if [[ ! $base =~ ^gcr\.io/distroless/nodejs22-debian13@sha256:[a-f0-9]{64}$ ]]; then
  echo "Could not resolve a single exact distroless digest" >&2
  exit 1
fi
printf '%s\n' "$base" | tee "$evidence/signer-base-ref.txt"
if [[ ${ASG_VERIFY_BASE_SIGNATURE:-0} == 1 ]]; then
  cosign verify "$base" --certificate-oidc-issuer https://accounts.google.com \
    --certificate-identity keyless@distroless.iam.gserviceaccount.com > "$evidence/signer-base-signature.json"
else
  echo "Local digest resolved; vendor signature not verified (CI requires it)." >&2
fi
docker pull "$builder"
builder_ref=$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$builder" |
  grep -E '^((docker\.io/)?library/)?node@sha256:[a-f0-9]{64}$' | cut -d@ -f2 | sort -u)
# Docker's short-name and canonical-name RepoDigests identify the same registry.
digest=$builder_ref
if [[ ! $digest =~ ^sha256:[a-f0-9]{64}$ ]]; then
  echo "Could not resolve a single exact Node builder digest" >&2
  exit 1
fi
builder_ref="docker.io/library/node@$digest"
printf '%s\n' "$builder_ref" | tee "$evidence/signer-builder-ref.txt"
docker build --pull --build-arg "SIGNER_RUNTIME_IMAGE=$base" --build-arg "SIGNER_BUILD_IMAGE=$builder_ref" --target signer -t "$image" .
# Retain only deployment identity and non-secret runtime configuration in public CI artifacts.
docker image inspect --format '{"Id":{{json .Id}},"RepoDigests":{{json .RepoDigests}},"Architecture":{{json .Architecture}},"Os":{{json .Os}},"Size":{{json .Size}},"Config":{"User":{{json .Config.User}},"Entrypoint":{{json .Config.Entrypoint}},"Cmd":{{json .Config.Cmd}},"Healthcheck":{{json .Config.Healthcheck}}}}' "$image" > "$evidence/signer-image.json"
# Confirm the label is from the same image that will be tested/scanned.
test "$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.base.name"}}' "$image")" = "$base"
test "$(docker image inspect --format '{{index .Config.Labels "io.agent-spend-guard.builder-image"}}' "$image")" = "$builder_ref"
