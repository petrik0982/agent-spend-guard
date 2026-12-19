# syntax=docker/dockerfile:1
# For acceptance/release pass the resolved immutable image digest (see docs/CONTAINER-SECURITY.md).
ARG SIGNER_RUNTIME_IMAGE=gcr.io/distroless/nodejs22-debian13:nonroot
ARG SIGNER_BUILD_IMAGE=docker.io/library/node:22-trixie-slim
FROM ${SIGNER_BUILD_IMAGE} AS base
WORKDIR /app
ENV NODE_ENV=development NODE_NO_WARNINGS=1
COPY package.json package-lock.json ./
RUN npm ci
COPY tsconfig.json tsconfig.build.json vitest.config.ts ./
COPY src ./src
COPY examples ./examples
COPY test ./test
COPY attacks ./attacks
COPY tools/security-mutations.mjs tools/benchmark.mjs tools/recovery.mjs tools/recovery-drill.mjs ./tools/
COPY tools/mutation-summary.mjs tools/mutation-summary.test.mjs tools/mutation-baseline.json tools/qualification-check.mjs tools/qualification-check.test.mjs ./tools/

COPY tools/scale-slo.mjs tools/scale-slo.test.mjs tools/signer-container-probe.mjs tools/signer-container-probe.test.mjs ./tools/

# `docker build --target test .` runs typecheck + the full suite and fails the build if anything breaks.
FROM base AS test
RUN npm run typecheck && npm test

# Library build (dist/) for publishing or vendoring.
FROM base AS build
RUN npm run build

# Signer image. Unlike the dev stages above it is built for running with real key material:
#  - compiled JavaScript only (no tsx, compiler, shell, npm, Yarn, Corepack or test tooling at runtime),
#  - production dependencies only, NODE_ENV=production,
#  - runs as the unprivileged "node" user, so a bug in the signer cannot touch the container as root,
#  - state lives in one volume (/app/signer-data); everything else can be mounted read-only.
# Hypothesis behind the split: the fewer things that can execute inside the container that holds the key,
# the less an attacker who reaches it can do. Nothing here is a substitute for keeping the host itself clean.
FROM ${SIGNER_BUILD_IMAGE} AS signer-deps
WORKDIR /app
COPY runtime/package.json runtime/package-lock.json ./
# Install precisely the standalone signer's locked runtime closure, not a pruned development tree.
RUN npm ci --omit=dev --ignore-scripts
# Keep the existing named node account and UID/GID 1000 for host bind mounts and pre-existing named volumes.
# Assemble only the account metadata and empty directories here; never copy build-stage executables or /etc wholesale.
RUN mkdir -p /signer-fs/etc /signer-fs/home/node /signer-fs/state/signer-data && \
    touch /signer-fs/home/node/.keep /signer-fs/state/signer-data/.keep && \
    printf '%s\n' 'root:x:0:0:root:/root:/sbin/nologin' 'node:x:1000:1000:node:/home/node:/sbin/nologin' 'nonroot:x:65532:65532:nonroot:/home/nonroot:/sbin/nologin' 'nobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin' > /signer-fs/etc/passwd && \
    printf '%s\n' 'root:x:0:' 'node:x:1000:' 'nonroot:x:65532:' 'nogroup:x:65534:' > /signer-fs/etc/group

# Distroless Node 22 on Debian 13: minimal official runtime, instead of a Debian 12 build-tool image.
# No package manager, shell or global npm tree is present even in lower layers of the final image.
FROM ${SIGNER_RUNTIME_IMAGE} AS signer
ARG SIGNER_RUNTIME_IMAGE
ARG SIGNER_BUILD_IMAGE
LABEL org.opencontainers.image.base.name="${SIGNER_RUNTIME_IMAGE}" io.agent-spend-guard.builder-image="${SIGNER_BUILD_IMAGE}"
ENV NODE_ENV=production NODE_NO_WARNINGS=1 HOME=/home/node PATH="/nodejs/bin:/usr/local/bin:/usr/bin:/bin"
USER 0:0
WORKDIR /app
COPY --from=signer-deps /signer-fs/etc/passwd /signer-fs/etc/group /etc/
COPY --from=signer-deps --chown=1000:1000 /signer-fs/home/node/ /home/node/
# The state directory must exist and belong to node before a fresh volume is mounted on it.
COPY --from=signer-deps --chown=1000:1000 /signer-fs/state/signer-data/ /app/signer-data/
COPY --from=signer-deps /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY package.json ./
USER 1000:1000
EXPOSE 4030
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD ["/nodejs/bin/node", "-e", "fetch('http://127.0.0.1:4030/healthz').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"]
ENTRYPOINT ["/nodejs/bin/node", "dist/signer/cli.js"]
CMD ["serve", "--config", "/app/signer-data/signer.config.json"]

# Default image: runs the offline demo (bare client vs guarded client against a hostile mock server).
FROM base AS demo
USER node
CMD ["npm", "run", "demo"]
