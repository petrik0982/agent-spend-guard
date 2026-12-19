# syntax=docker/dockerfile:1
FROM node:22-slim AS base
WORKDIR /app
ENV NODE_ENV=development NODE_NO_WARNINGS=1
COPY package.json package-lock.json ./
RUN npm ci
COPY tsconfig.json tsconfig.build.json vitest.config.ts ./
COPY src ./src
COPY examples ./examples
COPY test ./test
COPY attacks ./attacks
COPY tools/security-mutations.mjs ./tools/security-mutations.mjs

# `docker build --target test .` runs typecheck + the full suite and fails the build if anything breaks.
FROM base AS test
RUN npm run typecheck && npm test

# Library build (dist/) for publishing or vendoring.
FROM base AS build
RUN npm run build

# Signer image. Unlike the dev stages above it is built for running with real key material:
#  - compiled JavaScript only (no tsx, no compiler and no test tooling at runtime),
#  - production dependencies only, NODE_ENV=production,
#  - runs as the unprivileged "node" user, so a bug in the signer cannot touch the container as root,
#  - state lives in one volume (/app/signer-data); everything else can be mounted read-only.
# Hypothesis behind the split: the fewer things that can execute inside the container that holds the key,
# the less an attacker who reaches it can do. Nothing here is a substitute for keeping the host itself clean.
FROM node:22-slim AS signer-deps
WORKDIR /app
COPY package.json package-lock.json ./
# Why a full install and then a clean-up instead of "npm ci --omit=dev":
# viem and @x402/core are peer dependencies of the library and are recorded as dev dependencies in the lockfile,
# so --omit=dev would drop the two packages the signer needs most. A full install keeps every version exactly as
# the lockfile pins it; we then delete the build and test tooling, which the running signer has no use for.
# --ignore-scripts: the package's own "prepare" step (a TypeScript build) belongs to the build stage, not here.
RUN npm ci --ignore-scripts \
 && rm -rf node_modules/typescript node_modules/tsx node_modules/vitest node_modules/@vitest \
           node_modules/esbuild node_modules/@esbuild node_modules/vite node_modules/@types \
 && rm -rf node_modules/.bin \
 && npm cache clean --force

FROM node:22-slim AS signer
ENV NODE_ENV=production NODE_NO_WARNINGS=1
WORKDIR /app
COPY --from=signer-deps /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY package.json ./
# The data directory must exist and belong to "node" before it is mounted over, otherwise a fresh
# named volume would be created root-owned and the signer could not write its database.
RUN mkdir -p /app/signer-data && chown -R node:node /app/signer-data
USER node
EXPOSE 4030
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:4030/healthz').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"
ENTRYPOINT ["node", "dist/signer/cli.js"]
CMD ["serve", "--config", "/app/signer-data/signer.config.json"]

# Default image: runs the offline demo (bare client vs guarded client against a hostile mock server).
FROM base AS demo
USER node
CMD ["npm", "run", "demo"]
