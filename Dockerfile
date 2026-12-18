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

# `docker build --target test .` runs typecheck + the full suite and fails the build if anything breaks.
FROM base AS test
RUN npm run typecheck && npm test

# Library build (dist/) for publishing or vendoring.
FROM base AS build
RUN npm run build

# Default image: runs the offline demo (bare client vs guarded client against a hostile mock server).
FROM base AS demo
USER node
CMD ["npm", "run", "demo"]
