# Compatibility

| What | Tested | Notes |
|---|---|---|
| Node.js | 22.13 (the minimum in `engines`), 22 (latest) and 24, on every pull request | `node:sqlite` needs 22.13 or later |
| `@x402/core`, `@x402/evm`, `@x402/fetch`, `@x402/express` | 2.34.x (`package.json` range `^2.34.0`) | a major version change is expected to need changes in the hook layer; dependabot proposes it and CI must pass |
| Chains | `eip155:*` only (Base Sepolia live-tested; others by unit tests) | other families are refused when a policy loads |
| Schemes | `exact` (EIP-3009) | Permit2 and `upto` are refused by the signer |
| Operating systems | Linux in CI; macOS (Docker) by the author | Windows is not tested |
| Docker | image builds in CI via the tarball job; the compose services are run by the author | no image scan in CI yet |
| Browsers | not applicable | |

If a future SDK renames or drops a hook, the TypeScript build against that version fails and the integration tests fail; nothing in the guard detects it at run time. Pin the SDK range you have tested.
