# Compatibility

| What | Tested | Notes |
|---|---|---|
| Node.js | 22.13 (the minimum in `engines`), 22 (latest) and 24, on every pull request | `node:sqlite` needs 22.13 or later |
| `@x402/core`, `@x402/evm`, `@x402/fetch`, `@x402/express` | 2.34.x (`package.json` range `^2.34.0`) | a major version change is expected to need changes in the hook layer; dependabot proposes it and CI must pass |
| Chains | `eip155:*` only (Base Sepolia live-tested; others by unit tests) | other families are refused when a policy loads |
| Schemes | `exact` (EIP-3009) | Permit2 and `upto` are refused by the signer |
| Operating systems | Linux in CI; macOS (Docker) by the author | Windows is not tested |
| Docker | the original compose services were run by the author; the new acceptance service requires owner-run validation | P5 Docker acceptance owner-run passed; P6 shell-free Debian 13 Node 22 signer image retains UID/GID 1000, but must be rescanned and smoke-tested on each supported platform |
| Browsers | not applicable | |

If a future SDK renames or drops a hook, the TypeScript build against that version fails and the integration tests fail; nothing in the guard detects it at run time. Pin the SDK range you have tested.

SQLite schema 5 is one-way. Stop all signers and back up a consistent SQLite snapshot with verified external audit head before upgrade. The strict profile persists a marker and does not allow a legacy-mode downgrade. Unknown signing outcomes remain charged rather than released on expiry.

P7: direct programmatic EIP-712 unsigned integers additionally accept bigint with the same uint256 bounds
(and preserve canonical decimal-string and safe-number validation). The JSON wire format is unchanged;
JSON cannot encode bigint. The KMS CLI qualification remains opt-in and uses no new production dependency.

## Signer and payment matrix

| Integration | x402 v2 exact EIP-3009 / Base Sepolia | Other EVM chains | x402 v1, Permit2, upto, non-EVM |
| --- | --- | --- | --- |
| Local viem account + guard | live demo / unit coverage | policy and synthetic integration only | not qualified |
| Remote signer + local key | unit HTTP/TLS and signer contract | synthetic; plaintext mainnet blocked by default | signer refuses unsupported shapes |
| Programmatic AWS KMS signer | owner-reported P7/P8 real acceptance on the P10 baseline | no real-chain qualification | unsupported |
| Other KMS/HSM injected account | interface only unless adapter separately qualified | not qualified | unsupported |

The lockfile fixes the tested SDK and viem versions; a peer dependency range is not a promise of compatibility
with every release in that range. Test new versions individually. No separate-host KMS/mTLS staging or
mainnet acceptance has been independently established.
