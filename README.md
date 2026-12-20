# Agent Spend Guard

**Stateful spend controls for AI agents that pay over [x402](https://github.com/coinbase/x402).**
Daily budgets, host and payee allow-lists, rate and loop limits, human approval, a kill switch and a tamper-evident audit log. It plugs into the official x402 client with one call.

```
$ npm run demo

Scenario                                             |  Bare x402 client  |  With Spend Guard
-----------------------------------------------------+--------------------+------------------
Fair purchase (1 call to /weather)                   |  $0.01             |  $0.01
Greedy server offers a $50 option first              |  $50               |  $0.05
Agent stuck in a loop (200 calls, same URL)          |  $2                |  $0.01
Price surge: 12 calls, price +$0.40 each time        |  $31.2             |  $0.4
Prompt-injected agent pays unknown address $0.90 x3  |  $2.7              |  $0
Server asks for a 24h signed authorization           |  $0.05             |  $0
-----------------------------------------------------+--------------------+------------------
TOTAL SPENT                                          |  $85.96            |  $0.47
```

The bare client in this table has the official SDK's own $1 per-payment cap switched off (`setSpendControls(false)`), to show what a client without any memory does. With that cap on, the greedy-offer and price-surge rows would shrink; the loop, unknown-payee and budget cases would not. The demo runs offline against a hostile mock server (real x402 v2 wire format, fake signatures): no wallet, no network, no money.

## Why

The official x402 client ships with two controls: a per-payment USD cap (default `$1`) and an asset allow-list. That stops one huge payment. It does not stop a thousand small ones.

| Need | Official SDK | Spend Guard |
|---|---|---|
| Cap on one payment | yes | yes |
| Rolling 24h and lifetime budgets | no | yes |
| Payments per minute, duplicate/loop detection | no | yes |
| Host allow/block list, judged by the host that really asked for money (after redirects) | no | yes |
| Payee allow/block list, "ask me about new payees" | no | yes |
| Refuse long-lived signed authorizations | no | yes |
| Human approval above a threshold | no | yes |
| Kill switch (call, or `touch STOP`) | no | yes |
| Budget shared across processes (SQLite) | no | yes |
| Hash-chained audit log | no | yes |

Agents loop, get prompt-injected, and talk to servers that lie. Agent payment traffic is overwhelmingly tiny payments, so the dangerous failure is many small payments, not one large one.

## Quick start

Not published on npm. (The unscoped name `agent-spend-guard` on npm belongs to someone else's unrelated package; do not install that one.) Install from GitHub:

```
npm i github:petrik0982/agent-spend-guard
```

```ts
import { wrapFetchWithPayment, x402Client } from "@x402/fetch";
import { ExactEvmScheme } from "@x402/evm/exact/client";
import { SpendGuard, usdc } from "@petrik0982/agent-spend-guard";
import { SqliteStore } from "@petrik0982/agent-spend-guard/sqlite"; // optional: durable store, needs Node 22.13+

const client = new x402Client().register("eip155:84532", new ExactEvmScheme(signer));

const guard = new SpendGuard({
  policy: {
    assets: [{
      network: "eip155:84532",
      asset: "0x036CbD53842c5426634e7929541eC2318f3dCF7e", // USDC, Base Sepolia
      symbol: "USDC", decimals: 6,
      maxPerPayment: usdc("0.25"),
      dailyBudget: usdc("5"),
      approvalAbove: usdc("0.10"),
    }],
    allowedHosts: ["api.weather.example", "*.data.example"],   // required (or allowAnyHost: true)
    allowedPayTo: ["0xYourSupplierAddress"],                    // required (or allowAnyPayee: true)
  },
  store: new SqliteStore("./data/spend.db"),
  auditPath: "./data/audit.jsonl",
  killSwitchFile: "./data/STOP",
  approver: async (q) => askHumanOnSlack(q), // returns true/false
});

guard.attach(client);                                                  // 1. hooks into the official client
const pay = guard.fetch(fetch, (f) => wrapFetchWithPayment(f, client)); // 2. use this fetch for paid calls
const res = await pay("https://api.weather.example/forecast");
```

Both steps matter. `attach` enforces the rules; `guard.fetch` tells the guard which host *actually* answered with the 402, so a hostile server cannot name a trusted host inside its response. If you configure host rules and forget `guard.fetch`, payments are denied (`REQUEST_CONTEXT_MISSING`), not allowed.

Assets, networks, schemes and amounts are denied unless the policy lists them; so is an approval-gated payment with no approver, and a malformed amount. **Hosts and recipients now work the same way:** `SpendGuard` refuses to start without a non-empty `allowedHosts` and `allowedPayTo`, unless you pass `allowAnyHost: true` / `allowAnyPayee: true` (written to the audit log, with a console warning). Existing code that relied on the old permissive default needs one of the two. A key the policy does not know ("allowedPayto") is an error, never silently ignored.

## Verified on Base Sepolia

`docker compose run --rm live` and `live-remote` run 7 checks (11 with the signer) against a real x402 server and the public testnet facilitator: payment delivered, loop blocked, approval gate, burst of 15 calls producing no extra payments, on-chain spend equal to the guard's own books, audit chain valid. In remote-signer mode the agent process holds no private key, and four stolen-token attacks (Permit, foreign payee, over-cap amount, request flood) are refused by the signer.

Example transactions (testnet): [0xe07b0779...](https://sepolia.basescan.org/tx/0xe07b07996ac4ed75a59fcf00669f21cc07f9bb625dbf4ad3b7bd029f03011268), [0xbd292722...](https://sepolia.basescan.org/tx/0xbd292722c892fff73865bec87fc6292e857488681637942f544c032cfc9dfabb) (remote-signer run).

## Attack results

12 scenarios (greedy offers, loops, price surges, prompt-injected payees, 24h authorizations, spoofed hosts, unlisted tokens, budget drain, parallel burst, kill switch, a lying payment receipt) played against a hostile mock server with and without the guard. Combined, attacks A1 to A11: bare client **$108.05**, with Spend Guard **$6.01**. One row (L1) shows what it cannot stop. Full table in [docs/ATTACKS.md](docs/ATTACKS.md); reproduce with `npm run attacks`.

### Checking the chain (optional)

A receipt from the resource server is its word, not the chain's. Completed but unconfirmed signatures keep their admission charge; unfinished or ambiguous signing outcomes remain charged across windows. If you can reach a node, give the guard a verifier and call `reconcile()` from a timer:

```ts
import { SpendGuard, viemChainVerifier } from "@petrik0982/agent-spend-guard";
const guard = new SpendGuard({ policy, chainVerifier: viemChainVerifier((network) => publicClients[network]) /* a viem public client per network */ });
setInterval(() => void guard.reconcile(), 60_000);
```

It settles signatures the chain shows as spent, and gives the budget back only for a trusted finalized-unused observation strictly after `validBefore` plus a grace period. The example uses a latest-block verifier and never refunds an unused result. For refunds, supply finalizedChainVerifier with a trustworthy chain-specific finalized-block client. A node that fails or returns an untrusted result releases nothing. Audit files can be rotated with `auditMaxBytes` (one hash chain across files, `AuditLog.verifyRotated`). More in [docs/LIMITS.md](docs/LIMITS.md); what is claimed and what stands behind each claim is in [docs/CLAIMS.md](docs/CLAIMS.md).

## Signer service: keep the key away from the agent

The guard runs in the agent's process, so an attacker who takes over that process can read the key. The signer fixes that: **the private key lives in a separate process (or container), and the agent only gets a URL and a token.**

```
agent process                              signer process (holds the key)
  SpendGuard (host rules, loops, approval)   validates every request, enforces payee / cap / budget / rate
  ExactEvmScheme(remoteSigner) ──token──▶    signs ONLY EIP-3009 TransferWithAuthorization
```

Rules the signer enforces at start-up, because it is the last line of defence for a compromised agent:

- every agent needs a non-empty `allowedPayTo`, unless you write `allowAnyPayee: true` for it (recorded in the audit log);
- `dbPath` and `auditPath` are required; `--ephemeral` (in-memory budgets) and `--stdout-audit` exist for development and say so loudly;
- unknown keys in `signer.config.json` are errors, so a typo cannot weaken the setup;
- every token hash belongs to exactly one agent or role; sharing one is refused;
- **rotation without downtime:** `tokenSha256` (and `adminTokenSha256`) may be a list of up to 4 hashes. Run `signer token` for a new one, add its hash next to the old one, restart the signer, switch the agent to the new token, then remove the old hash and restart again;
- **narrow admin roles:** `haltTokenSha256` can only stop signing (give it to a watchdog; it can never restart anything) and `statsTokenSha256` can only read `/v1/stats`; `adminTokenSha256` does everything on the admin routes;
- every response carries an `x-request-id`; the same id and the caller's address are written next to the audit entries that request caused (`sign_authorized`, `signed`, `sign_denied`, `halted`, `resumed`, the last two also with the role that did it);
- optional but recommended: `"auditKeyEnv": "SIGNER_AUDIT_KEY"` names an environment variable holding a secret of at least 32 bytes
  (`node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"`); the audit chain then becomes an HMAC chain that
  cannot be rewritten without that secret. Without it the signer prints a warning. In code: `auditKey` on `SpendGuard` and `SignerService` (imported from `@petrik0982/agent-spend-guard/signer`);
  verify with `AuditLog.verifyFile(path, { key, head })`;
- **TLS (optional):** `"tls": { "certFile": "...", "keyFile": "...", "clientCaFile": "..." }` makes the signer serve HTTPS (TLS 1.2 or newer). With `clientCaFile` it also demands a client certificate signed by that CA (mutual TLS), checked during the handshake; the bearer token is still required. The agent side: `createRemoteSigner({ url, token, tls: { ca, cert, key } })`, where `ca` is the CA that issued the signer's certificate and `cert`/`key` are the agent's client certificate. Certificate verification cannot be switched off. Listening on a non-loopback address without `tls` prints a warning. Certificates are not rotated or revoked by the signer: restart it with new files;
- **a key in a file may only serve test networks:** the signer refuses to start when a plaintext key (environment variable or `keyFile`) would serve any network that is not a known testnet; an unknown chain id counts as a main network. To accept that risk for a small hot wallet, set `"acknowledgePlaintextKeyOnMainnet": true` or start with `--i-accept-plaintext-key-on-mainnet`; the choice is written to the audit log (`signer_started.plaintextOnMainnet`). In code, `SignerService` takes any `account` that has `address` and `signTypedData`, so a KMS/HSM adapter can be plugged in with `keyProtection: "external"`; the programmatic signer entry now includes a pinned [AWS KMS adapter](docs/AWS-KMS.md), with owner-reported real-provider acceptance on the P7/P8 baseline; renewed acceptance is required for later candidates; the standalone CLI still uses its existing key sources;
- `signer:init` refuses to run without `RECEIVER_ADDRESS` in `.env`.

```ts
import { createRemoteSigner } from "@petrik0982/agent-spend-guard";
const signer = await createRemoteSigner({ url: "http://signer:4030", token: process.env.SIGNER_TOKEN! });
client.register("eip155:84532", new ExactEvmScheme(signer)); // no private key in this process
```

What the signer refuses, even for a caller holding a valid agent token:

| Request | Result |
|---|---|
| Permit / Permit2 / any typed data except `TransferWithAuthorization` (one such signature can approve unlimited spending) | `TYPE_NOT_ALLOWED` |
| Extra types, changed field layout, unknown fields, `1e6`, negative, hex or overflowing numbers, bad nonce | `TYPE_NOT_ALLOWED` / `BAD_TYPED_DATA` |
| Payment from another address, to an address outside the allow-list | `FROM_MISMATCH`, `PAYEE_NOT_ALLOWED` |
| Amount above the per-payment cap, token or chain not on the list | `OVER_PER_PAYMENT`, `ASSET_NOT_ALLOWED` |
| Authorization valid for a day, already expired, or starting in the future | `TIMEOUT_TOO_LONG`, `EXPIRED`, `VALID_AFTER_FUTURE` |
| Same nonce twice | `NONCE_REUSED` |
| More than the daily budget, or too many per minute, counted **in the signer** per agent | `OVER_DAILY_BUDGET`, `RATE_LIMIT` |
| Admin `halt`, or a `STOP` file | `HALTED` |

Design choices worth knowing:

- Budgets are per agent identity (rotation does not create a new budget) and live in the signer's own SQLite file, so a compromised agent cannot reset them.
- **Completed signatures count in the rolling admission window; unresolved key operations remain charged.** The signer cannot see the chain, and an agent that claims "that payment failed" could be lying. Unused signatures therefore cost budget until the window rolls over.
- Host and URL rules cannot be enforced by the signer (it never sees URLs); the config loader rejects them. Keep those in the agent-side `SpendGuard`. The two layers are complementary.
- Tokens are stored only as SHA-256 hashes, compared in constant time; repeated bad tokens lock a client out; bodies are capped at 16 KiB; errors never include stack traces.
- Bind the signer to localhost or a private network. It is not designed to face the internet. `/healthz` reports liveness; `/readyz` reports whether the stop state is readable and not halted. Readiness is not proof that signing or the audit sink is working.

Run it with Docker (testnet):

```bash
cp .env.example .env            # put AGENT_PRIVATE_KEY=0x... (testnet) in .env
npm run signer:init             # moves the key into .signer.env, writes tokens and config, removes the key from .env
docker compose up -d signer
docker compose run --rm --build live-remote   # agent container with NO key; also runs 4 stolen-token attack checks
```

## What it stops

| Attack or failure | Rule | Code |
|---|---|---|
| Server lists an expensive option first | non-compliant options are filtered out so the client can pick a fair one | (filtered) |
| Agent loop hammering one endpoint | duplicate window | `DUPLICATE` |
| Runaway agent spreads payments across URLs | per-minute cap | `RATE_LIMIT` |
| Many small payments add up | rolling 24h and lifetime budgets | `OVER_DAILY_BUDGET`, `OVER_TOTAL_BUDGET` |
| 20 parallel requests all pass the budget check | atomic reserve-then-sign (tested: 20 in parallel, budget for 5, exactly 5 paid) | `OVER_DAILY_BUDGET` |
| 402 body claims another host (`resource.url` spoofing) | request host vs claimed host | `RESOURCE_HOST_MISMATCH` |
| Allowed host redirects to another host | judged by the final host | `HOST_NOT_ALLOWED` |
| `https://trusted.com@evil.com`, `trusted.com.evil.com`, `evil-trusted.com` | real URL parsing, dot-boundary wildcard match | `HOST_NOT_ALLOWED` |
| Prompt-injected agent pays a new address | payee allow-list, block-list, or approve-new-payees | `PAYEE_NOT_ALLOWED`, `NEEDS_APPROVAL...` |
| Server asks for a signed authorization valid for a day | max validity (default 300 s) | `TIMEOUT_TOO_LONG` |
| Amounts like `1e6`, `-5`, `0x10`, `01`, `1.5` | strict integer parsing | `INVALID_AMOUNT` |
| Token swapped for a worthless/unknown one | asset allow-list | `ASSET_NOT_ALLOWED` |
| Paid, but no receipt came back | stays counted for the full 24 h window (the server may have spent the signature without telling us) | (audit: `payment_unconfirmed`) |
| Receipt says `success: false`, or names a smaller amount | **not believed**: the server holds the signed authorization and can spend it anyway. A smaller amount is ignored; a failure keeps the record counted (`disputed`) for the full 24 h window | (audit: `payment_settlement_failed` with `counted: 24h`, `payment_settled.claimedAmount`) |
| Approver is down or slow | denied, not allowed | `APPROVAL_DENIED`, `APPROVAL_TIMEOUT` |
| Something is wrong, stop everything now | `guard.halt()` or create the kill-switch file | `HALTED` |
| Someone edits the log afterwards | SHA-256 hash chain, `AuditLog.verifyFile(path)` | n/a |

All of these are covered by tests (`npm test`; the suite includes dedicated regression tests for every finding of the independent audit, see `test/hardening.test.ts`).

## Policy reference

| Field | Meaning | Default |
|---|---|---|
| `assets[]` | allow-list: `network`, `asset`, `symbol`, `decimals`, `maxPerPayment`, `dailyBudget`, optional `totalBudget`, `approvalAbove`, `usdPegged` (atomic units; use `usdc("0.25")`) | required |
| `schemes` | allowed x402 schemes | `["exact"]` |
| `allowedHosts` / `blockedHosts` | exact host or `*.example.com` (subdomains only). A trailing dot (`evil.com.`) and letter case do not matter. `evil.com` alone does **not** cover `sub.evil.com`: list `["evil.com", "*.evil.com"]` for both. | none |
| `allowedPayTo` / `blockedPayTo` | recipient addresses | none |
| `globalDailyBudgetUsd` | one 24 h ceiling over **all** assets, in millionths of a dollar (`usdc("20")`); every asset must then say `usdPegged: true`. Rounded up when converted | none |
| `approveNewPayees` | ask a human on the first payment to each recipient (SpendGuard only; the signer rejects it) | `false` |
| `requireHttps`, `allowInsecureLocalhost` | plain http only for localhost, and only if enabled | `true`, `false` |
| `requireResourceHostMatch` | deny if the 402 names a different host than the one requested | `true` |
| `maxTimeoutSeconds` | longest signed-authorization validity accepted | `300` |
| `maxPaymentsPerMinute` | across all hosts | `30` |
| `duplicateWindowSeconds` | identical payment (url, payee, amount, asset) inside this window is a loop; `0` disables. Guard pruning must retain this window. Signer has no URL: if enabled it groups identical agent/network/asset/payee/amount requests, default `0`. | `3` (guard) |

Controls: `guard.halt(reason)`, `guard.resume()`, `guard.stats()`, `guard.audit`, `AuditLog.verifyFile(path)`.
The resolved policy is frozen: nothing the agent does at runtime can loosen it.

## Run it with Docker

```bash
docker compose run --rm demo          # the side-by-side demo above
docker compose run --rm test          # typecheck + all tests
docker compose run --rm --build acceptance # offline coverage, mock attacks and targeted mutations
docker compose up mock-server         # hostile mock x402 API on http://localhost:4020
docker build --target test .          # CI-style: build fails if any test fails
docker compose run --rm live          # real Base Sepolia check (needs .env with a funded TESTNET key)
```

`live` starts a real x402 resource server (`@x402/express` + the public testnet facilitator), runs an agent with the guard and the real EVM scheme against it, and compares the agent's on-chain USDC balance with the guard's books. Put `AGENT_PRIVATE_KEY=0x...` (a throwaway testnet key, funded at https://faucet.circle.com) into `.env`; the file is git-ignored.

Without Docker: Node 22.13+, `npm ci && npm test && npm run demo`.

For release acceptance, see the [P8 real testnet procedure](docs/TESTNET-QUALIFICATION.md), [P10 candidate evidence gates](docs/RELEASE-QUALIFICATION.md), and the [mutation evidence and per-module gates](docs/MUTATION-LEDGER.md),
[exact-image container checks](docs/CONTAINER-SECURITY.md) and [isolated AWS KMS drills](docs/AWS-KMS.md).
A green offline test run is not a real-provider or mainnet qualification.

## Honest limits (v0.1)

Start with [Security Assurance Overview](docs/SECURITY-ASSURANCE.md) for evidence, trust boundaries, production integration and required reading.

The full lists: [docs/LIMITS.md](docs/LIMITS.md), [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/ERRORS.md](docs/ERRORS.md). Reporting a vulnerability: [SECURITY.md](SECURITY.md). Contributing: [CONTRIBUTING.md](CONTRIBUTING.md). Operator acceptance: [docs/OPERATIONS.md](docs/OPERATIONS.md); [financial invariants](docs/INVARIANTS.md) and [security test plan](docs/SECURITY-TEST-PLAN.md).

- **The guard alone runs in the agent's process.** It protects against bugs, loops, prompt injection and hostile servers, but not against an attacker who controls that process: they can read the key. Use the signer service above so the key is never in the agent. The signer itself must still be protected (private network, its own host or container, file permissions on `.signer.env`); someone who takes over the signer host has the key.
- **Not audited.** Treat as pre-1.0 security software. Review the code and its documented trust boundaries before relying on it. Issues and reviews welcome.
- **x402 v2, "exact" scheme.** Tested against a mock server speaking the real wire format, and live on Base Sepolia (public testnet facilitator, real USDC testnet transfers). Mainnet, Solana, the `upto` scheme and other facilitators are untested.
- **Budgets are in token units, not dollars.** There is no price oracle. Use stablecoins.
- **The durable store uses `node:sqlite`**, which Node still marks experimental. It lives in its own entry point (`@petrik0982/agent-spend-guard/sqlite`); importing the package root never loads it, and the default `MemoryStore` does not need it. Needs Node 22.13 or newer.
- **The audit log is tamper-evident, not tamper-proof.** The chain is an unkeyed SHA-256: it catches edits and deleted lines, but whoever can write the file can recompute every hash, and a truncated tail is invisible. In-process, that writer is the agent itself. Ship entries off the box with `onAuditEvent` if that matters to you. Use one log file per process.
- **The signer keeps the key in plain text in `.signer.env`.** The container itself is hardened (compiled code only, user `node`, read-only filesystem, no capabilities, memory and process limits), but a key in an env file is still a key on disk. Fine for a testnet throwaway key. A programmatic AWS KMS adapter exists; its real-provider acceptance remains pending, and the standalone CLI still uses its existing key sources.
- **Final-image security is a release gate.** The previous Node/Debian 12 image failed the owner-run Trivy scan. The new distroless Debian 13 runtime is passed the owner-reported P10 exact-candidate scan; every subsequent exact image must still be scanned and smoke-tested. On Linux the bind-mounted `signer-data/` must still be writable by UID/GID 1000. See [container security](docs/CONTAINER-SECURITY.md).
- **The guard loop check defaults to a 3-second window; explicitly longer windows require retaining the history.** A slow loop is caught by the rate limit and the daily budget, not by `DUPLICATE`.
- A signing outcome that is unknown stays charged across admission windows, until safely resolved. This deliberately favors economic safety over availability.

## License

MIT

### Specification testing and exploration

`npm run test:specification` compares generated histories and key-provider schedules against an independent contract,
not the production evaluator. It also searches for counterexamples to product-level assumptions, including clock, settlement,
wallet-wide limits, halt and provider outcomes. See [docs/SPECIFICATION-TESTING.md](docs/SPECIFICATION-TESTING.md) for
replay, evidence, limitations and owner acceptance decisions. A green suite is not a proof of real-funds readiness.

### Audit follow-up candidate

The optional signer walletPolicy adds an atomic aggregate admission limit across agents on the same ledger.
A durable halt epoch prevents old in-flight results from being revived by resume. An external provider error
is treated as unknown unless the trusted adapter proves no signature exists. The integration API also offers
an opt-in strict profile (production: true) requiring an external account, durable store, keyed audit, domain
pins, wallet lifetime caps and mTLS. This does not constitute approval for mainnet deployment.

A fresh candidate must pass [operator acceptance](docs/OPERATIONS.md), including the independent specification
campaign, targeted mutations and real Docker build. See [audit follow-up status](docs/AUDIT2-STATUS.md) for
measured evidence, remaining limitations and migration instructions. Keep policy, audit and SQLite backups together.

### Latest audit follow-up

See [status and acceptance evidence](docs/AUDIT3-STATUS.md), [SQLite scaling](docs/AUDIT3-SCALING.md), [AWS KMS](docs/AWS-KMS.md) and [offline recovery](docs/RECOVERY.md). Schema v6 is one-way; stop signers and back up before upgrading. Actual external acceptance and independent deployment audit are separate release gates.

## SpendGuard Cloud (optional)

Pair an agent with SpendGuard Cloud using the separate [`/cloud` client](docs/CLOUD.md). Enrollment credentials stay on the agent host; heartbeats report only version and runtime status. Cloud does not receive signer keys or payment data and does not replace local Guard/Signer enforcement.
