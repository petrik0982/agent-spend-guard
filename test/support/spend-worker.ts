/**
 * Child process used by multiprocess.test.ts. It opens the shared SQLite file with its own SignerService, waits
 * until a common start time so that all workers hit the database in the same instant, then asks for signatures as
 * fast as it can and reports how many were granted, how many were refused and how many ended in an exception.
 *
 * argv: dbPath, attempts, startAtMs. env: WORKER_KEY (a throwaway test key).
 */
import { transferAuthorizationFields } from "./typed-data.js";
import { randomBytes } from "node:crypto";
import { privateKeyToAccount } from "viem/accounts";
import { SignerDenied } from "../../src/signer/typed-data.js";
import { SignerService, sha256Hex } from "../../src/signer/service.js";
import { SqliteStore } from "../../src/store-sqlite.js";
import { BASE_SEPOLIA, PAY_TO, USDC_BASE_SEPOLIA } from "../../examples/mock-x402-server.js";

const [dbPath, attemptsArg, startAtArg] = process.argv.slice(2) as [string, string, string];
const account = privateKeyToAccount(process.env.WORKER_KEY as `0x${string}`);
const agentId = process.env.WORKER_AGENT ?? "a";
const asset = {
  network: BASE_SEPOLIA,
  asset: USDC_BASE_SEPOLIA,
  symbol: "USDC",
  decimals: 6,
  maxPerPayment: "1000000",
  dailyBudget: "5000000",
};
const lifetime = process.env.WORKER_WALLET_LIFETIME;
const svc = new SignerService({
  account,
  adminTokenSha256: sha256Hex("admin-token-" + "x".repeat(24)),
  store: new SqliteStore(dbPath),
  agents: {
    [agentId]: {
      tokenSha256: sha256Hex("t".repeat(30)),
      policy: {
        assets: [asset],
        allowedPayTo: [PAY_TO],
        maxPaymentsPerMinute: 10_000,
      },
    },
  },
  ...(lifetime
    ? { walletPolicy: { assets: [{ ...asset, dailyBudget: "100000000", totalBudget: lifetime }], maxPaymentsPerMinute: 10000 } }
    : {}),
});

const typedData = () => {
  const s = Math.floor(Date.now() / 1000);
  return {
    domain: { name: "USDC", version: "2", chainId: 84532, verifyingContract: USDC_BASE_SEPOLIA },
    types: {
      TransferWithAuthorization: transferAuthorizationFields(),
    },
    primaryType: "TransferWithAuthorization",
    message: {
      from: account.address,
      to: PAY_TO,
      value: "1000000",
      validAfter: String(s - 600),
      validBefore: String(s + 60),
      nonce: "0x" + randomBytes(32).toString("hex"),
    },
  };
};

// Busy-wait on purpose: a timer would add scheduling jitter of a few milliseconds, which is exactly the window we want to hit.
while (Date.now() < Number(startAtArg)) {
  /* spin */
}

let granted = 0,
  refused = 0,
  errors = 0;
const errorSamples: string[] = [];
for (let i = 0; i < Number(attemptsArg); i++) {
  try {
    await svc.signTypedData(agentId, typedData());
    granted++;
  } catch (e) {
    if (e instanceof SignerDenied) refused++;
    else {
      errors++;
      if (errorSamples.length < 3) errorSamples.push(String(e));
    }
  }
}
console.log(JSON.stringify({ granted, refused, errors, errorSamples }));
