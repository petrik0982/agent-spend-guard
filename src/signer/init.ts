/**
 * One-time split of a single-process setup into signer + agent.
 *   npm run signer:init
 * Reads AGENT_PRIVATE_KEY from .env, moves it into .signer.env (read only by the signer container),
 * removes it from .env, and writes the signer config and the tokens each side needs. Prints no secrets.
 */
import { randomBytes } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { privateKeyToAccount } from "viem/accounts";
import { sha256Hex } from "./service.js";

const USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
const NETWORK = "eip155:84532";
const write = (f: string, s: string) => {
  writeFileSync(f, s, { mode: 0o600 });
  chmodSync(f, 0o600);
};
const token = () => randomBytes(32).toString("base64url");

if (existsSync(".signer.env")) {
  console.error(".signer.env already exists; nothing changed.");
  process.exit(1);
}
if (!existsSync(".env")) {
  console.error("no .env with AGENT_PRIVATE_KEY found");
  process.exit(1);
}
const env = readFileSync(".env", "utf8");
const m = /^AGENT_PRIVATE_KEY=(0x[0-9a-fA-F]{64})\s*$/m.exec(env);
if (!m) {
  console.error("AGENT_PRIVATE_KEY not found in .env");
  process.exit(1);
}
const key = m[1] as `0x${string}`;
const address = privateKeyToAccount(key).address;
// No default on purpose (audit item P2): a made-up recipient would end up in the signer's allow-list, and the
// first payment would either fail or, worse, go to an address nobody controls.
const receiver = /^RECEIVER_ADDRESS=(0x[0-9a-fA-F]{40})\s*$/m.exec(env)?.[1];
if (!receiver) {
  console.error("RECEIVER_ADDRESS=0x... (the address the agent may pay) is missing from .env; add it and run again. Nothing was changed.");
  process.exit(1);
}

const live = token(),
  sim = token(),
  admin = token();
mkdirSync("signer-data", { recursive: true });
const asset = (maxPerPayment: string, dailyBudget: string) => ({
  network: NETWORK,
  asset: USDC,
  symbol: "USDC",
  decimals: 6,
  maxPerPayment,
  dailyBudget,
});
const config = {
  listen: { host: "0.0.0.0", port: 4030 },
  dbPath: "/app/signer-data/signer.db",
  auditPath: "/app/signer-data/audit.jsonl",
  killSwitchFile: "/app/signer-data/STOP",
  adminTokenSha256: sha256Hex(admin),
  agents: {
    // The real agent: up to $1 per payment, $1 per day, only to the receiver.
    live: {
      tokenSha256: sha256Hex(live),
      policy: { assets: [asset("1000000", "1000000")], allowedPayTo: [receiver], maxPaymentsPerMinute: 30 },
    },
    // A stand-in for an attacker who has stolen an agent token: tiny budget, used by the live attack check.
    sim: {
      tokenSha256: sha256Hex(sim),
      policy: { assets: [asset("10000", "50000")], allowedPayTo: [receiver], maxPaymentsPerMinute: 100 },
    },
  },
};
write("signer-data/signer.config.json", JSON.stringify(config, null, 2) + "\n");
write(".signer.env", `# Read ONLY by the signer container. Testnet key.\nSIGNER_PRIVATE_KEY=${key}\n`);
write(
  ".agent.env",
  `# What the agent container gets: a URL and a token, never the key.\nSIGNER_URL=http://signer:4030\nSIGNER_TOKEN=${live}\nSIGNER_TOKEN_SIM=${sim}\n`,
);
write(".admin.env", `# Admin token for halt/resume/stats. Keep it off the agent.\nSIGNER_ADMIN_TOKEN=${admin}\n`);
write(".env", env.replace(/^AGENT_PRIVATE_KEY=.*$/m, "# AGENT_PRIVATE_KEY moved to .signer.env by `npm run signer:init`").trimEnd() + "\n");
console.log(
  `signer address: ${address}\nreceiver:       ${receiver}\nwrote: signer-data/signer.config.json, .signer.env, .agent.env, .admin.env (all 0600)\nkey removed from .env`,
);
