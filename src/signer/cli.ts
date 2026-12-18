#!/usr/bin/env node
/**
 *   tsx src/signer/cli.ts keygen --out data/signer.key       create a key file (0600), print only the address
 *   tsx src/signer/cli.ts token                               print a new random token and its sha256 for the config
 *   tsx src/signer/cli.ts serve --config signer.config.json   run the signer
 */
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { createSignerServer } from "./server.js";
import { SignerService, sha256Hex, type SignerAgent } from "./service.js";
import { SqliteStore } from "../store.js";

const [cmd, ...rest] = process.argv.slice(2);
const arg = (name: string) => { const i = rest.indexOf(`--${name}`); return i >= 0 ? rest[i + 1] : undefined; };

if (cmd === "keygen") {
  const out = arg("out") ?? "data/signer.key";
  if (existsSync(out)) { console.error(`refusing to overwrite ${out}`); process.exit(1); }
  mkdirSync(dirname(out), { recursive: true });
  const key = generatePrivateKey();
  writeFileSync(out, key + "\n", { mode: 0o600 });
  console.log(`key written to ${out} (mode 0600)\naddress: ${privateKeyToAccount(key).address}`);
} else if (cmd === "token") {
  const token = randomBytes(32).toString("base64url");
  console.log(`token (give to the agent, shown once): ${token}\ntokenSha256 (put in the signer config):  ${sha256Hex(token)}`);
} else if (cmd === "serve") {
  const cfgPath = arg("config") ?? "signer.config.json";
  const cfg = JSON.parse(readFileSync(cfgPath, "utf8")) as {
    listen?: { host?: string; port?: number }; keyFile?: string; dbPath?: string; auditPath?: string; killSwitchFile?: string;
    adminTokenSha256: string; agents: Record<string, SignerAgent>;
  };
  // Startup self-checks. They only warn: refusing to start would turn a hardening hint into an outage, and a
  // wrong guess here (rootless containers, odd mounts) must not block someone who knows their setup.
  if (typeof process.getuid === "function" && process.getuid() === 0) {
    console.warn("warning: the signer runs as root. Use the provided image (user \"node\") or another unprivileged account.");
  }
  if (cfg.keyFile && existsSync(cfg.keyFile) && process.platform !== "win32" && (statSync(cfg.keyFile).mode & 0o077) !== 0) {
    console.warn(`warning: ${cfg.keyFile} is readable by group or others; run chmod 600 on it.`);
  }
  const key = (process.env.SIGNER_PRIVATE_KEY ?? (cfg.keyFile ? readFileSync(cfg.keyFile, "utf8") : "")).trim();
  if (!/^0x[0-9a-fA-F]{64}$/.test(key)) { console.error("no valid private key: set SIGNER_PRIVATE_KEY or keyFile"); process.exit(1); }
  const account = privateKeyToAccount(key as `0x${string}`);
  const opts: ConstructorParameters<typeof SignerService>[0] = { account, agents: cfg.agents, adminTokenSha256: cfg.adminTokenSha256 };
  if (cfg.dbPath) { mkdirSync(dirname(cfg.dbPath), { recursive: true }); opts.store = new SqliteStore(cfg.dbPath); }
  if (cfg.auditPath) { mkdirSync(dirname(cfg.auditPath), { recursive: true }); opts.auditPath = cfg.auditPath; }
  if (cfg.killSwitchFile) opts.killSwitchFile = cfg.killSwitchFile;
  const svc = new SignerService(opts);
  const srv = createSignerServer(svc, { host: cfg.listen?.host ?? "127.0.0.1", port: cfg.listen?.port ?? 4030 });
  const { url } = await srv.listen();
  console.log(`signer ${svc.address} listening on ${url}; agents: ${Object.keys(cfg.agents).join(", ")}`);
  for (const sig of ["SIGINT", "SIGTERM"] as const) process.on(sig, () => void srv.close().then(() => process.exit(0)));
} else {
  console.error("usage: keygen [--out FILE] | token | serve [--config FILE]");
  process.exit(2);
}
