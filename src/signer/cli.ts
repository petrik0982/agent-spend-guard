#!/usr/bin/env node
/**
 *   tsx src/signer/cli.ts keygen --out data/signer.key       create a key file (0600), print only the address
 *   tsx src/signer/cli.ts token                               print a new random token and its sha256 for the config
 *   tsx src/signer/cli.ts serve --config signer.config.json   run the signer
 *       [--ephemeral]      development only: keep budgets in memory (they reset on restart)
 *       [--stdout-audit]   development only: audit trail on stdout instead of a file
 */
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { createSignerServer, type SignerTlsOptions } from "./server.js";
import { parseSignerConfig } from "./config.js";
import { SignerService, sha256Hex } from "./service.js";
import { SqliteStore } from "../store-sqlite.js";

const [cmd, ...rest] = process.argv.slice(2);
const arg = (name: string) => {
  const i = rest.indexOf(`--${name}`);
  return i >= 0 ? rest[i + 1] : undefined;
};

if (cmd === "keygen") {
  const out = arg("out") ?? "data/signer.key";
  if (existsSync(out)) {
    console.error(`refusing to overwrite ${out}`);
    process.exit(1);
  }
  mkdirSync(dirname(out), { recursive: true });
  const key = generatePrivateKey();
  writeFileSync(out, key + "\n", { mode: 0o600 });
  console.log(`key written to ${out} (mode 0600)\naddress: ${privateKeyToAccount(key).address}`);
} else if (cmd === "token") {
  const token = randomBytes(32).toString("base64url");
  console.log(`token (give to the agent, shown once): ${token}\ntokenSha256 (put in the signer config):  ${sha256Hex(token)}`);
} else if (cmd === "check-config") {
  const cfgPath = arg("config") ?? "signer.config.json";
  try {
    const cfg = parseSignerConfig(JSON.parse(readFileSync(cfgPath, "utf8")), {
      ephemeral: rest.includes("--ephemeral"),
      stdoutAudit: rest.includes("--stdout-audit"),
    });
    // Validate the actual library policy path without opening a DB, touching secrets, or signing.
    new SignerService({
      account: { address: `0x${"0".repeat(40)}`, signTypedData: () => Promise.reject(new Error("dry run cannot sign")) },
      agents: cfg.agents,
      adminTokenSha256: cfg.adminTokenSha256,
      ...(cfg.walletPolicy ? { walletPolicy: cfg.walletPolicy } : {}),
      ...(cfg.haltTokenSha256 ? { haltTokenSha256: cfg.haltTokenSha256 } : {}),
      ...(cfg.statsTokenSha256 ? { statsTokenSha256: cfg.statsTokenSha256 } : {}),
      keyProtection: "plaintext",
      acknowledgePlaintextKeyOnMainnet:
        cfg.acknowledgePlaintextKeyOnMainnet === true || rest.includes("--i-accept-plaintext-key-on-mainnet"),
    });
    console.log("configuration and policies valid (no key, database, TLS or network opened)");
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  }
} else if (cmd === "serve") {
  const cfgPath = arg("config") ?? "signer.config.json";
  let cfg: ReturnType<typeof parseSignerConfig>;
  try {
    cfg = parseSignerConfig(JSON.parse(readFileSync(cfgPath, "utf8")), {
      ephemeral: rest.includes("--ephemeral"),
      stdoutAudit: rest.includes("--stdout-audit"),
    });
  } catch (e) {
    console.error(`${cfgPath}: ${e instanceof Error ? e.message : String(e)}`);
    process.exit(1);
  }
  // Startup self-checks. They only warn: refusing to start would turn a hardening hint into an outage, and a
  // wrong guess here (rootless containers, odd mounts) must not block someone who knows their setup.
  if (typeof process.getuid === "function" && process.getuid() === 0) {
    console.warn('warning: the signer runs as root. Use the provided image (user "node") or another unprivileged account.');
  }
  if (cfg.keyFile && existsSync(cfg.keyFile) && process.platform !== "win32" && (statSync(cfg.keyFile).mode & 0o077) !== 0) {
    console.warn(`warning: ${cfg.keyFile} is readable by group or others; run chmod 600 on it.`);
  }
  const key = (process.env.SIGNER_PRIVATE_KEY ?? (cfg.keyFile ? readFileSync(cfg.keyFile, "utf8") : "")).trim();
  if (!/^0x[0-9a-fA-F]{64}$/.test(key)) {
    console.error("no valid private key: set SIGNER_PRIVATE_KEY or keyFile");
    process.exit(1);
  }
  const account = privateKeyToAccount(key as `0x${string}`);
  const opts: ConstructorParameters<typeof SignerService>[0] = {
    account,
    agents: cfg.agents,
    ...(cfg.walletPolicy ? { walletPolicy: cfg.walletPolicy } : {}),
    adminTokenSha256: cfg.adminTokenSha256,
    ...(cfg.haltTokenSha256 ? { haltTokenSha256: cfg.haltTokenSha256 } : {}),
    ...(cfg.statsTokenSha256 ? { statsTokenSha256: cfg.statsTokenSha256 } : {}),
    // The key comes from a file or the environment here, so it is plaintext by definition (see key-source.ts).
    keyProtection: "plaintext",
    acknowledgePlaintextKeyOnMainnet: cfg.acknowledgePlaintextKeyOnMainnet === true || rest.includes("--i-accept-plaintext-key-on-mainnet"),
  };
  if (cfg.dbPath) {
    mkdirSync(dirname(cfg.dbPath), { recursive: true });
    opts.store = new SqliteStore(cfg.dbPath);
  }
  if (cfg.auditPath) {
    mkdirSync(dirname(cfg.auditPath), { recursive: true });
    opts.auditPath = cfg.auditPath;
    if (cfg.auditMaxBytes !== undefined) opts.auditMaxBytes = cfg.auditMaxBytes;
  }
  if (cfg.auditKeyEnv) {
    const k = process.env[cfg.auditKeyEnv];
    if (!k || Buffer.byteLength(k) < 32) {
      console.error(`${cfgPath}: environment variable ${cfg.auditKeyEnv} (config.auditKeyEnv) must hold an audit key of at least 32 bytes`);
      process.exit(1);
    }
    opts.auditKey = k;
  } else {
    console.warn("warning: no auditKeyEnv: the audit chain is plain SHA-256, so whoever can write the file can rewrite it undetected.");
  }
  if (cfg.killSwitchFile) opts.killSwitchFile = cfg.killSwitchFile;
  if (!cfg.dbPath)
    console.warn("warning: --ephemeral: budgets, rate limits and nonces are kept in memory and reset on restart. Development only.");
  if (!cfg.auditPath) {
    console.warn("warning: --stdout-audit: the audit trail is written to stdout only; capture it somewhere durable.");
    opts.onAuditEvent = (entry) => console.log(JSON.stringify(entry));
  }
  let svc: SignerService;
  try {
    svc = new SignerService(opts);
  } catch (e) {
    console.error(`${cfgPath}: ${e instanceof Error ? e.message : String(e)}`);
    process.exit(1);
  }
  let tls: SignerTlsOptions | undefined;
  if (cfg.tls) {
    try {
      if (process.platform !== "win32" && (statSync(cfg.tls.keyFile).mode & 0o077) !== 0)
        console.warn(`warning: ${cfg.tls.keyFile} is readable by group or others; run chmod 600 on it.`);
      tls = {
        cert: readFileSync(cfg.tls.certFile),
        key: readFileSync(cfg.tls.keyFile),
        ...(cfg.tls.clientCaFile ? { clientCa: readFileSync(cfg.tls.clientCaFile) } : {}),
        ...(cfg.tls.clientPins ? { clientPins: cfg.tls.clientPins } : {}),
        ...(cfg.tls.clientCrlFile ? { clientCrl: readFileSync(cfg.tls.clientCrlFile) } : {}),
      };
    } catch (e) {
      console.error(`${cfgPath}: cannot read the TLS files: ${e instanceof Error ? e.message : String(e)}`);
      process.exit(1);
    }
  } else if (!["127.0.0.1", "::1", "localhost"].includes(cfg.listen.host)) {
    console.warn(
      `warning: listening on ${cfg.listen.host} without TLS: bearer tokens travel in clear text. Keep it on a private network or set config.tls.`,
    );
  }
  const srv = createSignerServer(svc, { host: cfg.listen.host, port: cfg.listen.port, ...(tls ? { tls } : {}) });
  const { url } = await srv.listen();
  console.log(`signer ${svc.address} listening on ${url}; agents: ${Object.keys(cfg.agents).join(", ")}`);
  for (const sig of ["SIGINT", "SIGTERM"] as const) process.on(sig, () => void srv.close().then(() => process.exit(0)));
} else {
  console.error("usage: keygen [--out FILE] | token | serve [--config FILE]");
  process.exit(2);
}
