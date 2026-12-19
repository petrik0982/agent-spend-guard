import { parseClientPins } from "./server.js";
import { assertKnownKeys } from "../policy.js";
import type { SignerAgent, SignerPolicy } from "./service.js";

/** The shape of signer.config.json after validation. */
export interface SignerConfig {
  listen: { host: string; port: number };
  keyFile?: string;
  dbPath?: string;
  auditPath?: string;
  /** Name of the environment variable that holds the audit HMAC key (the key itself never goes into this file). */
  auditKeyEnv?: string;
  /** Start a new audit file at this size in bytes (at least 4096). Default: one file. */
  auditMaxBytes?: number;
  killSwitchFile?: string;
  /** Serve HTTPS. Paths to PEM files; `clientCaFile` additionally demands a client certificate signed by that CA (mutual TLS). */
  tls?: { certFile: string; keyFile: string; clientCaFile?: string; clientPins?: Record<string, string[]>; clientCrlFile?: string };
  /** Accept a plaintext key on a main network. See key-source.ts. */
  acknowledgePlaintextKeyOnMainnet?: boolean;
  adminTokenSha256: string | string[];
  haltTokenSha256?: string | string[];
  statsTokenSha256?: string | string[];
  agents: Record<string, SignerAgent>;
  walletPolicy?: SignerPolicy;
}

export interface ServeFlags {
  /** Allow in-memory budgets (lost on restart). For development only. */
  ephemeral: boolean;
  /** Allow an audit trail that exists only on stdout instead of a file. */
  stdoutAudit: boolean;
}

const TOP_KEYS = [
  "listen",
  "keyFile",
  "dbPath",
  "auditPath",
  "auditKeyEnv",
  "auditMaxBytes",
  "killSwitchFile",
  "tls",
  "acknowledgePlaintextKeyOnMainnet",
  "adminTokenSha256",
  "haltTokenSha256",
  "statsTokenSha256",
  "agents",
  "walletPolicy",
] as const;
const LISTEN_KEYS = ["host", "port"] as const;
const TLS_KEYS = ["certFile", "keyFile", "clientCaFile", "clientPins", "clientCrlFile"] as const;

/**
 * Turn the parsed JSON file into a typed config, or throw one readable error. Audit items P3 and P4.
 *
 * Why this exists: the CLI used to cast `JSON.parse(...)` straight to the config type, so a misspelled key
 * ("dbpath") or a missing one silently produced a weaker signer. Here nothing is assumed: unknown keys are errors,
 * types are checked, and the two settings that make the signer's state durable are required unless the operator
 * asks for the weak mode by name on the command line.
 */
export function parseSignerConfig(raw: unknown, flags: ServeFlags): SignerConfig {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) throw new Error("config must be a JSON object");
  const c = raw as Record<string, unknown>;
  assertKnownKeys(c, TOP_KEYS, "config");

  const str = (k: string): string | undefined => {
    const v = c[k];
    if (v === undefined) return undefined;
    if (typeof v !== "string" || v === "") throw new Error(`config.${k} must be a non-empty string`);
    return v;
  };
  const tokenField = (k: string, required: boolean): string | string[] | undefined => {
    const v = c[k];
    if (v === undefined) {
      if (required) throw new Error(`config.${k} is required (sha256 hex of the token, or a list of up to 4 for rotation)`);
      return undefined;
    }
    if (typeof v === "string" || (Array.isArray(v) && v.length > 0 && v.every((x) => typeof x === "string"))) return v;
    throw new Error(`config.${k} must be a sha256 hex string or a non-empty list of them`);
  };
  const adminTokenSha256 = tokenField("adminTokenSha256", true) as string | string[];
  const haltTokenSha256 = tokenField("haltTokenSha256", false);
  const statsTokenSha256 = tokenField("statsTokenSha256", false);
  if (typeof c.agents !== "object" || c.agents === null || Array.isArray(c.agents) || Object.keys(c.agents).length === 0) {
    throw new Error("config.agents must list at least one agent");
  }

  let host = "127.0.0.1",
    port = 4030;
  if (c.listen !== undefined) {
    if (typeof c.listen !== "object" || c.listen === null || Array.isArray(c.listen)) throw new Error("config.listen must be an object");
    const l = c.listen as Record<string, unknown>;
    assertKnownKeys(l, LISTEN_KEYS, "config.listen");
    if (l.host !== undefined) {
      if (typeof l.host !== "string" || l.host === "") throw new Error("config.listen.host must be a string");
      host = l.host;
    }
    if (l.port !== undefined) {
      if (typeof l.port !== "number" || !Number.isInteger(l.port) || l.port < 0 || l.port > 65535)
        throw new Error("config.listen.port must be an integer from 0 to 65535");
      port = l.port;
    }
  }

  const dbPath = str("dbPath"),
    auditPath = str("auditPath");
  if (!dbPath && !flags.ephemeral) {
    throw new Error(
      "config.dbPath is required: without it budgets, rate limits and nonces live in memory and reset on every restart. For development only, start with --ephemeral",
    );
  }
  if (!auditPath && !flags.stdoutAudit) {
    throw new Error(
      "config.auditPath is required: a signer that holds a key must keep its audit trail. For development only, start with --stdout-audit",
    );
  }

  const auditKeyEnv = str("auditKeyEnv");
  if (auditKeyEnv !== undefined && !/^[A-Za-z_][A-Za-z0-9_]*$/.test(auditKeyEnv))
    throw new Error("config.auditKeyEnv must be the NAME of an environment variable (letters, digits, underscore), not the key itself");

  let tls: SignerConfig["tls"];
  if (c.tls !== undefined) {
    if (typeof c.tls !== "object" || c.tls === null || Array.isArray(c.tls)) throw new Error("config.tls must be an object");
    const t = c.tls as Record<string, unknown>;
    assertKnownKeys(t, TLS_KEYS, "config.tls");
    for (const k of ["certFile", "keyFile"] as const) {
      if (typeof t[k] !== "string" || t[k] === "") throw new Error(`config.tls.${k} is required and must be a path`);
    }
    if (t.clientCaFile !== undefined && (typeof t.clientCaFile !== "string" || t.clientCaFile === ""))
      throw new Error("config.tls.clientCaFile must be a path");
    if (t.clientCrlFile !== undefined && (typeof t.clientCrlFile !== "string" || t.clientCrlFile === ""))
      throw new Error("config.tls.clientCrlFile must be a path");
    if ((t.clientPins !== undefined || t.clientCrlFile !== undefined) && !t.clientCaFile)
      throw new Error("config.tls client pins and CRL require clientCaFile");
    tls = {
      ...(t.clientPins !== undefined ? { clientPins: parseClientPins(t.clientPins) } : {}),
      ...(t.clientCrlFile ? { clientCrlFile: t.clientCrlFile } : {}),
      certFile: t.certFile as string,
      keyFile: t.keyFile as string,
      ...(t.clientCaFile ? { clientCaFile: t.clientCaFile } : {}),
    };
  }
  if (c.acknowledgePlaintextKeyOnMainnet !== undefined && typeof c.acknowledgePlaintextKeyOnMainnet !== "boolean")
    throw new Error("config.acknowledgePlaintextKeyOnMainnet must be true or false");

  const out: SignerConfig = { listen: { host, port }, adminTokenSha256, agents: c.agents as Record<string, SignerAgent> };
  if (c.walletPolicy !== undefined) {
    if (!c.walletPolicy || typeof c.walletPolicy !== "object" || Array.isArray(c.walletPolicy))
      throw new Error("config.walletPolicy must be an object");
    out.walletPolicy = c.walletPolicy as SignerPolicy;
  }
  if (haltTokenSha256 !== undefined) out.haltTokenSha256 = haltTokenSha256;
  if (statsTokenSha256 !== undefined) out.statsTokenSha256 = statsTokenSha256;
  const keyFile = str("keyFile"),
    killSwitchFile = str("killSwitchFile");
  if (keyFile) out.keyFile = keyFile;
  if (dbPath) out.dbPath = dbPath;
  if (auditPath) out.auditPath = auditPath;
  if (auditKeyEnv) out.auditKeyEnv = auditKeyEnv;
  if (c.auditMaxBytes !== undefined) {
    if (typeof c.auditMaxBytes !== "number" || !Number.isInteger(c.auditMaxBytes) || c.auditMaxBytes < 4096)
      throw new Error("config.auditMaxBytes must be an integer of at least 4096");
    out.auditMaxBytes = c.auditMaxBytes;
  }
  if (killSwitchFile) out.killSwitchFile = killSwitchFile;
  if (tls) out.tls = tls;
  if (c.acknowledgePlaintextKeyOnMainnet === true) out.acknowledgePlaintextKeyOnMainnet = true;
  return out;
}
