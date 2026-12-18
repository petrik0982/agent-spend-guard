/**
 * Keyed audit chain (audit item P9, second half).
 *
 * Hypothesis: a plain SHA-256 chain cannot tell an honest log from one that someone rewrote from the first line,
 * because the rewriter can recompute every hash. An HMAC chain can, as long as the key is not in the file.
 *
 * Each test builds the attacker's forgery with the same public code an attacker would have (the AuditLog class
 * itself), so the "plain chain accepts the forgery" test is a measurement, not an assumption.
 */
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { spawn, spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import { generatePrivateKey } from "viem/accounts";
import { AuditLog } from "../src/index.js";
import { sha256Hex } from "../src/signer/index.js";
import { PAY_TO } from "../examples/mock-x402-server.js";
import { policy } from "./helpers.js";

const dirs: string[] = [];
afterEach(() => dirs.splice(0).forEach((d) => rmSync(d, { recursive: true, force: true })));
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), "auditkey-"));
  dirs.push(d);
  return d;
};
const KEY = "k".repeat(16) + "K".repeat(16) + "0123";
const OTHER = "z".repeat(40);
const T0 = Date.UTC(2026, 0, 1);
const fixedNow = () => T0;

/** What really happened: a 5 USDC payment to the receiver. */
function honest(path: string, key?: string) {
  const log = new AuditLog({ path, now: fixedNow, ...(key ? { key } : {}) });
  log.append("payment_signed", { to: PAY_TO, amount: "5000000" });
  log.append("payment_settled", { tx: "0xabc" });
  log.append("payment_signed", { to: PAY_TO, amount: "5000000" });
  return log;
}
/** What an attacker with write access to the file but without the key can produce: same story, smaller amount, rebuilt chain. */
function forgeWithoutKey(path: string, forgedKey?: string) {
  const log = new AuditLog({ path, now: fixedNow, ...(forgedKey ? { key: forgedKey } : {}) });
  log.append("payment_signed", { to: PAY_TO, amount: "10" });
  log.append("payment_settled", { tx: "0xabc" });
  log.append("payment_signed", { to: PAY_TO, amount: "10" });
}

describe("the plain chain, measured", () => {
  it("accepts a log that was rewritten from the first line (this is the weakness the key exists for)", () => {
    const d = tmp();
    honest(join(d, "real.jsonl"));
    forgeWithoutKey(join(d, "forged.jsonl"));
    expect(AuditLog.verifyFile(join(d, "forged.jsonl"))).toEqual({ ok: true });
  });
});

describe("the keyed chain", () => {
  it("verifies with the key, and only with the key", () => {
    const d = tmp();
    const p = join(d, "a.jsonl");
    honest(p, KEY);
    expect(AuditLog.verifyFile(p, { key: KEY })).toEqual({ ok: true });
    expect(AuditLog.verifyFile(p).ok).toBe(false);
    expect(AuditLog.verifyFile(p, { key: OTHER }).ok).toBe(false);
  });

  it("rejects the forgery that the plain chain accepted", () => {
    const d = tmp();
    forgeWithoutKey(join(d, "plain-forgery.jsonl"));
    forgeWithoutKey(join(d, "guessed-key-forgery.jsonl"), OTHER);
    expect(AuditLog.verifyFile(join(d, "plain-forgery.jsonl"), { key: KEY }).ok).toBe(false);
    expect(AuditLog.verifyFile(join(d, "guessed-key-forgery.jsonl"), { key: KEY }).ok).toBe(false);
  });

  it("never writes the key into the file", () => {
    const d = tmp();
    const p = join(d, "a.jsonl");
    honest(p, KEY);
    expect(readFileSync(p, "utf8")).not.toContain(KEY);
  });

  it("can be reopened and extended with the key, and refuses to open without it", () => {
    const d = tmp();
    const p = join(d, "a.jsonl");
    honest(p, KEY);
    const again = new AuditLog({ path: p, key: KEY, now: fixedNow });
    again.append("halted", { reason: "test" });
    expect(AuditLog.verifyFile(p, { key: KEY })).toEqual({ ok: true });
    expect(() => new AuditLog({ path: p })).toThrow(/audit key/);
    expect(() => new AuditLog({ path: p, key: OTHER })).toThrow(/different key/);
  });

  it("refuses a key that is too short to mean anything", () => {
    expect(() => new AuditLog({ key: "short" })).toThrow(/at least 32 bytes/);
    expect(() => AuditLog.verifyEntries([], { key: "short" })).toThrow(/at least 32 bytes/);
  });

  it("detects any single-byte change anywhere in the file (300 seeded mutations)", () => {
    const d = tmp();
    const p = join(d, "a.jsonl");
    honest(p, KEY);
    const original = readFileSync(p);
    let seed = 20261218; // small deterministic generator so a failure can be replayed
    const rnd = () => (seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0) / 2 ** 32;
    let undetected = 0;
    for (let i = 0; i < 300; i++) {
      const b = Buffer.from(original);
      const at = Math.floor(rnd() * b.length);
      const old = b[at] as number;
      b[at] = old === 0x41 ? 0x42 : 0x41; // flip to a different printable byte
      if (b[at] === old) continue;
      const q = join(d, `m${i}.jsonl`);
      writeFileSync(q, b);
      if (AuditLog.verifyFile(q, { key: KEY }).ok) undetected++;
    }
    expect(undetected).toBe(0);
  });
});

describe("a cut-off tail", () => {
  it("is invisible to the chain alone and visible against a remembered head", () => {
    const d = tmp();
    const p = join(d, "a.jsonl");
    const log = honest(p, KEY);
    const head = log.head; // what the operator wrote down somewhere else
    log.append("payment_signed", { to: PAY_TO, amount: "7000000" });
    const lines = readFileSync(p, "utf8").split("\n").filter(Boolean);
    writeFileSync(p, lines.slice(0, 3).join("\n") + "\n"); // drop the newest entry

    expect(AuditLog.verifyFile(p, { key: KEY })).toEqual({ ok: true }); // the chain cannot know
    expect(AuditLog.verifyFile(p, { key: KEY, head: log.head }).ok).toBe(false); // the remembered position can
    expect(AuditLog.verifyFile(p, { key: KEY, head })).toEqual({ ok: true }); // the older position still holds
    const bad = AuditLog.verifyFile(p, { key: KEY, head: log.head });
    expect(bad).toMatchObject({ ok: false, reason: expect.stringMatching(/tail/) });
  });
});

describe("signer CLI", () => {
  const cli = (cfg: Record<string, unknown>) => {
    const d = tmp();
    const file = join(d, "signer.config.json");
    writeFileSync(
      file,
      JSON.stringify({
        listen: { host: "127.0.0.1", port: 0 },
        adminTokenSha256: sha256Hex("admin-token-" + "x".repeat(24)),
        agents: { a: { tokenSha256: sha256Hex("t".repeat(30)), policy: { assets: policy().assets, allowedPayTo: [PAY_TO] } } },
        dbPath: join(d, "s.db"),
        auditPath: join(d, "audit.jsonl"),
        ...cfg,
      }),
    );
    return {
      d,
      audit: join(d, "audit.jsonl"),
      args: ["--import", "tsx", join(process.cwd(), "src/signer/cli.ts"), "serve", "--config", file],
    };
  };
  const env = (extra: Record<string, string> = {}) => ({
    ...process.env,
    SIGNER_PRIVATE_KEY: generatePrivateKey(),
    NODE_NO_WARNINGS: "1",
    ...extra,
  });

  it("exits 1 when the variable named by auditKeyEnv is missing or too short", () => {
    const c = cli({ auditKeyEnv: "MY_AUDIT_KEY" });
    const missing = spawnSync(process.execPath, c.args, { env: env(), encoding: "utf8", timeout: 20_000 });
    expect(missing.status).toBe(1);
    expect(missing.stderr).toMatch(/MY_AUDIT_KEY/);
    const short = spawnSync(process.execPath, c.args, { env: env({ MY_AUDIT_KEY: "tooshort" }), encoding: "utf8", timeout: 20_000 });
    expect(short.status).toBe(1);
  });

  it("starts with the key, writes an HMAC chain, and the plain chain no longer verifies it", async () => {
    const key = randomBytes(32).toString("base64url");
    const c = cli({ auditKeyEnv: "MY_AUDIT_KEY" });
    const child = spawn(process.execPath, c.args, { env: env({ MY_AUDIT_KEY: key }), stdio: ["ignore", "pipe", "pipe"] });
    let out = "";
    child.stdout.on("data", (b) => (out += b));
    await new Promise<void>((res, rej) => {
      const t = setTimeout(() => rej(new Error("did not start: " + out)), 15_000);
      const poll = setInterval(() => {
        if (/listening on/.test(out)) {
          clearInterval(poll);
          clearTimeout(t);
          res();
        }
      }, 50);
    });
    child.kill("SIGTERM");
    expect(AuditLog.verifyFile(c.audit, { key })).toEqual({ ok: true });
    expect(AuditLog.verifyFile(c.audit).ok).toBe(false);
  });
});
