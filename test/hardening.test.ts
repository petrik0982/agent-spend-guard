/**
 * Regression tests for the findings of the independent audit of 2026-12-18 (items P1 to P5).
 *
 * Method: every test here was written first and was red against commit cc78217; the fix that turned it green is
 * referenced by the item number in the test name. A test that never failed proves nothing about the fix, so if
 * you change one of these, check that it still fails on the pre-fix behaviour.
 */
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { evaluate, resolvePolicy, usdc } from "../src/index.js";
import { sha256Hex, SignerService } from "../src/signer/index.js";
import type { PaymentInput } from "../src/index.js";
import type { SignerAgent } from "../src/signer/index.js";
import { BASE_SEPOLIA, PAY_TO, USDC_BASE_SEPOLIA } from "../examples/mock-x402-server.js";
import { policy } from "./helpers.js";

const NOW = 1_800_000_000_000;
const input = (url: string, o: Partial<PaymentInput> = {}): PaymentInput => ({
  url,
  requestUrl: url,
  requestHost: new URL(url).hostname,
  network: BASE_SEPOLIA,
  asset: USDC_BASE_SEPOLIA,
  amount: usdc("0.10"),
  payTo: PAY_TO,
  scheme: "exact",
  maxTimeoutSeconds: 60,
  ...o,
});
const verdict = (pol: ReturnType<typeof policy>, url: string) => {
  const d = evaluate(resolvePolicy(pol), input(url), { records: [], now: NOW });
  return d.action === "deny" ? d.code : d.action;
};

const dirs: string[] = [];
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), "hard-"));
  dirs.push(d);
  return d;
};
afterEach(() => {
  dirs.splice(0).forEach((d) => rmSync(d, { recursive: true, force: true }));
});

// ---------------------------------------------------------------------------------------------------------------
// P1. A fully qualified domain name ends in a dot ("evil.com."). DNS, browsers and fetch treat it as the same host
// as "evil.com", but the WHATWG URL parser keeps the dot in `hostname`. A block list that compares raw strings is
// therefore bypassed with one extra character. Hypothesis: after normalisation every spelling of a host is
// treated as the host itself, in the block list, the allow list, the localhost exemption and the host-mismatch check.
// ---------------------------------------------------------------------------------------------------------------
describe("P1: trailing dots and bracketed hosts are normalised", () => {
  it.each(["https://evil.com./x", "https://evil.com../x", "https://EVIL.COM./x", "https://evil.com.:443/x"])(
    "blocks %s when evil.com is blocked",
    (url) => {
      expect(verdict(policy({ blockedHosts: ["evil.com"] }), url)).toBe("HOST_BLOCKED");
    },
  );
  it("a dotted pattern in the config means the same host as the plain one", () => {
    expect(verdict(policy({ blockedHosts: ["evil.com."] }), "https://evil.com/x")).toBe("HOST_BLOCKED");
    expect(verdict(policy({ allowedHosts: ["api.good.com."] }), "https://api.good.com/x")).toBe("allow");
  });
  it("allow-list: the same host with a trailing dot is allowed, a different host is not", () => {
    const p = policy({ allowedHosts: ["api.good.com"] });
    expect(verdict(p, "https://api.good.com./x")).toBe("allow");
    expect(verdict(p, "https://good.com./x")).toBe("HOST_NOT_ALLOWED");
  });
  it("wildcard patterns cope with the trailing dot too, and still do not match the apex", () => {
    const p = policy({ blockedHosts: ["*.evil.com"] });
    expect(verdict(p, "https://a.evil.com./x")).toBe("HOST_BLOCKED");
    expect(verdict(p, "https://evil.com./x")).toBe("allow"); // by design: "*." covers subdomains only
  });
  it("blocking only the apex does not block subdomains (documented semantics, pinned here)", () => {
    expect(verdict(policy({ blockedHosts: ["evil.com"] }), "https://sub.evil.com./x")).toBe("allow");
  });
  it("the plain-http localhost exemption also covers 'localhost.'", () => {
    const p = policy({ allowInsecureLocalhost: true, requireHttps: true });
    expect(verdict(p, "http://localhost./x")).toBe("allow");
    expect(verdict(p, "http://127.0.0.1/x")).toBe("allow");
    expect(verdict(p, "http://[::1]/x")).toBe("allow");
    expect(verdict(p, "http://evil.com./x")).toBe("INSECURE_URL");
  });
  it("host-mismatch check ignores a trailing dot on one side only", () => {
    const pol = resolvePolicy(policy());
    const i = input("https://api.example.com/x", { url: "https://api.example.com./x" });
    expect(evaluate(pol, i, { records: [], now: NOW })).toEqual({ action: "allow" });
    const other = input("https://api.example.com/x", { url: "https://other.example.com./x" });
    const d = evaluate(pol, other, { records: [], now: NOW });
    expect(d.action === "deny" && d.code).toBe("RESOURCE_HOST_MISMATCH");
  });
});

// Property check for P1 without a new dependency: a small seeded generator spells the same host many different ways.
// Invariant: however a host is spelled (case, 0 to 3 trailing dots, explicit default port), a rule for its plain
// form decides the same way, and a rule for a different host never does.
describe("P1: every spelling of a host gets the same verdict (seeded, 300 cases)", () => {
  let seed = 20261218;
  const rnd = (n: number) => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed % n;
  };
  const label = () => Array.from({ length: 3 + rnd(8) }, () => "abcdefghijklmnopqrstuvwxyz0123456789"[rnd(36)]).join("");
  it("agrees with the plain spelling", () => {
    for (let i = 0; i < 300; i++) {
      const host = `${label()}.${label()}.com`;
      const other = `${label()}.org`;
      const spelled = (rnd(2) ? host.toUpperCase() : host) + ".".repeat(rnd(4)) + (rnd(2) ? ":443" : "");
      const url = `https://${spelled}/p`;
      expect(verdict(policy({ blockedHosts: [host] }), url), url).toBe("HOST_BLOCKED");
      expect(verdict(policy({ allowedHosts: [host] }), url), url).toBe("allow");
      expect(verdict(policy({ blockedHosts: [other] }), url), url).toBe("allow");
      expect(verdict(policy({ allowedHosts: [other] }), url), url).toBe("HOST_NOT_ALLOWED");
    }
  });
});

// ---------------------------------------------------------------------------------------------------------------
// P2. A signer exists for the case where the agent is already compromised. If the policy has no payee list, the
// only remaining limit is the budget, and the attacker picks the recipient. Hypothesis: the signer refuses to start
// without a non-empty allowedPayTo unless the operator says allowAnyPayee: true, and that choice leaves a trace.
// ---------------------------------------------------------------------------------------------------------------
describe("P2: the signer requires a payee allow-list", () => {
  const account = privateKeyToAccount(generatePrivateKey());
  const admin = sha256Hex("admin-token-" + "x".repeat(24));
  // A signer policy is the guard policy minus the URL rules it cannot enforce (it never sees URLs).
  const mk = (over: Record<string, unknown>, extra: Partial<SignerAgent> = {}) =>
    new SignerService({
      account,
      adminTokenSha256: admin,
      agents: { a: { tokenSha256: sha256Hex("t".repeat(30)), policy: { assets: policy().assets, ...over }, ...extra } },
    });
  it("refuses an agent without allowedPayTo", () => {
    expect(() => mk({})).toThrow(/allowedPayTo/);
  });
  it("refuses an empty allowedPayTo", () => {
    expect(() => mk({ allowedPayTo: [] })).toThrow(/allowedPayTo/);
  });
  it("accepts a non-empty list", () => {
    expect(() => mk({ allowedPayTo: [PAY_TO] })).not.toThrow();
  });
  it("allowAnyPayee: true works but is written to the audit log", () => {
    const warn: string[] = [];
    const orig = console.warn;
    console.warn = (m: unknown) => void warn.push(String(m));
    try {
      const svc = mk({}, { allowAnyPayee: true });
      const started = svc.audit.entries.find((e) => e.event === "signer_started");
      expect(started?.data.anyPayee).toEqual(["a"]);
      expect(warn.join("\n")).toMatch(/any recipient/i);
    } finally {
      console.warn = orig;
    }
  });
  it("allowAnyPayee must be a real boolean, not the string 'false'", () => {
    expect(() => mk({}, { allowAnyPayee: "false" as unknown as boolean })).toThrow(/allowAnyPayee/);
  });
  it("signer:init does not invent a receiver (it used to fall back to the burn address)", () => {
    const d = tmp();
    writeFileSync(join(d, ".env"), `AGENT_PRIVATE_KEY=0x${randomBytes(32).toString("hex")}\n`);
    // init.ts reads ./.env, so it must run inside the temp dir; tsx is therefore addressed by absolute URL.
    const tsx = import.meta.resolve("tsx");
    const r = spawnSync(process.execPath, ["--import", tsx, join(process.cwd(), "src/signer/init.ts")], { cwd: d, encoding: "utf8" });
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/RECEIVER_ADDRESS/);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// P3. A signer that quietly keeps its budgets in memory forgets them on every restart, and a restart is something
// an attacker can try to provoke. Hypothesis: the CLI refuses to serve without a database and an audit file unless
// the operator asks for the weaker mode by name, and the weaker mode announces itself in the audit log.
// ---------------------------------------------------------------------------------------------------------------
describe("P3: the signer CLI does not run with volatile state by accident", () => {
  const cli = (cfg: Record<string, unknown>, flags: string[] = []) => {
    const d = tmp();
    const file = join(d, "signer.config.json");
    writeFileSync(
      file,
      JSON.stringify({
        listen: { host: "127.0.0.1", port: 0 },
        adminTokenSha256: sha256Hex("admin-token-" + "x".repeat(24)),
        agents: { a: { tokenSha256: sha256Hex("t".repeat(30)), policy: { assets: policy().assets, allowedPayTo: [PAY_TO] } } },
        ...cfg,
      }),
    );
    return { d, args: ["--import", "tsx", join(process.cwd(), "src/signer/cli.ts"), "serve", "--config", file, ...flags] };
  };
  const env = { ...process.env, SIGNER_PRIVATE_KEY: generatePrivateKey(), NODE_NO_WARNINGS: "1" };
  const run = (c: ReturnType<typeof cli>) => spawnSync(process.execPath, c.args, { env, encoding: "utf8", timeout: 20_000 });

  it("exits 1 without dbPath", () => {
    const c = cli({ auditPath: "/tmp/never-used.jsonl" });
    const r = run(c);
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/dbPath/);
  });
  it("exits 1 without auditPath", () => {
    const d = tmp();
    const r = run(cli({ dbPath: join(d, "s.db") }));
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/auditPath/);
  });
  it("--ephemeral and --stdout-audit start it, and the audit says so", async () => {
    const c = cli({}, ["--ephemeral", "--stdout-audit"]);
    const child = spawn(process.execPath, c.args, { env, stdio: ["ignore", "pipe", "pipe"] });
    let out = "",
      err = "";
    child.stdout.on("data", (b) => (out += b));
    child.stderr.on("data", (b) => (err += b));
    await new Promise<void>((res, rej) => {
      const t = setTimeout(() => rej(new Error("did not start: " + out + err)), 15_000);
      const poll = setInterval(() => {
        if (/listening on/.test(out)) {
          clearInterval(poll);
          clearTimeout(t);
          res();
        }
      }, 50);
    });
    child.kill("SIGTERM");
    expect(out).toMatch(/"event":"ephemeral_store"/);
    expect(err).toMatch(/ephemeral/i);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// P4. A typo in a policy key used to switch the rule off without a word ("allowedPayto" instead of "allowedPayTo").
// TypeScript catches it for code, JSON files get no such help. Hypothesis: every unknown key is an error that names
// the likely intended key, for the library policy, the asset rules and the signer's JSON file.
// ---------------------------------------------------------------------------------------------------------------
describe("P4: unknown configuration keys are errors", () => {
  const typos: Array<[string, string]> = [
    ["allowedPayto", "allowedPayTo"],
    ["allowedHost", "allowedHosts"],
    ["blockedHost", "blockedHosts"],
    ["blockedPayTO", "blockedPayTo"],
    ["maxPaymentPerMinute", "maxPaymentsPerMinute"],
    ["duplicateWindowSecond", "duplicateWindowSeconds"],
    ["schemas", "schemes"],
    ["requireHTTPS", "requireHttps"],
    ["allowInsecureLocalHost", "allowInsecureLocalhost"],
    ["maxTimeoutSecond", "maxTimeoutSeconds"],
    ["approveNewPayee", "approveNewPayees"],
    ["requireResourceHostmatch", "requireResourceHostMatch"],
  ];
  it.each(typos)("%s is rejected and the message suggests %s", (typo, right) => {
    expect(() => resolvePolicy({ ...policy(), [typo]: [] })).toThrow(new RegExp(`${typo}.*${right}`));
  });
  it("a key that resembles nothing is still rejected, without a suggestion", () => {
    expect(() => resolvePolicy({ ...policy(), zzzzzzzz: 1 } as never)).toThrow(/zzzzzzzz/);
  });
  it("asset rules are checked too", () => {
    const p = policy();
    (p.assets[0] as unknown as Record<string, unknown>).dailyBudgett = "1";
    expect(() => resolvePolicy(p)).toThrow(/dailyBudgett.*dailyBudget/);
  });
  it("every documented key is still accepted", () => {
    expect(() =>
      resolvePolicy({
        ...policy(),
        schemes: ["exact"],
        allowedHosts: ["a.com"],
        blockedHosts: ["b.com"],
        allowedPayTo: [PAY_TO],
        blockedPayTo: [],
        requireHttps: true,
        allowInsecureLocalhost: false,
        requireResourceHostMatch: true,
        maxTimeoutSeconds: 60,
        maxPaymentsPerMinute: 5,
        duplicateWindowSeconds: 1,
        approveNewPayees: false,
      }),
    ).not.toThrow();
  });
  it("the signer rejects a misspelled key in an agent policy, in the agent, and in the file", () => {
    const account = privateKeyToAccount(generatePrivateKey());
    const admin = sha256Hex("admin-token-" + "x".repeat(24));
    const agent = (over: Record<string, unknown>, top: Record<string, unknown> = {}) =>
      ({
        tokenSha256: sha256Hex("t".repeat(30)),
        policy: { assets: policy().assets, allowedPayTo: [PAY_TO], ...over },
        ...top,
      }) as unknown as SignerAgent;
    expect(() => new SignerService({ account, adminTokenSha256: admin, agents: { a: agent({ allowedPayto: [] }) } })).toThrow(
      /allowedPayto/,
    );
    expect(() => new SignerService({ account, adminTokenSha256: admin, agents: { a: agent({}, { tokenSha256s: "x" }) } })).toThrow(
      /tokenSha256s/,
    );
  });
  it("the signer CLI rejects unknown keys in its JSON file", () => {
    const d = tmp();
    const file = join(d, "c.json");
    writeFileSync(
      file,
      JSON.stringify({
        dbPath: join(d, "s.db"),
        auditPath: join(d, "a.jsonl"),
        adminTokenSha256: sha256Hex("admin-token-" + "x".repeat(24)),
        dbpath: "oops",
        agents: { a: { tokenSha256: sha256Hex("t".repeat(30)), policy: { assets: policy().assets, allowedPayTo: [PAY_TO] } } },
      }),
    );
    const r = spawnSync(process.execPath, ["--import", "tsx", join(process.cwd(), "src/signer/cli.ts"), "serve", "--config", file], {
      env: { ...process.env, SIGNER_PRIVATE_KEY: generatePrivateKey(), NODE_NO_WARNINGS: "1" },
      encoding: "utf8",
      timeout: 20_000,
    });
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/dbpath.*dbPath/);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// P5. node:sqlite is experimental and, before Node 22.13, behind a flag. Importing the package root must not load it
// (the README promises that the in-memory store has no such dependency); only the explicit "/sqlite" entry may.
// ---------------------------------------------------------------------------------------------------------------
describe("P5: node:sqlite is loaded only by the sqlite entry point", () => {
  const probe = (code: string) =>
    spawnSync(process.execPath, ["--import", "tsx", "-e", code], {
      encoding: "utf8",
      cwd: process.cwd(),
      timeout: 30_000,
      env: { ...process.env, NODE_NO_WARNINGS: "" },
    });
  it("importing the package root prints no SQLite warning and does not export SqliteStore", () => {
    const r = probe(`import("./src/index.ts").then((m) => console.log(typeof m.SpendGuard, typeof m.SqliteStore))`);
    expect(r.stdout.trim()).toBe("function undefined");
    expect(r.stderr).not.toMatch(/SQLite/i);
  });
  it("the sqlite entry point exports SqliteStore", () => {
    const r = probe(`import("./src/store-sqlite.ts").then((m) => console.log(typeof m.SqliteStore))`);
    expect(r.stdout.trim()).toBe("function");
  });
  it("package.json exposes ./sqlite and requires a Node that has the module unflagged", async () => {
    const pkg = JSON.parse((await import("node:fs")).readFileSync("package.json", "utf8")) as {
      exports: Record<string, unknown>;
      engines: { node: string };
    };
    expect(pkg.exports["./sqlite"]).toBeTruthy();
    expect(pkg.engines.node).toBe(">=22.13");
  });
});
