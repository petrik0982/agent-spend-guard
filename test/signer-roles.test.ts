/**
 * P12: token rotation, narrower admin roles, and knowing who did what (audit item P12).
 *
 * Hypotheses
 *  1. A list of hashes per agent lets the old and the new token work side by side, and dropping the old hash
 *     retires it, without restarting the agent first.
 *  2. A "halt" token can stop signing and nothing else; a "stats" token can read and nothing else; neither can sign
 *     or resume. Only "admin" restarts signing.
 *  3. One hash belongs to one owner: sharing a hash between roles or agents is refused at start-up.
 *  4. Every audit entry a request causes carries that request's id and the caller's address, and the response
 *     returns the same id, so a log line can be matched to a call.
 */
import { afterEach, describe, expect, it } from "vitest";
import { randomBytes } from "node:crypto";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { usdc } from "../src/index.js";
import { createSignerServer, sha256Hex, SignerService, type SignerAgent } from "../src/signer/index.js";
import { parseSignerConfig } from "../src/signer/config.js";
import { BASE_SEPOLIA, USDC_BASE_SEPOLIA, PAY_TO } from "../examples/mock-x402-server.js";

const account = privateKeyToAccount(generatePrivateKey());
const tok = (n: string) => `${n}-token-` + "x".repeat(24);
const [ADMIN, HALT, STATS, OLD, NEW, OTHER] = ["admin", "halt", "stats", "old", "new", "other"].map(tok) as [
  string,
  string,
  string,
  string,
  string,
  string,
];
const closers: Array<() => Promise<void>> = [];
afterEach(async () => {
  await Promise.all(closers.splice(0).map((c) => c()));
});

const policy = () => ({
  assets: [
    { network: BASE_SEPOLIA, asset: USDC_BASE_SEPOLIA, symbol: "USDC", decimals: 6, maxPerPayment: usdc("1"), dailyBudget: usdc("5") },
  ],
  allowedPayTo: [PAY_TO],
});
const agent = (hashes: string | string[]): SignerAgent => ({ tokenSha256: hashes, policy: policy() });

async function boot(over: Partial<ConstructorParameters<typeof SignerService>[0]> = {}) {
  const svc = new SignerService({
    account,
    agents: { a: agent(sha256Hex(OLD)) },
    adminTokenSha256: sha256Hex(ADMIN),
    haltTokenSha256: sha256Hex(HALT),
    statsTokenSha256: sha256Hex(STATS),
    ...over,
  });
  const srv = createSignerServer(svc);
  const { url } = await srv.listen();
  closers.push(() => srv.close());
  return { svc, url };
}

const nowSec = () => Math.floor(Date.now() / 1000);
const typed = () => ({
  domain: { name: "USDC", version: "2", chainId: 84532, verifyingContract: USDC_BASE_SEPOLIA },
  types: {
    TransferWithAuthorization: [
      { name: "from", type: "address" },
      { name: "to", type: "address" },
      { name: "value", type: "uint256" },
      { name: "validAfter", type: "uint256" },
      { name: "validBefore", type: "uint256" },
      { name: "nonce", type: "bytes32" },
    ],
  },
  primaryType: "TransferWithAuthorization",
  message: {
    from: account.address,
    to: PAY_TO,
    value: usdc("0.10"),
    validAfter: String(nowSec() - 600),
    validBefore: String(nowSec() + 60),
    nonce: "0x" + randomBytes(32).toString("hex"),
  },
});
async function call(url: string, token: string | undefined, path: string, method = "GET", body?: unknown) {
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (token) headers.authorization = `Bearer ${token}`;
  const res = await fetch(`${url}${path}`, { method, headers, ...(body !== undefined ? { body: JSON.stringify(body) } : {}) });
  const json = (await res.json().catch(() => ({}))) as { error?: { code: string }; signature?: string };
  return { status: res.status, code: json.error?.code, json, requestId: res.headers.get("x-request-id") };
}
const sign = (url: string, token: string) => call(url, token, "/v1/sign-typed-data", "POST", typed());

describe("rotation", () => {
  it("the old and the new token both work while both hashes are listed", async () => {
    const { url } = await boot({ agents: { a: agent([sha256Hex(OLD), sha256Hex(NEW)]) } });
    expect((await sign(url, OLD)).status).toBe(200);
    expect((await sign(url, NEW)).status).toBe(200);
    expect((await sign(url, OTHER)).status).toBe(401);
  });
  it("removing the old hash retires the old token and keeps the new one", async () => {
    const { url } = await boot({ agents: { a: agent(sha256Hex(NEW)) } });
    expect((await sign(url, OLD)).status).toBe(401);
    expect((await sign(url, NEW)).status).toBe(200);
  });
  it("the admin token can be rotated the same way", async () => {
    const { url } = await boot({ adminTokenSha256: [sha256Hex(ADMIN), sha256Hex(NEW)] });
    expect((await call(url, ADMIN, "/v1/stats")).status).toBe(200);
    expect((await call(url, NEW, "/v1/stats")).status).toBe(200);
  });
  it.each([
    ["more than 4 hashes", Array.from({ length: 5 }, (_, i) => sha256Hex("t" + i))],
    ["an empty list", []],
    ["a non-hash in the list", [sha256Hex("a"), "not-a-hash"]],
  ])("refuses %s", async (_n, list) => {
    await expect(boot({ agents: { a: agent(list) } })).rejects.toThrow(/tokenSha256/);
  });
});

describe("one hash, one owner", () => {
  it("refuses two agents that share a token", async () => {
    await expect(boot({ agents: { a: agent(sha256Hex(OLD)), b: agent(sha256Hex(OLD)) } })).rejects.toThrow(/agent a and agent b/);
  });
  it("refuses an agent whose token is also the admin token", async () => {
    await expect(boot({ agents: { a: agent(sha256Hex(ADMIN)) } })).rejects.toThrow(/the admin role and agent a|agent a and the admin role/);
  });
  it("refuses a halt token that is also the admin token", async () => {
    await expect(boot({ haltTokenSha256: sha256Hex(ADMIN) })).rejects.toThrow(/admin role and the halt role/);
  });
});

describe("roles on the admin routes", () => {
  it("a halt token stops signing, and cannot restart it, read stats or sign", async () => {
    const { url, svc } = await boot();
    expect((await call(url, HALT, "/v1/halt", "POST")).status).toBe(200);
    expect(svc.haltedReason()).toBeDefined();
    expect((await sign(url, OLD)).code).toBe("HALTED");
    expect((await call(url, HALT, "/v1/resume", "POST")).status).toBe(403);
    expect((await call(url, HALT, "/v1/stats")).status).toBe(403);
    expect((await sign(url, HALT)).status).toBe(403);
    expect(svc.haltedReason()).toBeDefined(); // still halted after all of that
    expect((await call(url, ADMIN, "/v1/resume", "POST")).status).toBe(200);
    expect((await sign(url, OLD)).status).toBe(200);
  });
  it("a stats token reads stats and does nothing else", async () => {
    const { url, svc } = await boot();
    expect((await call(url, STATS, "/v1/stats")).status).toBe(200);
    expect((await call(url, STATS, "/v1/halt", "POST")).status).toBe(403);
    expect((await call(url, STATS, "/v1/resume", "POST")).status).toBe(403);
    expect((await sign(url, STATS)).status).toBe(403);
    expect(svc.haltedReason()).toBeUndefined();
  });
  it("an agent token cannot use any admin route", async () => {
    const { url } = await boot();
    for (const [m, p] of [
      ["POST", "/v1/halt"],
      ["POST", "/v1/resume"],
      ["GET", "/v1/stats"],
    ] as const)
      expect((await call(url, OLD, p, m)).status).toBe(403);
  });
  it("the admin token still does everything on the admin routes", async () => {
    const { url } = await boot();
    expect((await call(url, ADMIN, "/v1/stats")).status).toBe(200);
    expect((await call(url, ADMIN, "/v1/halt", "POST")).status).toBe(200);
    expect((await call(url, ADMIN, "/v1/resume", "POST")).status).toBe(200);
    expect((await sign(url, ADMIN)).status).toBe(403); // but an admin token is not an agent token
  });
});

describe("who did what", () => {
  it("writes the request id and address next to every entry a signing request causes, and returns the same id", async () => {
    const { url, svc } = await boot();
    const r = await sign(url, OLD);
    expect(r.requestId).toMatch(/^[0-9a-f-]{36}$/);
    const mine = svc.audit.entries.filter((e) => e.data.requestId === r.requestId);
    expect(mine.map((e) => e.event)).toEqual(["sign_authorized", "signed"]);
    expect(String(mine[0]?.data.ip)).toMatch(/127\.0\.0\.1|::1/);
  });
  it("records a refusal with its request id too", async () => {
    const { url, svc } = await boot();
    const bad = typed();
    bad.primaryType = "Permit";
    const r = await call(url, OLD, "/v1/sign-typed-data", "POST", bad);
    expect(r.status).toBeGreaterThanOrEqual(400);
    expect(svc.audit.entries.find((e) => e.event === "sign_denied")?.data.requestId).toBe(r.requestId);
  });
  it("records which role halted and resumed", async () => {
    const { url, svc } = await boot();
    await call(url, HALT, "/v1/halt", "POST");
    await call(url, ADMIN, "/v1/resume", "POST");
    expect(svc.audit.entries.find((e) => e.event === "halted")?.data).toMatchObject({ by: "halt" });
    expect(svc.audit.entries.find((e) => e.event === "resumed")?.data).toMatchObject({ by: "admin" });
  });
  it("gives every response a different id, failures included", async () => {
    const { url } = await boot();
    const ids = new Set([
      (await call(url, OLD, "/v1/address")).requestId,
      (await call(url, OTHER, "/v1/address")).requestId,
      (await call(url, undefined, "/nowhere")).requestId,
    ]);
    expect(ids.size).toBe(3);
    expect([...ids].every((i) => !!i)).toBe(true);
  });
});

describe("configuration file", () => {
  const base = {
    agents: { a: { tokenSha256: [sha256Hex(OLD), sha256Hex(NEW)], policy: { assets: [] } } },
    dbPath: "/d/s.db",
    auditPath: "/d/a.jsonl",
  };
  const flags = { ephemeral: false, stdoutAudit: false };
  it("accepts lists and the two narrower roles", () => {
    const c = parseSignerConfig(
      { ...base, adminTokenSha256: [sha256Hex(ADMIN)], haltTokenSha256: sha256Hex(HALT), statsTokenSha256: [sha256Hex(STATS)] },
      flags,
    );
    expect(c.haltTokenSha256).toBe(sha256Hex(HALT));
    expect(c.statsTokenSha256).toEqual([sha256Hex(STATS)]);
  });
  it.each([5, [], [1], { a: 1 }])("refuses a role value of %j", (bad) => {
    expect(() => parseSignerConfig({ ...base, adminTokenSha256: sha256Hex(ADMIN), haltTokenSha256: bad }, flags)).toThrow(
      /haltTokenSha256/,
    );
  });
  it("still requires the admin token", () => {
    expect(() => parseSignerConfig({ ...base }, flags)).toThrow(/adminTokenSha256 is required/);
  });
});
