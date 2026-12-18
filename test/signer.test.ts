import { mkdtempSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { recoverTypedDataAddress } from "viem";
import { ExactEvmScheme } from "@x402/evm/exact/client";
import { SqliteStore } from "../src/store-sqlite.js";
import { AuditLog, createRemoteSigner, usdc } from "../src/index.js";
import { createSignerServer, sha256Hex, SignerService, type SignerAgent, type SignerPolicy } from "../src/signer/index.js";
import { BASE_SEPOLIA, USDC_BASE_SEPOLIA, PAY_TO, ATTACKER } from "../examples/mock-x402-server.js";

const account = privateKeyToAccount(generatePrivateKey());
const ADMIN = "admin-token-" + "x".repeat(24);
const TOKEN_A = "agent-a-token-" + "a".repeat(24);
const TOKEN_B = "agent-b-token-" + "b".repeat(24);
const dirs: string[] = [];
const closers: Array<() => Promise<void>> = [];
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), "sig-"));
  dirs.push(d);
  return d;
};
afterEach(async () => {
  await Promise.all(closers.splice(0).map((c) => c()));
  dirs.splice(0).forEach((d) => rmSync(d, { recursive: true, force: true }));
});

const basePolicy = (over: Partial<SignerPolicy> = {}, assetOver: Record<string, string> = {}): SignerPolicy => ({
  assets: [
    {
      network: BASE_SEPOLIA,
      asset: USDC_BASE_SEPOLIA,
      symbol: "USDC",
      decimals: 6,
      maxPerPayment: usdc("1"),
      dailyBudget: usdc("5"),
      ...assetOver,
    },
  ],
  allowedPayTo: [PAY_TO],
  ...over,
});
const agent = (token: string, policy = basePolicy()): SignerAgent => ({ tokenSha256: sha256Hex(token), policy });

async function boot(
  agents: Record<string, SignerAgent> = { a: agent(TOKEN_A), b: agent(TOKEN_B) },
  extra: Partial<ConstructorParameters<typeof SignerService>[0]> = {},
  serverOpts = {},
) {
  const svc = new SignerService({ account, agents, adminTokenSha256: sha256Hex(ADMIN), ...extra });
  const srv = createSignerServer(svc, serverOpts);
  const { url } = await srv.listen();
  closers.push(() => srv.close());
  return { svc, url };
}

const nowSec = () => Math.floor(Date.now() / 1000);
const nonce = () => "0x" + randomBytes(32).toString("hex");
const td = (over: Record<string, unknown> = {}, domainOver: Record<string, unknown> = {}) => ({
  domain: { name: "USDC", version: "2", chainId: 84532, verifyingContract: USDC_BASE_SEPOLIA, ...domainOver },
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
    nonce: nonce(),
    ...over,
  },
});

async function post(url: string, token: string | undefined, body: unknown, path = "/v1/sign-typed-data") {
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (token) headers.authorization = `Bearer ${token}`;
  const res = await fetch(`${url}${path}`, { method: "POST", headers, body: typeof body === "string" ? body : JSON.stringify(body) });
  return { status: res.status, body: (await res.json().catch(() => ({}))) as { signature?: string; error?: { code: string } } };
}
const code = (r: { body: { error?: { code: string } } }) => r.body.error?.code;

describe("signing the one thing it should sign", () => {
  it("returns a signature that recovers to the signer's address", async () => {
    const { url } = await boot();
    const t = td();
    const r = await post(url, TOKEN_A, t);
    expect(r.status).toBe(200);
    const recovered = await recoverTypedDataAddress({
      domain: t.domain,
      types: t.types,
      primaryType: "TransferWithAuthorization",
      message: {
        ...t.message,
        value: BigInt(t.message.value),
        validAfter: BigInt(t.message.validAfter),
        validBefore: BigInt(t.message.validBefore),
      },
      signature: r.body.signature as `0x${string}`,
    } as never);
    expect(recovered).toBe(account.address);
  });
  it("works end-to-end with the official ExactEvmScheme through the remote signer (no key in the agent)", async () => {
    const { url } = await boot();
    const signer = await createRemoteSigner({ url, token: TOKEN_A });
    expect(signer.address).toBe(account.address);
    const scheme = new ExactEvmScheme(signer);
    const out = await scheme.createPaymentPayload(2, {
      scheme: "exact",
      network: BASE_SEPOLIA,
      asset: USDC_BASE_SEPOLIA,
      amount: usdc("0.25"),
      payTo: PAY_TO,
      maxTimeoutSeconds: 60,
      extra: { name: "USDC", version: "2" },
    });
    const auth = (out.payload as { authorization: { from: string; to: string; value: string }; signature: string }).authorization;
    expect(auth.from.toLowerCase()).toBe(account.address.toLowerCase());
    expect(auth.value).toBe(usdc("0.25"));
    expect((out.payload as { signature: string }).signature).toMatch(/^0x[0-9a-f]{130}$/);
  });
  it("the remote signer surfaces refusals as readable errors", async () => {
    const { url } = await boot();
    const signer = await createRemoteSigner({ url, token: TOKEN_A });
    const scheme = new ExactEvmScheme(signer);
    await expect(
      scheme.createPaymentPayload(2, {
        scheme: "exact",
        network: BASE_SEPOLIA,
        asset: USDC_BASE_SEPOLIA,
        amount: usdc("0.25"),
        payTo: ATTACKER,
        maxTimeoutSeconds: 60,
        extra: { name: "USDC", version: "2" },
      }),
    ).rejects.toThrow(/PAYEE_NOT_ALLOWED/);
  });
});

describe("a compromised agent asks for more than it should get", () => {
  it("refuses EIP-2612 Permit (a signature that would approve unlimited spending)", async () => {
    const { url } = await boot();
    const permit = {
      domain: { name: "USDC", version: "2", chainId: 84532, verifyingContract: USDC_BASE_SEPOLIA },
      types: {
        Permit: [
          { name: "owner", type: "address" },
          { name: "spender", type: "address" },
          { name: "value", type: "uint256" },
          { name: "nonce", type: "uint256" },
          { name: "deadline", type: "uint256" },
        ],
      },
      primaryType: "Permit",
      message: { owner: account.address, spender: ATTACKER, value: String(2n ** 256n - 1n), nonce: "0", deadline: String(nowSec() + 3600) },
    };
    const r = await post(url, TOKEN_A, permit);
    expect(r.status).toBe(403);
    expect(code(r)).toBe("TYPE_NOT_ALLOWED");
  });
  it("refuses Permit2 style typed data", async () => {
    const { url } = await boot();
    const r = await post(url, TOKEN_A, { ...td(), primaryType: "PermitWitnessTransferFrom" });
    expect(code(r)).toBe("TYPE_NOT_ALLOWED");
  });
  it("refuses extra types smuggled next to the allowed one", async () => {
    const { url } = await boot();
    const t = td();
    (t.types as Record<string, unknown>).Mail = [{ name: "x", type: "string" }];
    expect(code(await post(url, TOKEN_A, t))).toBe("TYPE_NOT_ALLOWED");
  });
  it("refuses a changed field layout (e.g. 'to' typed as bytes32)", async () => {
    const { url } = await boot();
    const t = td();
    (t.types.TransferWithAuthorization[1] as { type: string }).type = "bytes32";
    expect(code(await post(url, TOKEN_A, t))).toBe("TYPE_NOT_ALLOWED");
  });
  it("refuses to pay anyone but the allowed recipients", async () => {
    const { url } = await boot();
    expect(code(await post(url, TOKEN_A, td({ to: ATTACKER })))).toBe("PAYEE_NOT_ALLOWED");
  });
  it("refuses authorizations that spend from another address", async () => {
    const { url } = await boot();
    expect(code(await post(url, TOKEN_A, td({ from: ATTACKER })))).toBe("FROM_MISMATCH");
  });
  it("refuses amounts above the per-payment cap, by one atomic unit", async () => {
    const { url } = await boot();
    expect((await post(url, TOKEN_A, td({ value: usdc("1") }))).status).toBe(200);
    expect(code(await post(url, TOKEN_A, td({ value: "1000001" })))).toBe("OVER_PER_PAYMENT");
  });
  it("refuses tokens and chains that are not allow-listed", async () => {
    const { url } = await boot();
    expect(code(await post(url, TOKEN_A, td({}, { verifyingContract: "0x000000000000000000000000000000000000dEaD" })))).toBe(
      "ASSET_NOT_ALLOWED",
    );
    expect(code(await post(url, TOKEN_A, td({}, { chainId: 1 })))).toBe("ASSET_NOT_ALLOWED");
  });
  it("refuses long-lived and already expired authorizations", async () => {
    const { url } = await boot();
    expect(code(await post(url, TOKEN_A, td({ validBefore: String(nowSec() + 86_400) })))).toBe("TIMEOUT_TOO_LONG");
    expect(code(await post(url, TOKEN_A, td({ validBefore: String(nowSec() - 5) })))).toBe("EXPIRED");
    expect(code(await post(url, TOKEN_A, td({ validAfter: String(nowSec() + 3600) })))).toBe("VALID_AFTER_FUTURE");
  });
  it("refuses to sign the same nonce twice", async () => {
    const { url } = await boot();
    const n = nonce();
    expect((await post(url, TOKEN_A, td({ nonce: n }))).status).toBe(200);
    expect(code(await post(url, TOKEN_A, td({ nonce: n })))).toBe("NONCE_REUSED");
    // even from another agent: the key is the same
    expect(code(await post(url, TOKEN_B, td({ nonce: n })))).toBe("NONCE_REUSED");
  });
  it.each([
    ["value 1e6", { value: "1e6" }],
    ["negative value", { value: "-5" }],
    ["hex value", { value: "0x10" }],
    ["uint256 overflow", { value: String(2n ** 256n) }],
    ["leading zeros", { value: "007" }],
    ["short nonce", { nonce: "0x1234" }],
    ["non-hex nonce", { nonce: "0x" + "zz".repeat(32) }],
    ["to not an address", { to: "0x123" }],
  ])("rejects malformed field: %s", async (_n, over) => {
    const { url } = await boot();
    const r = await post(url, TOKEN_A, td(over));
    expect(r.status).toBe(400);
    expect(code(r)).toBe("BAD_TYPED_DATA");
  });
  it("rejects unknown message fields and domain fields", async () => {
    const { url } = await boot();
    expect(code(await post(url, TOKEN_A, td({ extra: "1" })))).toBe("BAD_TYPED_DATA");
    expect(code(await post(url, TOKEN_A, td({}, { salt: "0x00" })))).toBe("BAD_TYPED_DATA");
  });
});

describe("budgets live in the signer, so a compromised agent cannot reset them", () => {
  it("stops at the daily budget by exactly one payment", async () => {
    const { url } = await boot();
    const codes: (string | undefined)[] = [];
    for (let i = 0; i < 7; i++) codes.push(code(await post(url, TOKEN_A, td({ value: usdc("1") }))) ?? "ok");
    expect(codes.filter((c) => c === "ok")).toHaveLength(5);
    expect(codes.slice(5)).toEqual(["OVER_DAILY_BUDGET", "OVER_DAILY_BUDGET"]);
  });
  it("30 parallel requests with budget for 5 produce exactly 5 signatures", async () => {
    const { url } = await boot({ a: agent(TOKEN_A, basePolicy({ maxPaymentsPerMinute: 1000 })) });
    const rs = await Promise.all(Array.from({ length: 30 }, () => post(url, TOKEN_A, td({ value: usdc("1") }))));
    expect(rs.filter((r) => r.status === 200)).toHaveLength(5);
  });
  it("budgets are per agent", async () => {
    const { url } = await boot();
    for (let i = 0; i < 5; i++) await post(url, TOKEN_A, td({ value: usdc("1") }));
    expect(code(await post(url, TOKEN_A, td({ value: usdc("1") })))).toBe("OVER_DAILY_BUDGET");
    expect((await post(url, TOKEN_B, td({ value: usdc("1") }))).status).toBe(200);
  });
  it("a signature that is never used still counts: the signer cannot see the chain, so it does not give budget back", async () => {
    const { url, svc } = await boot();
    await post(url, TOKEN_A, td({ value: usdc("1") }));
    expect(svc.stats("a").agents[0]?.assets[0]).toMatchObject({ signed24h: "1", remaining24h: "4" });
  });
  it("rate limit caps signatures per minute", async () => {
    const { url } = await boot({ a: agent(TOKEN_A, basePolicy({ maxPaymentsPerMinute: 3 })) });
    const out: string[] = [];
    for (let i = 0; i < 5; i++) out.push(code(await post(url, TOKEN_A, td({ value: "1000" }))) ?? "ok");
    expect(out).toEqual(["ok", "ok", "ok", "RATE_LIMIT", "RATE_LIMIT"]);
  });
  it("approval thresholds become hard refusals (the signer has no human to ask)", async () => {
    const { url } = await boot({ a: agent(TOKEN_A, basePolicy({}, { approvalAbove: usdc("0.50") })) });
    expect(code(await post(url, TOKEN_A, td({ value: usdc("0.60") })))).toBe("APPROVAL_REQUIRED");
    expect((await post(url, TOKEN_A, td({ value: usdc("0.40") }))).status).toBe(200);
  });
  it("spend survives a restart (SQLite)", async () => {
    const db = join(tmp(), "signer.db");
    const a = await boot({ a: agent(TOKEN_A) }, { store: new SqliteStore(db) });
    for (let i = 0; i < 5; i++) await post(a.url, TOKEN_A, td({ value: usdc("1") }));
    await closers.pop()!();
    const b = await boot({ a: agent(TOKEN_A) }, { store: new SqliteStore(db) });
    expect(code(await post(b.url, TOKEN_A, td({ value: usdc("1") })))).toBe("OVER_DAILY_BUDGET");
  });
});

describe("authentication and the HTTP surface", () => {
  it("rejects missing, wrong and malformed tokens", async () => {
    const { url } = await boot();
    expect((await post(url, undefined, td())).status).toBe(401);
    expect((await post(url, "wrong-token-wrong-token-1234", td())).status).toBe(401);
    expect((await post(url, "short", td())).status).toBe(401);
  });
  it("an agent token cannot use admin routes, and the admin token cannot sign", async () => {
    const { url } = await boot();
    expect((await post(url, TOKEN_A, {}, "/v1/halt")).status).toBe(403);
    expect((await post(url, ADMIN, td())).status).toBe(403);
  });
  it("locks out a client after repeated bad tokens (brute-force control)", async () => {
    const { url } = await boot(undefined, {}, { maxAuthFailuresPerMinute: 5 });
    for (let i = 0; i < 5; i++) await post(url, "bad-token-bad-token-bad-1" + i, td());
    expect((await post(url, "bad-token-bad-token-bad-99", td())).status).toBe(429); // more guesses are refused
    expect((await post(url, TOKEN_A, td())).status).toBe(200); // a legitimate agent sharing the IP is not locked out
  });
  it("rejects oversized bodies, non-JSON, wrong content types and unknown routes", async () => {
    const { url } = await boot();
    expect((await post(url, TOKEN_A, "x".repeat(40_000))).status).toBe(413);
    expect((await post(url, TOKEN_A, "{not json")).status).toBe(400);
    const wrong = await fetch(`${url}/v1/sign-typed-data`, {
      method: "POST",
      headers: { authorization: `Bearer ${TOKEN_A}`, "content-type": "text/plain" },
      body: "{}",
    });
    expect(wrong.status).toBe(415);
    const nf = await fetch(`${url}/nope`, { headers: { authorization: `Bearer ${TOKEN_A}` } });
    expect(nf.status).toBe(404);
  });
  it("errors never leak the key or stack traces", async () => {
    const { url } = await boot();
    const r = await post(url, TOKEN_A, "[]");
    expect(JSON.stringify(r.body)).not.toMatch(/at |\/home|node_modules|0x[0-9a-f]{64}/i);
  });
});

describe("operations", () => {
  it("admin halt stops all signing, resume restores it", async () => {
    const { url } = await boot();
    expect((await post(url, ADMIN, {}, "/v1/halt?reason=incident")).status).toBe(200);
    expect(code(await post(url, TOKEN_A, td()))).toBe("HALTED");
    expect((await post(url, ADMIN, {}, "/v1/resume")).status).toBe(200);
    expect((await post(url, TOKEN_A, td())).status).toBe(200);
  });
  it("kill-switch file stops signing with no API call", async () => {
    const f = join(tmp(), "STOP");
    const { url } = await boot(undefined, { killSwitchFile: f });
    expect((await post(url, TOKEN_A, td())).status).toBe(200);
    writeFileSync(f, "");
    expect(code(await post(url, TOKEN_A, td()))).toBe("HALTED");
  });
  it("admin stats show budgets", async () => {
    const { url } = await boot();
    await post(url, TOKEN_A, td({ value: usdc("1") }));
    await post(url, TOKEN_A, td({ value: usdc("1") }));
    const res = await fetch(`${url}/v1/stats?agent=a`, { headers: { authorization: `Bearer ${ADMIN}` } });
    const s = (await res.json()) as { agents: Array<{ assets: Array<{ remaining24h: string }> }> };
    expect(s.agents[0]?.assets[0]?.remaining24h).toBe("3");
  });
  it("audit log is a valid chain, records refusals, and never contains signatures or tokens", async () => {
    const path = join(tmp(), "audit.jsonl");
    const { url, svc } = await boot(undefined, { auditPath: path });
    const ok = await post(url, TOKEN_A, td());
    await post(url, TOKEN_A, td({ to: ATTACKER }));
    expect(AuditLog.verifyFile(path)).toEqual({ ok: true });
    const text = JSON.stringify(svc.audit.entries);
    expect(text).toContain("PAYEE_NOT_ALLOWED");
    expect(text).not.toContain(ok.body.signature as string);
    expect(text).not.toContain(TOKEN_A);
    expect(existsSync(path)).toBe(true);
  });
});

describe("configuration is validated, not trusted", () => {
  const mk =
    (a: Record<string, SignerAgent>, admin = sha256Hex(ADMIN)) =>
    () =>
      new SignerService({ account, agents: a, adminTokenSha256: admin });
  it("refuses host rules, which a signer cannot enforce", () => {
    expect(mk({ a: agent(TOKEN_A, { ...basePolicy(), allowedHosts: ["x.com"] } as never) })).toThrow(/cannot be enforced/);
  });
  it("refuses bad hashes and agent ids", () => {
    expect(mk({ a: { tokenSha256: "nothex", policy: basePolicy() } })).toThrow(/sha256/);
    expect(mk({ "bad id!": agent(TOKEN_A) })).toThrow(/agent id/);
    expect(mk({ a: agent(TOKEN_A) }, "plaintext-admin-token")).toThrow(/sha256/);
  });
});
