import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { privateKeyToAccount, generatePrivateKey } from "viem/accounts";
import { describe, expect, it } from "vitest";
import { AuditLog, MemoryStore } from "../src/index.js";
import { SqliteStore } from "../src/store-sqlite.js";
import { createSignerServer, SignerService, sha256Hex, type SignerOptions } from "../src/signer/index.js";
import { START } from "./specification/signer-model.js";
import { assets, payer, payee, request, typed, signature } from "./specification/fixtures.js";

const policy = {
  assets: [
    {
      network: "eip155:84532",
      asset: assets[0],
      symbol: "UNIT",
      decimals: 0,
      maxPerPayment: "1",
      dailyBudget: "2",
      totalBudget: "3",
      domainName: "Mock token",
      domainVersion: "1",
    },
  ],
  allowedPayTo: [payee],
};
const basic = {
  account: { address: payer, signTypedData: () => Promise.resolve(signature) },
  now: () => START,
  adminTokenSha256: sha256Hex("admin"),
  agents: { a: { tokenSha256: sha256Hex("a"), policy } },
  walletPolicy: policy,
} satisfies SignerOptions;

describe("production profile", () => {
  it("requires an external provider, durable ledger, keyed audit, pinned domains and mTLS; verifies the provider signature", async () => {
    expect(() => new SignerService({ ...basic, production: true, store: new MemoryStore() })).toThrow("production requires");
    const dir = mkdtempSync(join(tmpdir(), "asg-production-"));
    const store = new SqliteStore(join(dir, "ledger.db"));
    const auditPath = join(dir, "audit.jsonl");
    // This is a local, disposable cryptographic fixture, NOT evidence of a real external key service.
    const account = privateKeyToAccount(generatePrivateKey());
    const opts: SignerOptions = {
      ...basic,
      account,
      store,
      production: true,
      keyProtection: "external",
      auditPath,
      auditKey: "k".repeat(32),
    };
    try {
      const service = new SignerService(opts);
      expect(() => createSignerServer(service)).toThrow("mutual TLS");
      expect(() => new SignerService({ ...opts, production: false })).toThrow("downgrade refused");
      const td = typed(request(1, { amount: 1 }), START);
      td.message.from = account.address;
      await expect(service.signTypedData("a", { ...td, domain: { ...td.domain, name: "Wrong token" } })).rejects.toMatchObject({
        code: "DOMAIN_MISMATCH",
      });
      await expect(service.signTypedData("a", td)).resolves.toMatch(/^0x[0-9a-f]{130}$/i);
      const bad = new SignerService({ ...opts, account: { address: account.address, signTypedData: () => Promise.resolve(signature) } });
      const next = typed(request(2, { amount: 1 }), START);
      next.message.from = account.address;
      await expect(bad.signTypedData("a", next)).rejects.toMatchObject({ code: "SIGN_ERROR" });
      expect(store.atomically((tx) => tx.since(0)).map((r) => r.state)).toEqual(["signed", "ambiguous"]);
      const firstLine = readFileSync(auditPath, "utf8").split("\n")[0]!;
      writeFileSync(auditPath, firstLine + "\n");
      expect(() => new SignerService(opts)).toThrow(/corrupt/);
    } finally {
      store.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
  it("does not open an audit log when an abandoned writer lock exists", () => {
    const dir = mkdtempSync(join(tmpdir(), "asg-lock-"));
    try {
      const path = join(dir, "audit");
      const log = new AuditLog({ path, singleWriter: true });
      log.append("ok");
      writeFileSync(path + ".lock", "old writer");
      expect(() => log.append("no")).toThrow();
      expect(() => new AuditLog({ path, singleWriter: true })).toThrow("writer lock");
      expect(AuditLog.verifyFile(path, { head: log.head }).ok).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
  it("rejects clock jumps during a process and wall time rollback across restart", async () => {
    let now = START;
    const store = new MemoryStore();
    const opts = { ...basic, store, now: () => now, maxClockSkewMs: 1000 };
    const service = new SignerService(opts);
    await service.signTypedData("a", typed(request(1, { amount: 1 }), now));
    now += 86_400_000;
    await expect(service.signTypedData("a", typed(request(2, { amount: 1 }), now))).rejects.toMatchObject({ code: "CLOCK_UNTRUSTED" });
    now = START - 100;
    await expect(new SignerService(opts).signTypedData("a", typed(request(3, { amount: 1 }), now))).rejects.toMatchObject({
      code: "CLOCK_UNTRUSTED",
    });
  });
  it("retains unknown provider outcomes after deadline and applies unresolved quota", async () => {
    const store = new MemoryStore();
    const service = new SignerService({
      ...basic,
      store,
      keyProtection: "external",
      providerTimeoutMs: 5,
      maxOutstandingPerAgent: 1,
      account: { address: payer, signTypedData: () => new Promise(() => {}) },
    });
    await expect(service.signTypedData("a", typed(request(1, { amount: 1 }), START))).rejects.toMatchObject({ code: "SIGN_ERROR" });
    expect(store.atomically((tx) => tx.since(0))[0]?.state).toBe("ambiguous");
    await expect(service.signTypedData("a", typed(request(2, { amount: 1 }), START))).rejects.toMatchObject({ code: "OUTSTANDING_LIMIT" });
  });
});

it("bounds authenticated concurrent requests while the provider is still running", async () => {
  const bearer = "agent-test-token-123456789";
  let called!: () => void;
  const started = new Promise<void>((resolve) => {
    called = resolve;
  });
  let finish!: (s: typeof signature) => void;
  const svc = new SignerService({
    ...basic,
    agents: { a: { tokenSha256: sha256Hex(bearer), policy } },
    account: {
      address: payer,
      signTypedData: () => {
        called();
        return new Promise((resolve) => {
          finish = resolve;
        });
      },
    },
  });
  const server = createSignerServer(svc, { maxConcurrentRequests: 1 });
  const { url } = await server.listen();
  const send = (nonce: number) =>
    fetch(url + "/v1/sign-typed-data", {
      method: "POST",
      headers: { authorization: `Bearer ${bearer}`, "content-type": "application/json" },
      body: JSON.stringify(typed(request(nonce, { amount: 1 }), START)),
    });
  try {
    const first = send(1);
    await started;
    const second = await send(2);
    expect(second.status).toBe(429);
    expect(await second.json()).toMatchObject({ error: { code: "INFLIGHT_LIMIT" } });
    finish(signature);
    expect((await first).status).toBe(200);
  } finally {
    await server.close();
  }
});
