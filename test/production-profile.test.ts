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

it("checks each strict-profile prerequisite independently instead of accepting a partially configured signer", () => {
  const dir = mkdtempSync(join(tmpdir(), "asg-profile-contract-"));
  const store = new SqliteStore(join(dir, "ledger.db"));
  const valid = {
    ...basic,
    store,
    production: true,
    keyProtection: "external",
    auditPath: join(dir, "audit.jsonl"),
    auditKey: "k".repeat(32),
  } satisfies SignerOptions;
  try {
    // Every variation changes exactly one requirement. A combined invalid input would hide a removed check.
    const invalid = [
      { ...valid, keyProtection: "plaintext" },
      { ...valid, store: new MemoryStore() },
      { ...valid, auditPath: "" },
      { ...valid, auditKey: "" },
      { ...valid, walletPolicy: undefined },
      { ...valid, agents: { a: { ...basic.agents.a, allowAnyPayee: true } } },
      { ...valid, walletPolicy: { ...policy, assets: policy.assets.map(({ totalBudget: _total, ...a }) => a) } },
      { ...valid, walletPolicy: { ...policy, assets: policy.assets.map(({ domainName: _name, domainVersion: _version, ...a }) => a) } },
    ];
    for (const opts of invalid) expect(() => new SignerService(opts as SignerOptions)).toThrow(/production requires/);
    expect(() => new SignerService({ ...valid, production: "yes" } as unknown as SignerOptions)).toThrow(
      "production must be true or false",
    );
    expect(store.getFlag("signerWallet")).toBeUndefined();
    expect(new SignerService(valid).production).toBe(true);
  } finally {
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

it("requires the combined wallet registry to match every agent asset, network and denomination", () => {
  for (const patch of [{ asset: assets[1] }, { network: "eip155:11155111" }, { decimals: 1 }]) {
    expect(
      () =>
        new SignerService({
          ...basic,
          store: new MemoryStore(),
          walletPolicy: { ...policy, assets: [{ ...policy.assets[0]!, ...patch }] },
        }),
    ).toThrow("matching decimals");
  }
  for (const patch of [{ allowedHosts: ["example.com"] }, { blockedHosts: ["example.com"] }, { approveNewPayees: true }]) {
    expect(() => new SignerService({ ...basic, walletPolicy: { ...policy, ...patch } })).toThrow("cannot enforce");
  }
  const store = new MemoryStore();
  const service = new SignerService({ ...basic, store });
  expect(service.production).toBe(false);
  expect(
    () => new SignerService({ ...basic, store, walletPolicy: { ...policy, assets: [{ ...policy.assets[0]!, totalBudget: "4" }] } }),
  ).toThrow("policy changed");
  expect(() => new SignerService({ ...basic, store, account: { ...basic.account, address: payee } })).toThrow("different signer wallet");
});

it("rejects wrong runtime configuration types and independently validates every bounded numeric control", () => {
  for (const patch of [
    { keyProtection: "unknown" },
    { production: "true" },
    { acknowledgePlaintextKeyOnMainnet: "yes" },
    { account: { ...basic.account, address: "prefix" + payer } },
    { account: { ...basic.account, address: payer + "x" } },
    { adminTokenSha256: [] },
    { adminTokenSha256: "x" + sha256Hex("a") },
    { adminTokenSha256: sha256Hex("a") + "x" },
  ])
    expect(() => new SignerService({ ...basic, ...patch } as SignerOptions)).toThrow();
  for (const key of ["maxOutstandingPerAgent", "maxClockSkewMs", "providerTimeoutMs"] as const) {
    for (const value of [0, -1, 1.5, NaN, Infinity, 2_147_483_648])
      expect(() => new SignerService({ ...basic, [key]: value })).toThrow("invalid " + key);
    expect(() => new SignerService({ ...basic, [key]: 2_147_483_647 })).not.toThrow();
  }
  expect(
    () => new SignerService({ ...basic, adminTokenSha256: { toString: () => sha256Hex("coercible") } } as unknown as SignerOptions),
  ).toThrow("sha256 hex digest");
  expect(
    () => new SignerService({ ...basic, agents: { a: { ...basic.agents.a, policy: { ...policy, approveNewPayees: true } } } }),
  ).toThrow("not supported by a signer");
  const hashes = Array.from({ length: 4 }, (_, i) => sha256Hex("rotate-" + i));
  expect(() => new SignerService({ ...basic, adminTokenSha256: hashes })).not.toThrow();
  expect(() => new SignerService({ ...basic, adminTokenSha256: [...hashes, sha256Hex("fifth")] })).toThrow("at most 4");
});

it("uses strict validity boundaries before invoking the key, but accepts the allowed skew endpoint", async () => {
  let calls = 0;
  const service = new SignerService({
    ...basic,
    account: {
      ...basic.account,
      signTypedData: async () => {
        calls++;
        return signature;
      },
    },
  });
  await expect(service.signTypedData("a", typed(request(1, { amount: 1, latest: 0 }), START))).rejects.toMatchObject({ code: "EXPIRED" });
  await expect(service.signTypedData("a", typed(request(2, { amount: 1, earliest: 61, latest: 62 }), START))).rejects.toMatchObject({
    code: "VALID_AFTER_FUTURE",
  });
  await expect(
    service.signTypedData("a", {
      ...typed(request(3, { amount: 1 }), START),
      domain: { ...typed(request(3), START).domain, version: "2" },
    }),
  ).rejects.toMatchObject({ code: "DOMAIN_MISMATCH" });
  expect(calls).toBe(0);
  await expect(service.signTypedData("a", typed(request(4, { amount: 1, earliest: 60, latest: 61 }), START))).resolves.toBe(signature);
  expect(calls).toBe(1);
});

it("withholds an authorization expiring while the external provider runs and retains the signed liability", async () => {
  const dir = mkdtempSync(join(tmpdir(), "asg-expired-provider-"));
  const store = new SqliteStore(join(dir, "ledger.db"));
  const key = privateKeyToAccount(generatePrivateKey());
  let now = START;
  try {
    const service = new SignerService({
      ...basic,
      store,
      production: true,
      keyProtection: "external",
      auditPath: join(dir, "audit"),
      auditKey: "k".repeat(32),
      now: () => now,
      account: {
        address: key.address,
        signTypedData: async (data) => {
          const result = await key.signTypedData(data);
          now += 60_000;
          return result;
        },
      },
    });
    const td = typed(request(1, { amount: 1 }), START);
    td.message.from = key.address;
    await expect(service.signTypedData("a", td)).rejects.toMatchObject({ code: "EXPIRED" });
    expect(store.atomically((tx) => tx.since(0))).toMatchObject([{ state: "signed", amount: "1" }]);
  } finally {
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

it("can conservatively refuse a forward wall-clock gap across process restart", async () => {
  const dir = mkdtempSync(join(tmpdir(), "asg-clock-restart-"));
  const store = new SqliteStore(join(dir, "ledger"));
  let now = START;
  const opts = { ...basic, store, now: () => now, maxRestartClockGapMs: 10_000 };
  try {
    await new SignerService(opts).signTypedData("a", typed(request(1, { amount: 1 }), now));
    now += 5_000;
    expect(() => new SignerService(opts)).not.toThrow();
    now += 86_400_000;
    expect(() => new SignerService(opts)).toThrow("clock gap");
  } finally {
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
