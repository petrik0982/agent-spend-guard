import { mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { x402Client } from "@x402/core/client";
import { AuditLog, MemoryStore, SpendGuard, type SpendRecord, type StoreTx } from "../src/index.js";
import { SqliteStore } from "../src/store-sqlite.js";
import { SignerService, sha256Hex } from "../src/signer/index.js";
import { MockExactScheme } from "../examples/mock-scheme.js";
import { BASE_SEPOLIA, PAY_TO, USDC_BASE_SEPOLIA } from "../examples/mock-x402-server.js";
import { policy } from "./helpers.js";
import { captureGuardHooks } from "./support/guard-hooks.js";
import { assets, payer, payee, signature, request, typed } from "./specification/fixtures.js";
import { START } from "./specification/signer-model.js";

const DAY = 86_400_000;
const asset = assets[0];
const agentPolicy = {
  assets: [{ network: BASE_SEPOLIA, asset, symbol: "UNIT", decimals: 0, dailyBudget: "2", maxPerPayment: "2" }],
  allowedPayTo: [payee],
};
const config = (store: MemoryStore | SqliteStore) => ({
  store,
  now: () => START,
  account: { address: payer, signTypedData: () => Promise.resolve(signature) },
  adminTokenSha256: sha256Hex("admin"),
  agents: { a: { tokenSha256: sha256Hex("a"), policy: agentPolicy }, b: { tokenSha256: sha256Hex("b"), policy: agentPolicy } },
});
const auth = (nonce: number) => typed(request(nonce, { amount: 1 }), START);
const record: SpendRecord = {
  id: "one",
  createdAt: START,
  expiresAt: START + 60_000,
  state: "signing",
  network: BASE_SEPOLIA,
  asset,
  payTo: payee,
  amount: "1",
  scheme: "exact",
  host: "a",
  url: "https://example.com/",
};
const req = {
  network: BASE_SEPOLIA,
  asset: USDC_BASE_SEPOLIA,
  payTo: PAY_TO,
  amount: "1000000",
  scheme: "exact",
  maxTimeoutSeconds: 60,
  extra: {},
} as const;
const required = { x402Version: 2, resource: { url: "https://example.com/" }, accepts: [req] };

describe("new audit fixed witnesses", () => {
  it("ASG-01: the entire HMAC history and exact intermediate checkpoint are mandatory", () => {
    const dir = mkdtempSync(join(tmpdir(), "asg-audit2-"));
    try {
      const path = join(dir, "audit");
      const key = "s".repeat(32);
      const log = new AuditLog({ path, key, maxBytes: 4096 });
      for (let i = 0; i < 20; i++) log.append("event", { pad: "x".repeat(1000) });
      const head = log.entries[2]!;
      expect(AuditLog.verifyRotated(path, { key, head })).toEqual({ ok: true });
      expect(AuditLog.verifyRotated(path, { key, head: { seq: head.seq, hash: "0".repeat(64) } }).ok).toBe(false);
      expect(AuditLog.verifyRotated(join(dir, "empty"), { key, head }).ok).toBe(false);
      const first = readdirSync(dir)
        .filter((x) => /^audit\.\d+$/.test(x))
        .sort((a, b) => Number(a.slice(6)) - Number(b.slice(6)))[0]!;
      rmSync(join(dir, first));
      expect(AuditLog.verifyRotated(path, { key }).ok).toBe(false);
      expect(() => new AuditLog({ path, key })).toThrow(/corrupt/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
  it("ASG-02: real SDK call keeps the reservation after timeout, then records the late signature", async () => {
    let now = START;
    const store = new MemoryStore();
    const guard = new SpendGuard({
      store,
      now: () => now,
      policy: policy({ requireResourceHostMatch: false, duplicateWindowSeconds: 0 }, { dailyBudget: "1000000" }),
      allowAnyHost: true,
      allowAnyPayee: true,
    });
    let finish!: () => void;
    class Delayed extends MockExactScheme {
      override async createPaymentPayload(...args: Parameters<MockExactScheme["createPaymentPayload"]>) {
        if (!finish)
          await new Promise<void>((resolve) => {
            finish = resolve;
          });
        return super.createPaymentPayload(...args);
      }
    }
    const scheme = new Delayed();
    const client = new x402Client().register(BASE_SEPOLIA, scheme);
    client.setSpendControls(false);
    guard.attach(client);
    const first = client.createPaymentPayload(required);
    while (!finish) await new Promise<void>((resolve) => setImmediate(resolve));
    now += 121_000;
    await expect(client.createPaymentPayload(required)).rejects.toThrow("OVER_DAILY_BUDGET");
    expect(guard.stats().assets[0]!.used24h).toBe("1");
    finish();
    await expect(first).resolves.toHaveProperty("payload.signature");
    expect(store.atomically((tx) => tx.since(0))).toMatchObject([{ state: "signed", amount: "1000000", nonce: expect.any(String) }]);
  });
  it("approval is tied to immutable requirements, not a mutable request object", async () => {
    const store = new MemoryStore();
    const mutable = { ...req, amount: String(req.amount) };
    const guard = new SpendGuard({
      store,
      policy: policy({ requireResourceHostMatch: false }, { approvalAbove: "1" }),
      allowAnyHost: true,
      allowAnyPayee: true,
      approver: () => {
        mutable.amount = "9000000";
        return true;
      },
    });
    const h = captureGuardHooks(guard);
    await expect(h.before!({ paymentRequired: required, selectedRequirements: mutable } as never)).resolves.toMatchObject({
      abort: true,
      reason: expect.stringContaining("REQUIREMENTS_CHANGED"),
    });
    expect(store.atomically((tx) => tx.since(0))).toEqual([]);
  });
  it("ASG-07/08: false-like opt-outs are invalid; reservation callback can halt before key", async () => {
    expect(() => new SpendGuard({ policy: policy(), allowAnyHost: "false" as never, allowAnyPayee: true })).toThrow(/allowAnyHost/);
    const store = new MemoryStore();
    const guard = new SpendGuard({
      store,
      policy: policy({ requireResourceHostMatch: false }),
      allowAnyHost: true,
      allowAnyPayee: true,
      onAuditEvent: (e) => {
        if (e.event === "payment_reserved") guard.halt("operator");
      },
    });
    const h = captureGuardHooks(guard);
    await expect(h.before!({ paymentRequired: required, selectedRequirements: req } as never)).resolves.toMatchObject({
      abort: true,
      reason: expect.stringContaining("HALTED"),
    });
    expect(store.atomically((tx) => tx.since(0))).toMatchObject([{ state: "failed" }]);
  });
});

describe.each([
  ["memory", () => new MemoryStore()],
  ["sqlite", () => new SqliteStore(":memory:")],
] as const)("%s financial safety", (_name, make) => {
  it("ASG-03/09: rollback covers rows, totals, payees and flags; terminal totals cannot reopen", () => {
    const store = make();
    try {
      let escaped!: StoreTx;
      expect(() =>
        store.atomically((tx) => {
          escaped = tx;
          tx.insert({ ...record, state: "settled" });
          store.setFlag("flag", "bad");
          throw new Error("rollback");
        }),
      ).toThrow("rollback");
      expect(store.getFlag("flag")).toBeUndefined();
      expect(() => escaped.insert(record)).toThrow("closed");
      store.atomically((tx) => {
        expect(tx.get(record.id)).toBeUndefined();
        expect(tx.settledTotal(record.network, asset)).toBe(0n);
        expect(tx.isKnownPayee(payee)).toBe(false);
        tx.insert(record);
        tx.update(record.id, { state: "settled" });
        tx.update(record.id, { state: "disputed" });
        expect(tx.presumeSpent(START + DAY)).toBe(0);
        expect(tx.settledTotal(record.network, asset)).toBe(1n);
      });
      expect(() => store.atomically((tx) => tx.insert(record))).toThrow();
      expect(() =>
        store.atomically(async (tx) => {
          tx.insert({ ...record, id: "async" });
          await Promise.resolve();
        }),
      ).toThrow("synchronous");
      expect(store.atomically((tx) => tx.get("async"))).toBeUndefined();
    } finally {
      if ("close" in store) store.close();
    }
  });
  it("ASG-04/05/06: wallet-wide limit includes ambiguous failures and fences results across halt/resume", async () => {
    const store = make();
    try {
      let resolve!: (s: typeof signature) => void;
      let calls = 0;
      const opts = config(store);
      const signer = new SignerService({
        ...opts,
        walletPolicy: agentPolicy,
        keyProtection: "external",
        account: {
          address: payer,
          signTypedData: () => {
            calls++;
            return calls === 1
              ? Promise.reject(new Error("provider lost response"))
              : calls > 2
                ? Promise.resolve(signature)
                : new Promise((r) => {
                    resolve = r;
                  });
          },
        },
      });
      await expect(signer.signTypedData("a", auth(1))).rejects.toMatchObject({ code: "SIGN_ERROR" });
      const inflight = signer.signTypedData("b", auth(2));
      expect(calls).toBe(2);
      await expect(signer.signTypedData("a", auth(3))).rejects.toMatchObject({ code: "OVER_WALLET_BUDGET" });
      signer.halt();
      signer.resume();
      resolve(signature);
      await expect(inflight).rejects.toMatchObject({ code: "HALTED" });
      expect(store.atomically((tx) => tx.since(0)).map((r) => r.state)).toEqual(["ambiguous", "signed"]);
      expect(calls).toBe(2);
    } finally {
      if ("close" in store) store.close();
    }
  });
});

it("a halt and resume during human approval invalidates the stale decision without reserving", async () => {
  const store = new MemoryStore();
  const guard = new SpendGuard({
    store,
    policy: policy({ requireResourceHostMatch: false }, { approvalAbove: "1" }),
    allowAnyHost: true,
    allowAnyPayee: true,
    approver: () => {
      guard.halt("rotate");
      guard.resume();
      return true;
    },
  });
  const h = captureGuardHooks(guard);
  await expect(h.before!({ paymentRequired: required, selectedRequirements: req } as never)).resolves.toMatchObject({
    abort: true,
    reason: expect.stringContaining("HALTED"),
  });
  expect(store.atomically((tx) => tx.since(0))).toEqual([]);
});
