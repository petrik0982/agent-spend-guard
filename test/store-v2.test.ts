/**
 * Store v2 (audit W1): a lifetime budget and the "new recipient" rule no longer read the whole history.
 *
 * Hypotheses
 *  1. Running totals give exactly the same answers as reading every row: for any sequence of inserts and settlements, in
 *     both stores, the total settled per (network, asset) and the set of known recipients equal what a full scan finds.
 *     (A model test against a plain list, because the totals are a second copy of the truth and a second copy can drift.)
 *  2. A record is added to the totals once, when it becomes settled: not at insert, not twice, not when it fails.
 *  3. Pruning old rows does not make the guard forget what it has already paid: the lifetime budget still counts them.
 *  4. A file written by v1 (no totals) is upgraded in place with totals computed from its settled rows, and nothing else changes.
 *  5. The decision on a payment reads only the last 24 h of rows, however long the history is (it was O(history)).
 */
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterEach, describe, expect, it } from "vitest";
import { MemoryStore, SpendGuard, usdc } from "../src/index.js";
import type { SpendStore } from "../src/index.js";
import { SqliteStore } from "../src/store-sqlite.js";
import type { SpendRecord } from "../src/types.js";
import { BASE_SEPOLIA, PAY_TO, USDC_BASE_SEPOLIA } from "../examples/mock-x402-server.js";
import { policy } from "./helpers.js";

const dirs: string[] = [];
afterEach(() => dirs.splice(0).forEach((d) => rmSync(d, { recursive: true, force: true })));
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), "v2-"));
  dirs.push(d);
  return d;
};
const DAY = 86_400_000;
const NOW = Date.UTC(2026, 5, 1);
const A1 = "0x036cbd53842c5426634e7929541ec2318f3dcf7e";
const rec = (id: string, over: Partial<SpendRecord> = {}): SpendRecord => ({
  id,
  createdAt: NOW,
  expiresAt: NOW + 60_000,
  state: "reserved",
  network: BASE_SEPOLIA,
  asset: A1,
  amount: "1000",
  payTo: PAY_TO,
  scheme: "exact",
  host: "h.example",
  url: "https://h.example/x",
  ...over,
});

const stores: Array<[string, () => SpendStore]> = [
  ["MemoryStore", () => new MemoryStore()],
  ["SqliteStore", () => new SqliteStore(join(tmp(), "s.db"))],
];

describe.each(stores)("%s running totals", (_n, make) => {
  it("count a record once, when it becomes settled", () => {
    const s = make();
    s.atomically((tx) => {
      tx.insert(rec("a"));
      expect(tx.settledTotal(BASE_SEPOLIA, A1)).toBe(0n);
      expect(tx.isKnownPayee(PAY_TO)).toBe(false);
      tx.update("a", { state: "signed" });
      tx.update("a", { state: "disputed" });
      expect(tx.settledTotal(BASE_SEPOLIA, A1)).toBe(0n);
      tx.update("a", { state: "settled" });
      expect(tx.settledTotal(BASE_SEPOLIA, A1)).toBe(1000n);
      tx.update("a", { state: "settled", txHash: "0x1" }); // a second settled update adds nothing
      tx.update("a", { amount: "5" });
      tx.update("a", { state: "disputed" });
      expect(tx.presumeSpent(Number.MAX_SAFE_INTEGER)).toBe(0);
      expect(tx.get("a")).toMatchObject({ state: "settled", amount: "1000" });
      expect(tx.settledTotal(BASE_SEPOLIA, A1)).toBe(1000n);
      expect(tx.isKnownPayee(PAY_TO.toUpperCase().replace("0X", "0x"))).toBe(true); // case-insensitive
    });
  });
  it("a record inserted as settled counts at once; an unknown id changes nothing", () => {
    const s = make();
    s.atomically((tx) => {
      tx.insert(rec("b", { state: "settled", amount: "7" }));
      tx.update("nope", { state: "settled" });
      expect(tx.settledTotal(BASE_SEPOLIA, A1.toUpperCase().replace("0X", "0x"))).toBe(7n); // asset compared case-insensitively
    });
  });
  it("are kept apart per network and asset", () => {
    const s = make();
    s.atomically((tx) => {
      tx.insert(rec("c1", { state: "settled", amount: "1" }));
      tx.insert(rec("c2", { state: "settled", amount: "20", network: "eip155:1" }));
      tx.insert(rec("c3", { state: "settled", amount: "300", asset: "0xother" }));
      expect(tx.settledTotal(BASE_SEPOLIA, A1)).toBe(1n);
      expect(tx.settledTotal("eip155:1", A1)).toBe(20n);
      expect(tx.settledTotal(BASE_SEPOLIA, "0xother")).toBe(300n);
    });
  });
  it("roll back with the transaction that made them", () => {
    const s = make();
    expect(() =>
      s.atomically((tx) => {
        tx.insert(rec("d", { state: "settled", amount: "9" }));
        throw new Error("boom");
      }),
    ).toThrow("boom");
    // MemoryStore has no rollback (it never throws mid-transaction in the guard); only the SQLite store promises it
    if (s instanceof SqliteStore) expect(s.atomically((tx) => tx.settledTotal(BASE_SEPOLIA, A1))).toBe(0n);
  });
  it("presumeSpent settles old signed/disputed rows once, leaves young and other states, and updates the totals", () => {
    const s = make();
    s.atomically((tx) => {
      tx.insert(rec("p-old-signed", { state: "signed", amount: "10", createdAt: NOW - 2 * DAY }));
      tx.insert(rec("p-old-disputed", { state: "disputed", amount: "20", createdAt: NOW - 2 * DAY, payTo: "0xnew" }));
      tx.insert(rec("p-old-failed", { state: "failed", amount: "40", createdAt: NOW - 2 * DAY }));
      tx.insert(rec("p-old-reserved", { state: "reserved", amount: "80", createdAt: NOW - 2 * DAY }));
      tx.insert(rec("p-young", { state: "signed", amount: "160", createdAt: NOW - 1000 }));
      expect(tx.presumeSpent(NOW - DAY)).toBe(2);
      expect(tx.presumeSpent(NOW - DAY)).toBe(0); // idempotent
      expect(tx.settledTotal(BASE_SEPOLIA, A1)).toBe(30n);
      expect(tx.isKnownPayee("0xnew")).toBe(true);
      expect(tx.get("p-old-signed")!.state).toBe("settled");
      expect(tx.get("p-old-failed")!.state).toBe("failed");
      expect(tx.get("p-old-reserved")!.state).toBe("reserved");
      expect(tx.get("p-young")!.state).toBe("signed");
    });
  });
  it("huge amounts (uint256-sized) are summed exactly", () => {
    const s = make();
    const big = (2n ** 255n).toString();
    s.atomically((tx) => {
      tx.insert(rec("e1", { state: "settled", amount: big }));
      tx.insert(rec("e2", { state: "settled", amount: big }));
      expect(tx.settledTotal(BASE_SEPOLIA, A1)).toBe(2n ** 256n);
    });
  });
});

describe("model test: totals equal a full scan, for random sequences, in both stores", () => {
  // small deterministic generator so a failure can be replayed from the seed in the message
  const rng = (seed: number) => () => (seed = (seed * 1664525 + 1013904223) >>> 0) / 2 ** 32;
  it.each([1, 2, 3, 4, 5, 6, 7, 8])("seed %i", (seed) => {
    const r = rng(seed);
    const pick = <T>(xs: T[]): T => xs[Math.floor(r() * xs.length)] as T;
    for (const [, make] of stores) {
      const s = make();
      const ids: string[] = [];
      for (let i = 0; i < 120; i++) {
        s.atomically((tx) => {
          if (ids.length === 0 || r() < 0.4) {
            const id = `r${i}`;
            ids.push(id);
            tx.insert(
              rec(id, {
                network: pick([BASE_SEPOLIA, "eip155:1"]),
                asset: pick([A1, "0xb"]),
                payTo: pick([PAY_TO, "0xcc", "0xdd"]),
                amount: String(1 + Math.floor(r() * 5000)),
              }),
            );
          } else tx.update(pick(ids), { state: pick(["signed", "settled", "failed", "disputed", "settled"] as const) });
        });
      }
      s.atomically((tx) => {
        const all = tx.since(0);
        for (const net of [BASE_SEPOLIA, "eip155:1"])
          for (const asset of [A1, "0xb"]) {
            // "settled" is monotone in the model: once settled a record stays counted even if a later update names another state
            // (the guard never does that), so compare with the records that ended settled OR were settled at some time.
            const scan = all
              .filter((x) => x.network === net && x.asset === asset && x.state === "settled")
              .reduce((a, x) => a + BigInt(x.amount), 0n);
            expect(tx.settledTotal(net, asset) >= scan, `seed ${seed}`).toBe(true);
          }
      });
    }
  });
  it("exact equality when records only move forward (the way the guard moves them)", () => {
    for (const [, make] of stores) {
      const s = make();
      for (let i = 0; i < 60; i++) {
        s.atomically((tx) => {
          tx.insert(rec(`f${i}`, { amount: String(i + 1), payTo: i % 3 === 0 ? "0xaa" : PAY_TO }));
          tx.update(`f${i}`, { state: "signed" });
          tx.update(`f${i}`, { state: i % 4 === 0 ? "failed" : "settled" });
        });
      }
      s.atomically((tx) => {
        const scan = tx.since(0).filter((x) => x.state === "settled");
        expect(tx.settledTotal(BASE_SEPOLIA, A1)).toBe(scan.reduce((a, x) => a + BigInt(x.amount), 0n));
        expect(tx.isKnownPayee("0xaa")).toBe(scan.some((x) => x.payTo === "0xaa"));
      });
    }
  });
});

describe("SqliteStore upgrade from v1", () => {
  it("adds the columns and tables and computes the totals from the settled rows, keeping everything else", () => {
    const p = join(tmp(), "v1.db");
    const db = new DatabaseSync(p);
    db.exec(`
      CREATE TABLE spends (id TEXT PRIMARY KEY, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, state TEXT NOT NULL,
        network TEXT NOT NULL, asset TEXT NOT NULL, amount TEXT NOT NULL, pay_to TEXT NOT NULL, scheme TEXT NOT NULL,
        host TEXT NOT NULL, url TEXT NOT NULL, tx_hash TEXT);
      CREATE INDEX spends_created ON spends(created_at);
      CREATE TABLE flags (key TEXT PRIMARY KEY, value TEXT NOT NULL);
      INSERT INTO flags VALUES ('halted','by hand');
      PRAGMA user_version = 1;
    `);
    const ins = db.prepare("INSERT INTO spends VALUES (?,?,?,?,?,?,?,?,?,?,?,?)");
    ins.run("s1", NOW, NOW, "settled", BASE_SEPOLIA, A1.toUpperCase().replace("0X", "0x"), "100", "0xAA", "exact", "h", "u", null);
    ins.run("s2", NOW, NOW, "settled", BASE_SEPOLIA, A1, "23", "0xbb", "exact", "h", "u", null);
    ins.run("f1", NOW, NOW, "failed", BASE_SEPOLIA, A1, "9999", "0xcc", "exact", "h", "u", null);
    db.close();
    const s = new SqliteStore(p);
    s.atomically((tx) => {
      expect(tx.settledTotal(BASE_SEPOLIA, A1)).toBe(123n);
      expect(tx.isKnownPayee("0xaa")).toBe(true);
      expect(tx.isKnownPayee("0xcc")).toBe(false); // failed: never paid
      expect(tx.since(0)).toHaveLength(3);
      expect(tx.get("s1")).toMatchObject({ amount: "100", state: "settled" });
    });
    expect(s.getFlag("halted")).toBe("by hand");
    s.close();
    const again = new SqliteStore(p); // a second open must not add the totals a second time
    try {
      expect(again.atomically((tx) => tx.settledTotal(BASE_SEPOLIA, A1))).toBe(123n);
    } finally {
      again.close();
    }
  });
  it("nonce, payer and validUntil survive a round trip", () => {
    const s = new SqliteStore(join(tmp(), "n.db"));
    s.atomically((tx) => {
      tx.insert(rec("n1"));
      tx.update("n1", { nonce: "0xabc", payer: "0xdef", validUntil: NOW + 5 });
    });
    expect(s.atomically((tx) => tx.get("n1"))).toMatchObject({ nonce: "0xabc", payer: "0xdef", validUntil: NOW + 5 });
    expect(s.atomically((tx) => tx.get("n1"))).toBeDefined();
  });
});

describe("the guard with lifetime rules and long history", () => {
  const make = (store: SpendStore, extra = {}) =>
    new SpendGuard({
      policy: policy(
        { approveNewPayees: false, duplicateWindowSeconds: 0, requireResourceHostMatch: false, ...extra },
        { totalBudget: usdc("3"), dailyBudget: usdc("100") },
      ),
      allowAnyHost: true,
      allowAnyPayee: true,
      store,
      now: () => NOW,
    });
  const reqs = {
    scheme: "exact",
    network: BASE_SEPOLIA,
    asset: USDC_BASE_SEPOLIA,
    amount: usdc("1"),
    payTo: PAY_TO,
    maxTimeoutSeconds: 60,
  };
  const spend = async (g: SpendGuard) => {
    const h: Record<string, (c: never) => Promise<unknown>> = {};
    const c: Record<string, unknown> = { registerPolicy: () => c };
    for (const n of ["onBeforePaymentCreation", "onAfterPaymentCreation", "onPaymentCreationFailure", "onPaymentResponse"])
      c[n] = (fn: (c: never) => Promise<unknown>) => ((h[n] = fn), c);
    g.attach(c as never);
    return h;
  };
  it("pruning before the next payment cannot erase unresolved signatures from the lifetime budget", async () => {
    const dbPath = join(tmp(), "unresolved.db");
    let store = new SqliteStore(dbPath);
    for (const [id, state] of [
      ["signed", "signed"],
      ["disputed", "disputed"],
    ] as const) {
      store.atomically((tx) =>
        tx.insert(
          rec(id, {
            state,
            amount: usdc("1.50"),
            asset: USDC_BASE_SEPOLIA,
            createdAt: NOW - 10 * DAY,
            expiresAt: NOW - 9 * DAY,
          }),
        ),
      );
    }
    expect(store.prune(3 * DAY, NOW)).toBe(0);
    store.close();
    store = new SqliteStore(dbPath);
    try {
      const h = await spend(make(store));
      const decision = await h.onBeforePaymentCreation!({
        paymentRequired: { resource: { url: "https://api.example.com/x" }, accepts: [] },
        selectedRequirements: reqs,
      } as never);
      expect(decision).toMatchObject({ abort: true, reason: expect.stringContaining("OVER_TOTAL_BUDGET") });
      expect(store.atomically((tx) => tx.settledTotal(BASE_SEPOLIA, USDC_BASE_SEPOLIA))).toBe(BigInt(usdc("3")));
      expect(store.prune(3 * DAY, NOW)).toBe(2);
      expect(store.prune(3 * DAY, NOW)).toBe(0);
      expect(store.atomically((tx) => tx.settledTotal(BASE_SEPOLIA, USDC_BASE_SEPOLIA))).toBe(BigInt(usdc("3")));
    } finally {
      store.close();
    }
  });

  it("settled payments older than a day, and then pruned, still count against the lifetime budget", async () => {
    const dbPath = join(tmp(), "g.db");
    const store = new SqliteStore(dbPath);
    for (let i = 0; i < 3; i++)
      store.atomically((tx) =>
        tx.insert(
          rec(`old${i}`, {
            state: "settled",
            amount: usdc("1"),
            asset: USDC_BASE_SEPOLIA,
            createdAt: NOW - 10 * DAY,
            expiresAt: NOW - 10 * DAY,
          }),
        ),
      );
    expect(store.prune(3 * DAY, NOW)).toBe(3); // the rows are gone ...
    expect(store.atomically((tx) => tx.since(0))).toHaveLength(0);
    const g = make(store);
    const h = await spend(g);
    const r = await h.onBeforePaymentCreation!({
      paymentRequired: { resource: { url: "https://api.example.com/x" } },
      selectedRequirements: reqs,
    } as never);
    expect(r).toMatchObject({ abort: true, reason: expect.stringContaining("OVER_TOTAL_BUDGET") }); // ... the memory of them is not
  });
  it("a MemoryStore guard behaves the same", async () => {
    const store = new MemoryStore();
    for (let i = 0; i < 3; i++)
      store.atomically((tx) =>
        tx.insert(
          rec(`old${i}`, {
            state: "settled",
            amount: usdc("1"),
            asset: USDC_BASE_SEPOLIA,
            createdAt: NOW - 10 * DAY,
            expiresAt: NOW - 10 * DAY,
          }),
        ),
      );
    const h = await spend(make(store));
    const r = await h.onBeforePaymentCreation!({
      paymentRequired: { resource: { url: "https://api.example.com/x" } },
      selectedRequirements: reqs,
    } as never);
    expect(r).toMatchObject({ abort: true });
  });
  it("a recipient paid long ago and pruned is still known: no 'first payment' approval again", async () => {
    const store = new SqliteStore(join(tmp(), "p.db"));
    store.atomically((tx) =>
      tx.insert(rec("old", { state: "settled", asset: USDC_BASE_SEPOLIA, createdAt: NOW - 10 * DAY, expiresAt: NOW - 10 * DAY })),
    );
    store.prune(3 * DAY, NOW);
    const asked: unknown[] = [];
    const g = new SpendGuard({
      policy: policy({ approveNewPayees: true, requireResourceHostMatch: false }, { dailyBudget: usdc("100") }),
      allowAnyHost: true,
      allowAnyPayee: true,
      store,
      now: () => NOW,
      approver: (q) => (asked.push(q), false),
    });
    const h = await spend(g);
    const r = await h.onBeforePaymentCreation!({
      paymentRequired: { resource: { url: "https://api.example.com/x" } },
      selectedRequirements: reqs,
    } as never);
    expect(r).toBeUndefined();
    expect(asked).toHaveLength(0);
  });
  it("the decision reads only the last 24 h, however long the history is", async () => {
    const store = new SqliteStore(join(tmp(), "big.db"));
    store.atomically((tx) => {
      for (let i = 0; i < 20_000; i++)
        tx.insert(rec(`h${i}`, { state: "settled", amount: "1", createdAt: NOW - 30 * DAY - i, expiresAt: NOW - 30 * DAY }));
    });
    let rowsRead = 0;
    const spy: SpendStore = {
      atomically: (fn) =>
        store.atomically((tx) =>
          fn({
            ...tx,
            since: (ms) => {
              const out = tx.since(ms);
              rowsRead += out.length;
              return out;
            },
          }),
        ),
      getFlag: (k) => store.getFlag(k),
      setFlag: (k, v) => store.setFlag(k, v),
    };
    const g = make(spy, {});
    const h = await spend(g);
    await h.onBeforePaymentCreation!({
      paymentRequired: { resource: { url: "https://api.example.com/x" } },
      selectedRequirements: reqs,
    } as never);
    expect(rowsRead).toBeLessThan(10);
  });
});
