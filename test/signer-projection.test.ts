import fc from "fast-check";
import { DatabaseSync } from "node:sqlite";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { SqliteStore } from "../src/store-sqlite.js";
import { resolvePolicy, evaluate } from "../src/policy.js";
import type { PaymentInput, SpendRecord, SpendState } from "../src/types.js";

const HOUR = 3_600_000;
const DAY = HOUR * 24;
const NOW = 1_800_000_000_001;
const ASSET = "0x" + "3".repeat(40);
const RECIPIENT = "0x" + "2".repeat(40);
const NETWORK = "eip155:84532";
const policy = resolvePolicy({
  assets: [
    {
      network: NETWORK,
      asset: ASSET,
      symbol: "TEST",
      decimals: 8,
      usdPegged: true,
      maxPerPayment: "100000000000000000000",
      dailyBudget: "100000000000000000000",
      totalBudget: "100000000000000000000",
    },
  ],
  globalDailyBudgetUsd: "100000000000000000000",
  duplicateWindowSeconds: 25 * 3600,
  maxPaymentsPerMinute: 1000,
});
const input: PaymentInput = {
  network: NETWORK,
  asset: ASSET,
  scheme: "exact",
  payTo: RECIPIENT,
  amount: "101",
  maxTimeoutSeconds: 60,
  url: "https://signer.invalid/",
};
function row(id: string, patch: Partial<SpendRecord> = {}): SpendRecord {
  return {
    id,
    createdAt: NOW,
    expiresAt: NOW + 60_000,
    state: "signed",
    network: NETWORK,
    asset: ASSET,
    amount: "101",
    payTo: RECIPIENT,
    scheme: "exact",
    host: "a",
    url: input.url,
    ...patch,
  };
}
const states: SpendState[] = ["reserved", "signing", "signed", "ambiguous", "settled", "disputed", "failed", "expired"];
// Independent sums over the durable source rows. Includes exact lower-window boundary and per-row rounding.
function check(store: SqliteStore, now: number) {
  store.atomically((tx) => {
    const records = tx.since(0);
    for (const agent of [undefined, "a", "b"]) {
      const mine = records.filter((r) => agent === undefined || r.host === agent);
      let lifetime = 0n,
        daily = 0n,
        signed = 0n,
        outstanding = 0n,
        usd = 0n,
        minute = 0;
      for (const r of mine) {
        const amount = BigInt(r.amount);
        const open = r.state === "signing" || r.state === "ambiguous";
        const charged =
          open ||
          r.state === "signed" ||
          r.state === "settled" ||
          ((r.state === "reserved" || r.state === "disputed") && r.expiresAt > now);
        const recent = r.createdAt > now - DAY;
        if (charged) {
          lifetime += amount;
          if (open || recent) {
            daily += amount;
            usd += (amount + 99n) / 100n;
          }
        }
        if (open) outstanding += amount;
        if (r.state === "signed" && recent) signed += amount;
        if (r.state !== "failed" && r.createdAt > now - 60_000) minute++;
      }
      expect(tx.signerExposure!(NETWORK, ASSET, now, agent)).toEqual({ signed, outstanding, daily, lifetime });
      if (agent !== undefined) {
        const count = mine.filter((r) => r.state === "signing" || r.state === "ambiguous").length;
        expect(tx.signerOutstandingAtLeast!(agent, Math.max(1, count))).toBe(count > 0);
        expect(tx.signerOutstandingAtLeast!(agent, count + 1)).toBe(false);
      }
      const metrics = tx.signerMetrics!(policy, input, now, agent);
      expect([metrics.daily(), metrics.total(), metrics.globalDailyUsd(), metrics.lastMinute()]).toEqual([daily, lifetime, usd, minute]);
      const legacy = mine.map((r) => ({ ...r, ...(r.state === "signed" ? { expiresAt: Number.MAX_SAFE_INTEGER } : {}) }));
      expect(evaluate(policy, input, { records: [], now, metrics })).toEqual(evaluate(policy, input, { records: legacy, now }));
    }
  });
}
describe("exact SQLite signer projection", () => {
  it("matches an independent source ledger through unknown states, rollbacks, transitions and clock boundaries", () => {
    fc.assert(
      fc.property(
        fc.array(
          fc.record({
            state: fc.constantFrom(...states),
            after: fc.constantFrom(...states),
            offset: fc.constantFrom(-DAY - 1, -DAY, -DAY + 1, -DAY + HOUR, -DAY + HOUR - 1, -DAY + HOUR / 2, -60_000, -1, 0, 1),
            amount: fc.constantFrom("1", "101", "999999999999999999999999999999"),
            host: fc.constantFrom("a", "b"),
            rollback: fc.boolean(),
          }),
          { minLength: 1, maxLength: 35 },
        ),
        (commands) => {
          const s = new SqliteStore(":memory:");
          try {
            commands.forEach((c, i) => {
              s.atomically((tx) =>
                tx.insert(row(String(i), { state: c.state, amount: c.amount, host: c.host, createdAt: NOW + c.offset })),
              );
              const change = () =>
                s.atomically((tx) => {
                  tx.update(String(i), { state: c.after });
                  if (c.rollback) throw new Error("rollback");
                });
              if (c.rollback) expect(change).toThrow("rollback");
              else change();
              check(s, NOW);
              check(s, NOW + DAY);
              check(s, NOW + (3 * HOUR) / 4);
            });
          } finally {
            s.close();
          }
        },
      ),
      { seed: Number(process.env.FC_SEED ?? 209721), numRuns: Number(process.env.FC_RUNS ?? 50) },
    );
  });
  it("rebuilds from a v3 ledger and retains exact balances through reopen and pruning", () => {
    const dir = mkdtempSync(join(tmpdir(), "asg-projection-"));
    const path = join(dir, "ledger.db");
    try {
      let s = new SqliteStore(path);
      s.atomically((tx) => {
        tx.insert(row("old", { state: "settled", createdAt: NOW - 3 * DAY, expiresAt: NOW - 3 * DAY + 1 }));
        tx.insert(row("edge", { createdAt: NOW - DAY }));
        tx.insert(row("edge-2", { createdAt: NOW - DAY }));
        tx.insert(row("pending", { state: "ambiguous", createdAt: NOW - 3 * DAY }));
        tx.insert(row("current", { amount: "999999999999999999999999999999" }));
      });
      s.close();
      const db = new DatabaseSync(path);
      db.exec(
        "DROP TRIGGER financial_spend_insert; DROP TRIGGER financial_spend_update; DROP TRIGGER financial_spend_delete; DROP TRIGGER financial_flag_insert; DROP TRIGGER financial_flag_update; DROP TRIGGER financial_flag_delete; DROP TABLE financial_outbox; DROP TABLE financial_outbox_state; DROP INDEX spends_unresolved_agent; DROP TABLE signer_totals; DROP INDEX spends_signer_scope; DROP INDEX spends_signer_agent; DROP INDEX spends_host_created; DROP INDEX spends_duplicate; PRAGMA user_version=3",
      );
      db.close();
      s = new SqliteStore(path);
      check(s, NOW);
      expect(s.prune(2 * DAY, NOW)).toBe(1);
      check(s, NOW);
      expect(s.atomically((tx) => tx.settledTotal(NETWORK, ASSET))).toBe(101n);
      s.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
  it("does not expose transaction-scoped metrics after commit", () => {
    const s = new SqliteStore(":memory:");
    try {
      const metrics = s.atomically((tx) => tx.signerMetrics!(policy, input, NOW));
      expect(() => metrics.total()).toThrow("closed");
    } finally {
      s.close();
    }
  });
});

it("migrates a v5 ledger with an enabled outbox without losing unresolved exposure or queued events", () => {
  const dir = mkdtempSync(join(tmpdir(), "asg-v5-pending-"));
  const path = join(dir, "ledger.db");
  try {
    let s = new SqliteStore(path);
    const stream = s.financialOutbox().enable();
    s.atomically((tx) => {
      tx.insert(row("a", { state: "ambiguous", amount: "900719925474099312345", createdAt: NOW - 3 * DAY }));
      tx.insert(row("b", { state: "signing", host: "b" }));
    });
    const queued = s.financialOutbox().peek();
    s.close();
    const db = new DatabaseSync(path);
    db.exec("DELETE FROM signer_totals WHERE state IN ('signing','ambiguous'); DROP INDEX spends_unresolved_agent; PRAGMA user_version=5");
    db.close();
    s = new SqliteStore(path);
    try {
      check(s, NOW);
      expect(s.financialOutbox().enable()).toBe(stream);
      expect(s.financialOutbox().peek()).toEqual(queued);
    } finally {
      s.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

it("isolates exact cached exposure by network, asset and agent when summing a mixed-precision wallet", () => {
  const s = new SqliteStore(":memory:");
  const a = "0x" + "a".repeat(40),
    b = "0x" + "b".repeat(40),
    c = "0x" + "c".repeat(40),
    otherNetwork = "eip155:1";
  const rule = (network: string, asset: string, decimals: number) => ({
    network,
    asset,
    decimals,
    symbol: "TEST",
    usdPegged: true,
    maxPerPayment: "1000000",
    dailyBudget: "1000000",
    totalBudget: "1000000",
  });
  const mixed = resolvePolicy({
    assets: [rule(NETWORK, a, 6), rule(otherNetwork, a, 6), rule(NETWORK, b, 5), rule(NETWORK, c, 8)],
    globalDailyBudgetUsd: "1000000",
  });
  const uppercase = (asset: string) => "0x" + asset.slice(2).toUpperCase();
  try {
    s.atomically((tx) => {
      for (const r of [
        row("signed", { asset: uppercase(a), amount: "13" }),
        row("settled", { asset: a, amount: "7", state: "settled" }),
        row("open", { asset: a, amount: "11", state: "ambiguous", createdAt: NOW - 3 * DAY, expiresAt: NOW - 1 }),
        row("reserved", { asset: a, amount: "5", state: "reserved" }),
        // At the exact expiry instant, neither reservation nor dispute is still charged.
        row("expired-reservation", { asset: a, amount: "17", state: "reserved", expiresAt: NOW }),
        row("expired-dispute", { asset: a, amount: "23", state: "disputed", expiresAt: NOW }),
        row("old", { asset: a, amount: "50", state: "settled", createdAt: NOW - DAY }),
        row("agent-b", { asset: a, amount: "19", host: "b" }),
        row("other-network", { network: otherNetwork, asset: a, amount: "31" }),
        row("other-asset", { asset: b, amount: "2" }),
        row("fraction1", { asset: c, amount: "1" }),
        row("fraction2", { asset: c, amount: "1" }),
        row("not-in-policy", { asset: ASSET, amount: "10000" }),
      ])
        tx.insert(r);
      expect(tx.signerExposure!(NETWORK, uppercase(a), NOW, "a")).toEqual({
        daily: 36n,
        lifetime: 86n,
        outstanding: 11n,
        signed: 13n,
      });
      // Hand-computed oracle in micro-USDC: 36 + 31 + 20 + ceil(.01) + ceil(.01).
      // The wallet has another 19; do not substitute the candidate's daily exposure for another asset or chain.
      for (const { network, asset } of mixed.assets) {
        const candidate = { ...input, network, asset: uppercase(asset) };
        expect(tx.signerMetrics!(mixed, candidate, NOW, "a").globalDailyUsd()).toBe(89n);
        expect(tx.signerMetrics!(mixed, candidate, NOW).globalDailyUsd()).toBe(108n);
        expect(tx.signerMetrics!(mixed, candidate, NOW, "b").globalDailyUsd()).toBe(19n);
      }
    });
  } finally {
    s.close();
  }
});

it("keeps unresolved obligations in a single exact lifetime bucket and does not allocate hourly projection rows", () => {
  const dir = mkdtempSync(join(tmpdir(), "asg-projection-buckets-"));
  const path = join(dir, "ledger.db");
  try {
    const s = new SqliteStore(path);
    try {
      s.atomically((tx) => {
        tx.insert(row("old-signed", { amount: "17", createdAt: NOW - 3 * DAY }));
        tx.insert(row("a1", { state: "signing", host: "a", amount: "900719925474099300001", createdAt: NOW - HOUR }));
        tx.insert(row("a2", { state: "signing", host: "a", amount: "900719925474099300002", createdAt: NOW }));
        tx.insert(row("b1", { state: "ambiguous", host: "b", amount: "7", createdAt: NOW - 3 * DAY }));
        tx.insert(row("not-open", { state: "reserved", amount: "12345" }));
        tx.insert(row("not-charged", { state: "failed", amount: "12345" }));
      });
    } finally {
      s.close();
    }
    const db = new DatabaseSync(path, { readOnly: true });
    try {
      const rows = db
        .prepare("SELECT host,state,bucket,amount FROM signer_totals WHERE state IN ('signing','ambiguous') ORDER BY host,state,bucket")
        .all();
      expect(rows).toEqual([
        { host: "a", state: "signing", bucket: Number.MIN_SAFE_INTEGER, amount: "1801439850948198600003" },
        { host: "b", state: "ambiguous", bucket: Number.MIN_SAFE_INTEGER, amount: "7" },
      ]);
      expect(db.prepare("SELECT count(*) AS n FROM signer_totals WHERE state IN ('reserved','failed')").get()).toMatchObject({ n: 0 });
    } finally {
      db.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

it("rolls back a source-row transition when an inconsistent projection would debit below zero", () => {
  const dir = mkdtempSync(join(tmpdir(), "asg-projection-underflow-"));
  const path = join(dir, "ledger.db");
  try {
    const s = new SqliteStore(path);
    try {
      s.atomically((tx) => tx.insert(row("pending", { state: "ambiguous", amount: "101" })));
    } finally {
      s.close();
    }
    const damaged = new DatabaseSync(path);
    try {
      damaged.exec("UPDATE signer_totals SET amount='100' WHERE state='ambiguous'");
    } finally {
      damaged.close();
    }
    const reopened = new SqliteStore(path);
    try {
      expect(() => reopened.atomically((tx) => tx.update("pending", { state: "signed" }))).toThrow("negative signer projection");
      expect(reopened.atomically((tx) => tx.get("pending"))).toMatchObject({ state: "ambiguous", amount: "101" });
      // A failed transaction must not create a new signed bucket or leave the failed debit committed.
      expect(reopened.atomically((tx) => tx.signerExposure!(NETWORK, ASSET, NOW, "a"))).toEqual({
        signed: 0n,
        outstanding: 100n,
        daily: 100n,
        lifetime: 100n,
      });
    } finally {
      reopened.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

it("refuses a non-finite projected timestamp before committing the source row", () => {
  const s = new SqliteStore(":memory:");
  try {
    for (const [id, state, createdAt] of [
      ["positive", "signed", Number.POSITIVE_INFINITY],
      ["negative", "ambiguous", Number.NEGATIVE_INFINITY],
    ] as const) {
      expect(() => s.atomically((tx) => tx.insert(row(id, { state, createdAt })))).toThrow("invalid projected spend timestamp");
      expect(s.atomically((tx) => tx.get(id))).toBeUndefined();
    }
    expect(s.atomically((tx) => tx.signerExposure!(NETWORK, ASSET, NOW))).toEqual({
      signed: 0n,
      outstanding: 0n,
      daily: 0n,
      lifetime: 0n,
    });
  } finally {
    s.close();
  }
});
