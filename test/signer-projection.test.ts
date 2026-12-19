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
