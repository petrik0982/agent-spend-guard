import type { DatabaseSync, StatementSync } from "node:sqlite";
import { prepareSql } from "./sqlite-statement.js";
import { DAY_MS, toUsdMicro, type HistoryMetrics, type ResolvedPolicy } from "./policy.js";
import type { SignerExposure } from "./store.js";
import type { PaymentInput, SpendRecord } from "./types.js";

// Keep arbitrary precision in canonical decimal text. No SQLite SUM(amount), floating-point or int64 arithmetic.
const HOUR = 3_600_000;
const FOREVER = Number.MIN_SAFE_INTEGER;
const projected = (state: string) => state === "signed" || state === "settled";
const unresolved = (state: string) => state === "signing" || state === "ambiguous";
type AmountRow = { amount: string; state: string; n?: number };
const sum = (rows: Iterable<AmountRow>) => {
  let signed = 0n,
    settled = 0n;
  for (const r of rows) {
    const amount = BigInt(r.amount) * BigInt(r.n ?? 1);
    if (r.state === "signed") signed += amount;
    else settled += amount;
  }
  return { signed, settled };
};

/** An exact read projection of retained signed/settled records, updated within the same SQLite transaction.
 * Hour buckets accelerate whole windows; the strict first partial hour is always evaluated from source rows.
 * Unfinished and expiring states are never compressed away or forgotten.
 */
export class SignerLedger {
  private read: StatementSync;
  private write: StatementSync;
  private queries = new Map<string, StatementSync>();
  constructor(private readonly db: DatabaseSync) {
    this.read = prepareSql(db, "SELECT amount FROM signer_totals WHERE network=? AND asset=? AND host=? AND state=? AND bucket=?");
    this.write = prepareSql(
      db,
      "INSERT INTO signer_totals VALUES (?,?,?,?,?,?) ON CONFLICT(network,asset,host,state,bucket) DO UPDATE SET amount=excluded.amount",
    );
  }
  static migrate(db: DatabaseSync) {
    db.exec(`
      CREATE TABLE signer_totals (
        network TEXT NOT NULL, asset TEXT NOT NULL, host TEXT NOT NULL, state TEXT NOT NULL,
        bucket INTEGER NOT NULL, amount TEXT NOT NULL, PRIMARY KEY(network,asset,host,state,bucket)
      ) WITHOUT ROWID;
      CREATE INDEX signer_totals_window ON signer_totals(network,asset,bucket);
      CREATE INDEX spends_signer_scope ON spends(network,lower(asset),state,created_at,host);
      CREATE INDEX spends_signer_agent ON spends(host,network,lower(asset),state,created_at);
      CREATE INDEX spends_host_created ON spends(host,created_at);
      CREATE INDEX spends_duplicate ON spends(network,lower(asset),lower(pay_to),amount,created_at);
    `);
    const ledger = new SignerLedger(db);
    for (const r of prepareSql(
      db,
      "SELECT network, asset, host, state, amount, created_at FROM spends WHERE state IN ('signed','settled')",
    ).iterate()) {
      ledger.change(
        {
          network: String(r.network),
          asset: String(r.asset),
          host: String(r.host),
          state: String(r.state) as SpendRecord["state"],
          amount: String(r.amount),
          createdAt: Number(r.created_at),
        },
        1n,
      );
    }
  }
  /** v6: exact lifetime-only unresolved exposure plus an index for bounded per-agent checks. */
  static migrateOutstanding(db: DatabaseSync) {
    db.exec("CREATE INDEX spends_unresolved_agent ON spends(host) WHERE state IN ('signing','ambiguous')");
    const ledger = new SignerLedger(db);
    for (const r of prepareSql(
      db,
      "SELECT network,asset,host,state,amount,created_at FROM spends WHERE state IN ('signing','ambiguous')",
    ).iterate()) {
      ledger.change(
        {
          network: String(r.network),
          asset: String(r.asset),
          host: String(r.host),
          state: String(r.state) as SpendRecord["state"],
          amount: String(r.amount),
          createdAt: Number(r.created_at),
        },
        1n,
      );
    }
  }
  change(r: Pick<SpendRecord, "network" | "asset" | "host" | "state" | "amount" | "createdAt">, direction: bigint) {
    if (!projected(r.state) && !unresolved(r.state)) return;
    if (!Number.isFinite(r.createdAt)) throw new Error("invalid projected spend timestamp");
    for (const bucket of unresolved(r.state) ? [FOREVER] : [FOREVER, Math.floor(r.createdAt / HOUR)]) {
      const key = [r.network, r.asset.toLowerCase(), r.host, r.state, bucket] as const;
      const old = this.read.get(...key) as { amount: string } | undefined;
      const next = BigInt(old?.amount ?? "0") + direction * BigInt(r.amount);
      if (next < 0n) throw new Error("negative signer projection");
      this.write.run(...key, next.toString());
    }
  }
  private statement(sql: string) {
    let p = this.queries.get(sql);
    if (!p) {
      p = prepareSql(this.db, sql);
      this.queries.set(sql, p);
    }
    return p;
  }
  exposure(network: string, asset: string, now: number, agent?: string): SignerExposure {
    asset = asset.toLowerCase();
    const cutoff = now - DAY_MS;
    const boundary = Math.floor(cutoff / HOUR);
    const scope = agent === undefined ? "" : " AND host=?";
    const args = agent === undefined ? [] : [agent];
    const totals = (clause: string, bound: number, states = "('signed','settled')") =>
      sum(
        this.statement(
          "SELECT amount,state FROM signer_totals WHERE network=? AND asset=? AND state IN " + states + " AND " + clause + scope,
        ).iterate(network, asset, bound, ...args) as Iterable<AmountRow>,
      );
    const whole = totals("bucket>?", Math.max(boundary, FOREVER));
    const forever = totals("bucket=?", FOREVER);
    // Read the shorter side of the partial hour; subtract excluded amounts from the exact bucket
    // if the cutoff lies in its first half. Group identical amounts without integer SUM or lost precision.
    const early = cutoff - boundary * HOUR < HOUR / 2;
    const edgeRows = sum(
      this.statement(
        "SELECT amount,state,count(*) AS n FROM spends WHERE network=? AND lower(asset)=? AND state IN ('signed','settled') AND " +
          (early ? "created_at>=? AND created_at<=?" : "created_at>? AND created_at<?") +
          scope +
          " GROUP BY amount,state",
      ).iterate(network, asset, ...(early ? [boundary * HOUR, cutoff] : [cutoff, (boundary + 1) * HOUR]), ...args) as Iterable<AmountRow>,
    );
    const bucket = early ? totals("bucket=?", boundary) : undefined;
    const edge = bucket ? { signed: bucket.signed - edgeRows.signed, settled: bucket.settled - edgeRows.settled } : edgeRows;
    const outstanding = totals("bucket=?", FOREVER, "('signing','ambiguous')").settled;
    let expiringDaily = 0n,
      expiringTotal = 0n;
    for (const r of this.statement(
      "SELECT amount,state,created_at,expires_at FROM spends WHERE network=? AND lower(asset)=? AND state IN ('reserved','disputed')" +
        scope,
    ).iterate(network, asset, ...args)) {
      const amount = BigInt(String(r.amount));
      if (now < Number(r.expires_at)) {
        expiringTotal += amount;
        if (Number(r.created_at) > cutoff) expiringDaily += amount;
      }
    }
    const signed = whole.signed + edge.signed;
    return {
      signed,
      outstanding,
      daily: signed + whole.settled + edge.settled + outstanding + expiringDaily,
      lifetime: forever.signed + forever.settled + outstanding + expiringTotal,
    };
  }
  metrics(policy: ResolvedPolicy, input: PaymentInput, now: number, agent?: string): HistoryMetrics {
    const scope = agent === undefined ? "" : " AND host=?";
    const args = agent === undefined ? [] : [agent];
    const asset = input.asset.toLowerCase();
    let candidate: SignerExposure | undefined;
    const exposure = () => (candidate ??= this.exposure(input.network, asset, now, agent));
    return {
      daily: () => exposure().daily,
      total: () => exposure().lifetime,
      globalDailyUsd: () =>
        policy.assets.reduce((total, a) => {
          if (a.decimals <= 6)
            return (
              total +
              toUsdMicro(
                (a.network === input.network && a.asset.toLowerCase() === asset
                  ? exposure()
                  : this.exposure(a.network, a.asset, now, agent)
                ).daily,
                a.decimals,
              )
            );
          // Rounding UP is per payment, not per bucket: preserve exact semantics for high-precision assets.
          for (const r of this.statement(
            "SELECT amount,count(*) AS n FROM spends WHERE network=? AND lower(asset)=? AND (state IN ('signing','ambiguous') OR (created_at>? AND (state IN ('signed','settled') OR (state IN ('reserved','disputed') AND expires_at>?))))" +
              scope +
              " GROUP BY amount",
          ).iterate(a.network, a.asset, now - DAY_MS, now, ...args))
            total += toUsdMicro(BigInt(String(r.amount)), a.decimals) * BigInt(Number(r.n));
          return total;
        }, 0n),
      lastMinute: () =>
        Number(
          this.statement("SELECT count(*) AS n FROM spends WHERE created_at>? AND state!='failed'" + scope).get(now - 60_000, ...args)?.n,
        ),
      duplicate: () =>
        this.statement(
          "SELECT 1 AS found FROM spends WHERE network=? AND lower(asset)=? AND lower(pay_to)=? AND amount=? AND created_at>? AND state!='failed'" +
            scope +
            " LIMIT 1",
        ).get(input.network, asset, input.payTo.toLowerCase(), input.amount, now - policy.duplicateWindowSeconds * 1000, ...args) !==
        undefined,
      knownPayee: () =>
        this.statement("SELECT 1 AS found FROM spends WHERE lower(pay_to)=? AND state='settled'" + scope + " LIMIT 1").get(
          input.payTo.toLowerCase(),
          ...args,
        ) !== undefined,
    };
  }
}
