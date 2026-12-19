import { DatabaseSync, type StatementSync } from "node:sqlite";
import { FinancialOutbox, migrateFinancialOutbox } from "./financial-outbox.js";
export type { FinancialBatch, FinancialEvent, FinancialReceipt, FinancialCollector } from "./financial-outbox.js";
import { SignerLedger } from "./signer-ledger.js";
import { prepareSql } from "./sqlite-statement.js";
import { DAY_MS } from "./policy.js";
import { mayUpdate, runStoreTransaction, type SpendStore, type StoreReadTx, type StoreTx } from "./store.js";
import type { SpendRecord } from "./types.js";

/*
 * Kept out of the package root on purpose (audit item P5). `node:sqlite` is still marked experimental: loading it
 * prints a warning and, before Node 22.13, fails outright without a flag. Anyone who only needs the in-memory
 * store should not pay for that, so this module is reached through its own entry point:
 *   import { SqliteStore } from "@petrik0982/agent-spend-guard/sqlite";
 */

/**
 * Version of the table layout, kept in the file itself (`PRAGMA user_version`). Raise it together with a new step in
 * `migrate()`; never edit an old step, files in the field have already passed through it.
 *   0  no version recorded: an empty file, or one made before versions existed (same layout as 1)
 *   1  tables `spends` and `flags`
 *   2  settled totals and chain facts
 *   3  conservative ambiguous reservations
 *   4  indexed exact signer projection
 *   5  opt-in transactional financial outbox
 *   6  exact unresolved liability projection and bounded per-agent index
 */
const SCHEMA_VERSION = 6;

const MIN_PRUNE_AGE_MS = 2 * DAY_MS;

/** Durable store. Uses BEGIN IMMEDIATE so several processes sharing one file cannot overspend together. */
export class SqliteStore implements SpendStore {
  readonly durable: boolean;
  private db: DatabaseSync;
  private signerLedger!: SignerLedger;
  private q!: {
    insert: StatementSync;
    update: StatementSync;
    get: StatementSync;
    since: StatementSync;
    outstanding: StatementSync;
    outstandingAtLeast: StatementSync;
    flagGet: StatementSync;
    flagSet: StatementSync;
    flagDel: StatementSync;
    stale: StatementSync;
    totalGet: StatementSync;
    totalSet: StatementSync;
    payeeAdd: StatementSync;
    payeeGet: StatementSync;
  };
  constructor(private readonly path: string) {
    this.durable = path !== ":memory:" && path !== "";
    this.db = new DatabaseSync(path);
    // Setting busy_timeout first helps, but SQLite still answers "locked" at once in a few start-up situations (for
    // example while another process is switching the file to WAL), because waiting there could deadlock. So the
    // one-time set-up is retried for a few seconds. Only "locked/busy" errors are retried; everything else throws.
    const deadline = Date.now() + 5000;
    for (let attempt = 0; ; attempt++) {
      try {
        this.initialise();
        this.prepare();
        this.signerLedger = new SignerLedger(this.db);
        return;
      } catch (e) {
        const busy = /database is locked|SQLITE_BUSY|busy/i.test(String((e as Error).message));
        if (!busy || Date.now() > deadline) throw e;
        const wait = 10 + Math.floor(Math.random() * 40) * (1 + Math.min(attempt, 5));
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, wait); // synchronous sleep, the constructor cannot await
      }
    }
  }
  private initialise() {
    this.db.exec("PRAGMA busy_timeout = 5000");
    this.db.exec("PRAGMA synchronous = FULL");
    // Reading the mode needs no lock; only switch when the file is not in WAL yet.
    const mode = (prepareSql(this.db, "PRAGMA journal_mode").get() as { journal_mode: string }).journal_mode;
    if (mode.toLowerCase() !== "wal") this.db.exec("PRAGMA journal_mode = WAL");
    this.migrate();
  }

  /**
   * Bring the file to SCHEMA_VERSION, or refuse. A file from a NEWER version is never opened: it may carry rules or
   * columns this code does not know, and ignoring them could mean forgetting spend. Looking is cheap and lock-free;
   * only a file that actually needs a step takes the write lock, and re-reads the version under it, so many processes
   * opening one old file together migrate it exactly once.
   */
  private migrate() {
    const version = () => Number((prepareSql(this.db, "PRAGMA user_version").get() as { user_version: number }).user_version);
    const tooNew = (v: number) =>
      new Error(
        `${this.path} uses store schema version ${v}, but this version of the package only understands up to ${SCHEMA_VERSION}. Upgrade the package; it is not safe to open this file with older code.`,
      );
    let v = version();
    if (v > SCHEMA_VERSION) throw tooNew(v);
    if (v === SCHEMA_VERSION) return;
    this.db.exec("BEGIN IMMEDIATE");
    try {
      v = version();
      if (v > SCHEMA_VERSION) throw tooNew(v);
      if (v < 1) {
        // IF NOT EXISTS: a file made before versions existed already has exactly this layout and keeps its rows.
        this.db.exec(`
          CREATE TABLE IF NOT EXISTS spends (
            id TEXT PRIMARY KEY, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, state TEXT NOT NULL,
            network TEXT NOT NULL, asset TEXT NOT NULL, amount TEXT NOT NULL, pay_to TEXT NOT NULL,
            scheme TEXT NOT NULL, host TEXT NOT NULL, url TEXT NOT NULL, tx_hash TEXT
          );
          CREATE INDEX IF NOT EXISTS spends_created ON spends(created_at);
          CREATE TABLE IF NOT EXISTS flags (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        `);
      }
      if (v < 2) {
        // v2: the facts a chain check needs (nonce, payer, validity), and running totals so that a lifetime budget and the
        // "new recipient" rule no longer read the whole history. The totals are filled from the settled rows that exist now.
        const cols = (prepareSql(this.db, "PRAGMA table_info(spends)").all() as Array<{ name: string }>).map((c) => c.name);
        for (const [name, type] of [
          ["nonce", "TEXT"],
          ["payer", "TEXT"],
          ["valid_until", "INTEGER"],
        ] as const) {
          if (!cols.includes(name)) this.db.exec(`ALTER TABLE spends ADD COLUMN ${name} ${type}`);
        }
        this.db.exec(`
          CREATE TABLE IF NOT EXISTS totals (network TEXT NOT NULL, asset TEXT NOT NULL, amount TEXT NOT NULL, PRIMARY KEY (network, asset));
          CREATE TABLE IF NOT EXISTS payees (pay_to TEXT PRIMARY KEY);
          CREATE INDEX IF NOT EXISTS spends_state ON spends(state);
        `);
        const sums = new Map<string, { network: string; asset: string; sum: bigint }>();
        for (const r of prepareSql(this.db, "SELECT network, asset, amount, pay_to FROM spends WHERE state='settled'").all() as Array<
          Record<string, string>
        >) {
          const k = `${r.network}|${String(r.asset).toLowerCase()}`;
          const e = sums.get(k) ?? { network: String(r.network), asset: String(r.asset).toLowerCase(), sum: 0n };
          e.sum += BigInt(String(r.amount));
          sums.set(k, e);
          prepareSql(this.db, "INSERT OR IGNORE INTO payees(pay_to) VALUES (?)").run(String(r.pay_to).toLowerCase());
        }
        for (const e of sums.values())
          prepareSql(this.db, "INSERT OR REPLACE INTO totals(network, asset, amount) VALUES (?,?,?)").run(
            e.network,
            e.asset,
            e.sum.toString(),
          );
      }
      if (v < 3) {
        // Old versions expired reservations without knowing whether a key operation had completed.
        // Preserve possible exposure on upgrade; older binaries do not understand the new states.
        this.db.exec("UPDATE spends SET state='ambiguous' WHERE state='reserved'");
      }
      if (v < 4) SignerLedger.migrate(this.db);
      if (v < 5) migrateFinancialOutbox(this.db);
      if (v < 6) SignerLedger.migrateOutstanding(this.db);
      this.db.exec(`PRAGMA user_version = ${SCHEMA_VERSION}`);
      this.db.exec("COMMIT");
    } catch (e) {
      try {
        this.db.exec("ROLLBACK");
      } catch {
        /* SQLite may already have rolled back on IOERR/FULL. */
      }
      throw e;
    }
  }

  private prepare() {
    const p = (sql: string) => prepareSql(this.db, sql);
    this.q = {
      insert: p(
        "INSERT INTO spends (id, created_at, expires_at, state, network, asset, amount, pay_to, scheme, host, url, tx_hash, nonce, payer, valid_until) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
      ),
      update: p("UPDATE spends SET state=?, tx_hash=?, amount=?, expires_at=?, nonce=?, payer=?, valid_until=? WHERE id=?"),
      stale: p("SELECT * FROM spends WHERE state IN ('signed','disputed') AND created_at <= ?"),
      totalGet: p("SELECT amount FROM totals WHERE network=? AND asset=?"),
      totalSet: p(
        "INSERT INTO totals(network, asset, amount) VALUES (?,?,?) ON CONFLICT(network, asset) DO UPDATE SET amount=excluded.amount",
      ),
      payeeAdd: p("INSERT OR IGNORE INTO payees(pay_to) VALUES (?)"),
      payeeGet: p("SELECT 1 AS x FROM payees WHERE pay_to=?"),
      get: p("SELECT * FROM spends WHERE id=?"),
      outstanding: p("SELECT * FROM spends WHERE state IN ('signing','ambiguous')"),
      outstandingAtLeast: p("SELECT count(*) AS n FROM (SELECT 1 FROM spends WHERE host=? AND state IN ('signing','ambiguous') LIMIT ?)"),
      since: p("SELECT * FROM spends WHERE created_at>=? ORDER BY created_at"),
      flagGet: p("SELECT value FROM flags WHERE key=?"),
      flagSet: p("INSERT INTO flags(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value"),
      flagDel: p("DELETE FROM flags WHERE key=?"),
    };
  }

  /**
   * Delete records that can no longer matter, and return how many. A record goes only if BOTH its creation and the end of
   * its validity are older than `olderThanMs` (at least 2 days), so nothing that still counts in a 24-hour budget and no
   * nonce of a signature that could still be settled is ever removed.
   *
   * Unresolved signed/disputed records must first be counted in the lifetime totals by the guard's presumeSpent().
   * Keep them here even if ancient: pruning may run before the next payment (or after a long shutdown).
   * In particular, do not prune a signer's database as a history-retention policy; its signed rows carry nonce
   * memory and per-agent lifetime budgets. Not called automatically.
   */
  prune(olderThanMs: number, now: number = Date.now()): number {
    if (!Number.isFinite(olderThanMs) || olderThanMs < MIN_PRUNE_AGE_MS)
      throw new Error("prune: olderThanMs must be at least 2 days (172800000)");
    const cutoff = now - olderThanMs;
    this.db.exec("BEGIN IMMEDIATE");
    try {
      if (this.getFlag("signerWallet") !== undefined) {
        this.db.exec("COMMIT");
        return 0;
      }
      for (const row of prepareSql(this.db, "SELECT * FROM spends WHERE created_at < ? AND expires_at < ? AND state='settled'").iterate(
        cutoff,
        cutoff,
      ))
        this.signerLedger.change(this.row(row), -1n);
      const r = prepareSql(
        this.db,
        "DELETE FROM spends WHERE created_at < ? AND expires_at < ? AND state NOT IN ('signed','disputed','signing','ambiguous')",
      ).run(cutoff, cutoff);
      this.db.exec("COMMIT");
      return Number(r.changes);
    } catch (e) {
      try {
        this.db.exec("ROLLBACK");
      } catch {
        /* SQLite may already have rolled back on IOERR/FULL. */
      }
      throw e;
    }
  }

  private row(r: Record<string, unknown>): SpendRecord {
    const rec: SpendRecord = {
      id: r.id as string,
      createdAt: Number(r.created_at),
      expiresAt: Number(r.expires_at),
      state: r.state as SpendRecord["state"],
      network: r.network as string,
      asset: r.asset as string,
      amount: r.amount as string,
      payTo: r.pay_to as string,
      scheme: r.scheme as string,
      host: r.host as string,
      url: r.url as string,
    };
    if (r.tx_hash) rec.txHash = r.tx_hash as string;
    if (r.nonce) rec.nonce = r.nonce as string;
    if (r.payer) rec.payer = r.payer as string;
    if (r.valid_until !== null && r.valid_until !== undefined) rec.validUntil = Number(r.valid_until);
    return rec;
  }
  atomically<T>(fn: (tx: StoreTx) => T): T {
    return this.transaction(fn, false);
  }
  snapshot<T>(fn: (tx: StoreReadTx) => T): T {
    return this.transaction(
      (tx) =>
        fn({
          signerExposure: (network, asset, now, agent) => tx.signerExposure!(network, asset, now, agent),
          get: (id) => tx.get(id),
          since: (ms) => tx.since(ms),
          outstanding: () => tx.outstanding!(),
          settledTotal: (network, asset) => tx.settledTotal(network, asset),
          isKnownPayee: (payee) => tx.isKnownPayee(payee),
        }),
      true,
    );
  }
  private transaction<T>(fn: (tx: StoreTx) => T, readOnly: boolean): T {
    const db = this.db;
    // A payment is added to the running totals exactly once, inside the transaction that makes it settled.
    const settle = (r: SpendRecord) => {
      const key = [r.network, r.asset.toLowerCase()] as const;
      const row = this.q.totalGet.get(...key) as { amount: string } | undefined;
      this.q.totalSet.run(...key, ((row ? BigInt(row.amount) : 0n) + BigInt(r.amount)).toString());
      this.q.payeeAdd.run(r.payTo.toLowerCase());
    };
    const tx: StoreTx = {
      signerMetrics: (policy, input, now, agent) => this.signerLedger.metrics(policy, input, now, agent),
      signerExposure: (network, asset, now, agent) => this.signerLedger.exposure(network, asset, now, agent),
      insert: (r) => {
        this.q.insert.run(
          r.id,
          r.createdAt,
          r.expiresAt,
          r.state,
          r.network,
          r.asset,
          r.amount,
          r.payTo,
          r.scheme,
          r.host,
          r.url,
          r.txHash ?? null,
          r.nonce ?? null,
          r.payer ?? null,
          r.validUntil ?? null,
        );
        this.signerLedger.change(r, 1n);
        if (r.state === "settled") settle(r);
      },
      update: (id, p) => {
        const cur = tx.get(id);
        if (!cur || !mayUpdate(cur, p)) return;
        const n = { ...cur, ...p };
        this.q.update.run(n.state, n.txHash ?? null, n.amount, n.expiresAt, n.nonce ?? null, n.payer ?? null, n.validUntil ?? null, id);
        this.signerLedger.change(cur, -1n);
        this.signerLedger.change(n, 1n);
        if (cur.state !== "settled" && n.state === "settled") settle(n);
      },
      presumeSpent: (cutoffMs) => {
        const stale = this.q.stale.all(cutoffMs) as Array<Record<string, unknown>>;
        for (const row of stale) {
          const rec = this.row(row);
          this.q.update.run(
            "settled",
            rec.txHash ?? null,
            rec.amount,
            rec.expiresAt,
            rec.nonce ?? null,
            rec.payer ?? null,
            rec.validUntil ?? null,
            rec.id,
          );
          this.signerLedger.change(rec, -1n);
          this.signerLedger.change({ ...rec, state: "settled" }, 1n);
          settle({ ...rec, state: "settled" });
        }
        return stale.length;
      },
      settledTotal: (network, asset) => {
        const r = this.q.totalGet.get(network, asset.toLowerCase()) as { amount: string } | undefined;
        return r ? BigInt(r.amount) : 0n;
      },
      isKnownPayee: (payTo) => this.q.payeeGet.get(payTo.toLowerCase()) !== undefined,
      get: (id) => {
        const r = this.q.get.get(id);
        return r ? this.row(r) : undefined;
      },
      outstanding: () => this.q.outstanding.all().map((r) => this.row(r)),
      signerOutstandingAtLeast: (agent, limit) => Number(this.q.outstandingAtLeast.get(agent, limit)?.n) >= limit,
      since: (ms) => this.q.since.all(ms).map((r) => this.row(r)),
    };
    db.exec(readOnly ? "BEGIN" : "BEGIN IMMEDIATE");
    try {
      const out = runStoreTransaction(fn, tx);
      db.exec("COMMIT");
      return out;
    } catch (e) {
      try {
        db.exec("ROLLBACK");
      } catch {
        /* SQLite may already have rolled back on IOERR/FULL. */
      }
      throw e;
    }
  }
  getFlag(k: string) {
    const r = this.q.flagGet.get(k) as { value: string } | undefined;
    return r?.value;
  }
  setFlag(k: string, v: string | undefined) {
    if (v === undefined) this.q.flagDel.run(k);
    else this.q.flagSet.run(k, v);
  }
  /** Explicit operator opt-in. Once enabled, commits queue transitions until acknowledged. */
  financialOutbox(): FinancialOutbox {
    if (!this.durable) throw new Error("financial outbox requires a durable file");
    return new FinancialOutbox(this.db);
  }
  close() {
    this.db.close();
  }
}
