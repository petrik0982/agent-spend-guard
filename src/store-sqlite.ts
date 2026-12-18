import { DatabaseSync } from "node:sqlite";
import type { SpendStore, StoreTx } from "./store.js";
import type { SpendRecord } from "./types.js";

/*
 * Kept out of the package root on purpose (audit item P5). `node:sqlite` is still marked experimental: loading it
 * prints a warning and, before Node 22.13, fails outright without a flag. Anyone who only needs the in-memory
 * store should not pay for that, so this module is reached through its own entry point:
 *   import { SqliteStore } from "@petrik0982/agent-spend-guard/sqlite";
 */

/** Durable store. Uses BEGIN IMMEDIATE so several processes sharing one file cannot overspend together. */
export class SqliteStore implements SpendStore {
  private db: DatabaseSync;
  constructor(path: string) {
    this.db = new DatabaseSync(path);
    // Setting busy_timeout first helps, but SQLite still answers "locked" at once in a few start-up situations (for
    // example while another process is switching the file to WAL), because waiting there could deadlock. So the
    // one-time set-up is retried for a few seconds. Only "locked/busy" errors are retried; everything else throws.
    const deadline = Date.now() + 5000;
    for (let attempt = 0; ; attempt++) {
      try {
        this.initialise();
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
    // Reading the mode needs no lock; only switch when the file is not in WAL yet.
    const mode = (this.db.prepare("PRAGMA journal_mode").get() as { journal_mode: string }).journal_mode;
    if (mode.toLowerCase() !== "wal") this.db.exec("PRAGMA journal_mode = WAL");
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
  private row(r: Record<string, unknown>): SpendRecord {
    const rec: SpendRecord = {
      id: r.id as string, createdAt: Number(r.created_at), expiresAt: Number(r.expires_at), state: r.state as SpendRecord["state"],
      network: r.network as string, asset: r.asset as string, amount: r.amount as string, payTo: r.pay_to as string,
      scheme: r.scheme as string, host: r.host as string, url: r.url as string,
    };
    if (r.tx_hash) rec.txHash = r.tx_hash as string;
    return rec;
  }
  atomically<T>(fn: (tx: StoreTx) => T): T {
    const db = this.db;
    const tx: StoreTx = {
      insert: (r) => void db.prepare("INSERT INTO spends (id, created_at, expires_at, state, network, asset, amount, pay_to, scheme, host, url, tx_hash) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)").run(r.id, r.createdAt, r.expiresAt, r.state, r.network, r.asset, r.amount, r.payTo, r.scheme, r.host, r.url, r.txHash ?? null),
      update: (id, p) => {
        const cur = tx.get(id);
        if (!cur) return;
        const n = { ...cur, ...p };
        db.prepare("UPDATE spends SET state=?, tx_hash=?, amount=?, expires_at=? WHERE id=?").run(n.state, n.txHash ?? null, n.amount, n.expiresAt, id);
      },
      get: (id) => {
        const r = db.prepare("SELECT * FROM spends WHERE id=?").get(id);
        return r ? this.row(r as Record<string, unknown>) : undefined;
      },
      since: (ms) => db.prepare("SELECT * FROM spends WHERE created_at>=? ORDER BY created_at").all(ms).map((r) => this.row(r as Record<string, unknown>)),
    };
    db.exec("BEGIN IMMEDIATE");
    try {
      const out = fn(tx);
      db.exec("COMMIT");
      return out;
    } catch (e) {
      db.exec("ROLLBACK");
      throw e;
    }
  }
  getFlag(k: string) {
    const r = this.db.prepare("SELECT value FROM flags WHERE key=?").get(k) as { value: string } | undefined;
    return r?.value;
  }
  setFlag(k: string, v: string | undefined) {
    if (v === undefined) this.db.prepare("DELETE FROM flags WHERE key=?").run(k);
    else this.db.prepare("INSERT INTO flags(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value").run(k, v);
  }
  close() { this.db.close(); }
}
