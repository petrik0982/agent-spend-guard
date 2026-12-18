import { DatabaseSync } from "node:sqlite";
import type { SpendRecord } from "./types.js";

export interface StoreTx {
  insert(r: SpendRecord): void;
  update(id: string, patch: Partial<Pick<SpendRecord, "state" | "txHash" | "amount" | "expiresAt">>): void;
  get(id: string): SpendRecord | undefined;
  /** All records created at or after `sinceMs`, oldest first. Pass 0 for everything. */
  since(sinceMs: number): SpendRecord[];
}

export interface SpendStore {
  /** Run `fn` as one atomic unit: no other writer may interleave between its reads and writes. */
  atomically<T>(fn: (tx: StoreTx) => T): T;
  getFlag(key: string): string | undefined;
  setFlag(key: string, value: string | undefined): void;
  close?(): void;
}

export class MemoryStore implements SpendStore {
  private rows = new Map<string, SpendRecord>();
  private flags = new Map<string, string>();
  atomically<T>(fn: (tx: StoreTx) => T): T {
    // Node runs this synchronously, so nothing can interleave.
    return fn({
      insert: (r) => void this.rows.set(r.id, { ...r }),
      update: (id, patch) => {
        const r = this.rows.get(id);
        if (r) Object.assign(r, patch);
      },
      get: (id) => {
        const r = this.rows.get(id);
        return r ? { ...r } : undefined;
      },
      since: (ms) => [...this.rows.values()].filter((r) => r.createdAt >= ms).sort((a, b) => a.createdAt - b.createdAt).map((r) => ({ ...r })),
    });
  }
  getFlag(k: string) { return this.flags.get(k); }
  setFlag(k: string, v: string | undefined) { v === undefined ? this.flags.delete(k) : this.flags.set(k, v); }
}

/** Durable store. Uses BEGIN IMMEDIATE so several processes sharing one file cannot overspend together. */
export class SqliteStore implements SpendStore {
  private db: DatabaseSync;
  constructor(path: string) {
    this.db = new DatabaseSync(path);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA busy_timeout = 5000;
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
      insert: (r) => void db.prepare("INSERT INTO spends VALUES (?,?,?,?,?,?,?,?,?,?,?,?)").run(r.id, r.createdAt, r.expiresAt, r.state, r.network, r.asset, r.amount, r.payTo, r.scheme, r.host, r.url, r.txHash ?? null),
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
