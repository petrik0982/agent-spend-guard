/**
 * P10: the store file has to survive the package changing under it.
 *
 * Hypotheses
 *  1. A file made before versions existed (no user_version, same tables) opens, keeps every row and gets stamped.
 *  2. A file stamped by a NEWER version is refused and left exactly as it was: opening it could forget spend.
 *  3. Many processes opening one old file together migrate it once and none fails.
 *  4. prune() removes only what can no longer matter, and refuses a retention short enough to hurt.
 */
import { mkdtempSync, rmSync } from "node:fs";
import { spawn } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterEach, describe, expect, it, vi } from "vitest";
import { prepareSql } from "../src/sqlite-statement.js";
import { SqliteStore } from "../src/store-sqlite.js";
import type { SpendRecord } from "../src/types.js";

const dirs: string[] = [];
afterEach(() => dirs.splice(0).forEach((d) => rmSync(d, { recursive: true, force: true })));
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), "mig-"));
  dirs.push(d);
  return d;
};
const DAY = 86_400_000;
const NOW = Date.UTC(2026, 5, 1);

const rec = (id: string, over: Partial<SpendRecord> = {}): SpendRecord => ({
  id,
  createdAt: NOW,
  expiresAt: NOW + 60_000,
  state: "settled",
  network: "eip155:84532",
  asset: "0xasset",
  amount: "1000",
  payTo: "0xpayee",
  scheme: "exact",
  host: "h.example",
  url: "https://h.example/x",
  ...over,
});
const version = (path: string) => {
  const db = new DatabaseSync(path);
  try {
    return Number((db.prepare("PRAGMA user_version").get() as { user_version: number }).user_version);
  } finally {
    db.close();
  }
};

/** The layout every file had before versions existed, written by hand so the test does not depend on current code. */
function legacyFile(path: string, rows = 2) {
  const db = new DatabaseSync(path);
  db.exec(`
    CREATE TABLE spends (
      id TEXT PRIMARY KEY, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, state TEXT NOT NULL,
      network TEXT NOT NULL, asset TEXT NOT NULL, amount TEXT NOT NULL, pay_to TEXT NOT NULL,
      scheme TEXT NOT NULL, host TEXT NOT NULL, url TEXT NOT NULL, tx_hash TEXT
    );
    CREATE INDEX spends_created ON spends(created_at);
    CREATE TABLE flags (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    INSERT INTO flags VALUES ('halted', 'old reason');
  `);
  const ins = db.prepare("INSERT INTO spends VALUES (?,?,?,?,?,?,?,?,?,?,?,?)");
  for (let i = 0; i < rows; i++)
    ins.run(
      `old${i}`,
      Date.now() - 1000 * i,
      Date.now() + 60_000,
      "settled",
      "eip155:84532",
      "0xasset",
      "500",
      "0xpayee",
      "exact",
      "h.example",
      "https://h.example/x",
      null,
    );
  db.close();
}

describe("native statement boundary", () => {
  it.each(["", " \t\n"])("rejects blank SQL before native prepare: %j", (sql) => {
    const db = new DatabaseSync(":memory:");
    try {
      // A guard-removal mutant must fail an assertion, not send a blank statement to older native SQLite.
      const prepare = vi.spyOn(db, "prepare").mockImplementation(() => {
        throw new Error("native prepare must not receive blank SQL");
      });
      expect(() => prepareSql(db, sql)).toThrow("empty SQLite statement");
      expect(prepare).not.toHaveBeenCalled();
    } finally {
      db.close();
    }
  });
  it("uses the actual SQLite statement and preserves bound parameters", () => {
    const db = new DatabaseSync(":memory:");
    try {
      expect(prepareSql(db, "SELECT ? AS amount").get("9007199254740993")).toMatchObject({ amount: "9007199254740993" });
    } finally {
      db.close();
    }
  });
});

describe("schema version", () => {
  it("a new file is stamped with the current version", () => {
    const p = join(tmp(), "a.db");
    new SqliteStore(p).close();
    expect(version(p)).toBe(6);
  });

  it("a file from before versions existed keeps its rows and its flags, and is stamped", () => {
    const p = join(tmp(), "old.db");
    legacyFile(p, 3);
    expect(version(p)).toBe(0);
    const s = new SqliteStore(p);
    expect(
      s
        .atomically((tx) => tx.since(0))
        .map((r) => r.id)
        .sort(),
    ).toEqual(["old0", "old1", "old2"]);
    expect(s.getFlag("halted")).toBe("old reason");
    s.close();
    expect(version(p)).toBe(6);
  });

  it("preserves a legacy unresolved reservation as ambiguous rather than refunding it during migration", () => {
    const path = join(tmp(), "unresolved.db");
    legacyFile(path, 2);
    const db = new DatabaseSync(path);
    db.exec("UPDATE spends SET state='reserved' WHERE id='old0'");
    db.close();
    const store = new SqliteStore(path);
    try {
      expect(store.atomically((tx) => tx.get("old0"))).toMatchObject({ state: "ambiguous", amount: "500" });
      expect(store.atomically((tx) => tx.get("old1"))).toMatchObject({ state: "settled", amount: "500" });
      expect(store.atomically((tx) => tx.outstanding!()).map((r) => r.id)).toEqual(["old0"]);
    } finally {
      store.close();
    }
  });

  it("opens file-backed storage in WAL with full synchronous durability and a bounded busy timeout", () => {
    const store = new SqliteStore(join(tmp(), "durable.db"));
    const memory = new SqliteStore(":memory:");
    const temporary = new SqliteStore("");
    try {
      const db = (store as unknown as { db: DatabaseSync }).db;
      expect(store.durable).toBe(true);
      expect(memory.durable).toBe(false);
      expect(temporary.durable).toBe(false);
      expect(db.prepare("PRAGMA journal_mode").get()).toMatchObject({ journal_mode: "wal" });
      expect(db.prepare("PRAGMA synchronous").get()).toMatchObject({ synchronous: 2 });
      expect(db.prepare("PRAGMA busy_timeout").get()).toMatchObject({ timeout: 5000 });
    } finally {
      store.close();
      memory.close();
      temporary.close();
    }
  });

  it("opening twice changes nothing", () => {
    const p = join(tmp(), "a.db");
    const s = new SqliteStore(p);
    s.atomically((tx) => tx.insert(rec("r1")));
    s.close();
    const t = new SqliteStore(p);
    expect(t.atomically((tx) => tx.get("r1"))?.amount).toBe("1000");
    t.close();
    expect(version(p)).toBe(6);
  });

  it("refuses a file from a newer version and leaves it untouched", () => {
    const p = join(tmp(), "future.db");
    legacyFile(p, 1);
    const db = new DatabaseSync(p);
    db.exec("PRAGMA user_version = 99");
    db.close();
    expect(() => new SqliteStore(p)).toThrow(/schema version 99.*Upgrade the package/s);
    expect(version(p)).toBe(99);
    const check = new DatabaseSync(p);
    expect((check.prepare("SELECT COUNT(*) AS n FROM spends").get() as { n: number }).n).toBe(1);
    check.close();
  });

  it("8 processes opening the same old file together all succeed and it ends at the current version", async () => {
    const p = join(tmp(), "old.db");
    legacyFile(p, 5);
    const startAt = Date.now() + 3000;
    const runs = Array.from(
      { length: 8 },
      () =>
        new Promise<string>((resolve) => {
          const child = spawn(
            process.execPath,
            ["--import", "tsx", join(process.cwd(), "test/support/open-worker.ts"), p, String(startAt)],
            { env: { ...process.env, NODE_NO_WARNINGS: "1" }, stdio: ["ignore", "pipe", "pipe"] },
          );
          let out = "";
          child.stdout.on("data", (b) => (out += b));
          child.on("close", () => resolve(out.trim()));
        }),
    );
    expect(await Promise.all(runs)).toEqual(Array(8).fill("ok"));
    expect(version(p)).toBe(6);
    const s = new SqliteStore(p);
    expect(s.atomically((tx) => tx.since(0))).toHaveLength(5);
    s.close();
  }, 60_000);
});

describe("prune", () => {
  const fixture = () => {
    const s = new SqliteStore(join(tmp(), "p.db"));
    s.atomically((tx) => {
      tx.insert(rec("ancient", { createdAt: NOW - 10 * DAY, expiresAt: NOW - 10 * DAY + 60_000 }));
      tx.insert(rec("recent", { createdAt: NOW - 1 * DAY, expiresAt: NOW - 1 * DAY + 60_000 }));
      // made long ago but valid until recently: its signature could still have been settled, so its nonce must stay
      tx.insert(rec("long-lived", { createdAt: NOW - 10 * DAY, expiresAt: NOW - 1 * DAY }));
      // made recently, already expired is irrelevant: creation is young
      tx.insert(rec("young", { createdAt: NOW - 3_600_000, expiresAt: NOW - 3_000_000 }));
    });
    return s;
  };

  it("removes only records that are old in both senses, and says how many", () => {
    const s = fixture();
    expect(s.prune(3 * DAY, NOW)).toBe(1);
    expect(
      s
        .atomically((tx) => tx.since(0))
        .map((r) => r.id)
        .sort(),
    ).toEqual(["long-lived", "recent", "young"]);
  });

  it("keeps a record that is exactly at the cut-off (the boundary belongs to the record)", () => {
    const s = new SqliteStore(join(tmp(), "b.db"));
    s.atomically((tx) => tx.insert(rec("edge", { createdAt: NOW - 3 * DAY, expiresAt: NOW - 3 * DAY })));
    expect(s.prune(3 * DAY, NOW)).toBe(0);
    s.atomically((tx) => tx.insert(rec("past", { createdAt: NOW - 3 * DAY - 1, expiresAt: NOW - 3 * DAY - 1 })));
    expect(s.prune(3 * DAY, NOW)).toBe(1);
  });

  it("is idempotent", () => {
    const s = fixture();
    s.prune(3 * DAY, NOW);
    expect(s.prune(3 * DAY, NOW)).toBe(0);
  });

  it("does not touch what the 24-hour budget still reads", () => {
    const s = fixture();
    const before = s.atomically((tx) => tx.since(NOW - DAY)).map((r) => r.id);
    s.prune(2 * DAY, NOW);
    expect(s.atomically((tx) => tx.since(NOW - DAY)).map((r) => r.id)).toEqual(before);
  });

  it.each([0, -1, DAY, 2 * DAY - 1, Number.NaN, Number.POSITIVE_INFINITY])("refuses a retention of %s ms", (bad) => {
    const s = fixture();
    expect(() => s.prune(bad, NOW)).toThrow(/at least 2 days/);
    expect(s.atomically((tx) => tx.since(0))).toHaveLength(4);
  });
});
