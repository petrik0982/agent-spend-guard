import {
  mkdtempSync,
  rmSync,
  writeFileSync,
  readFileSync,
  existsSync,
  copyFileSync,
  readdirSync,
  symlinkSync,
  statSync,
  mkdirSync,
} from "node:fs";
import { createHash } from "node:crypto";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { DatabaseSync } from "node:sqlite";
import { privateKeyToAccount, generatePrivateKey } from "viem/accounts";
import { expect, it } from "vitest";
import { SqliteStore } from "../src/store-sqlite.js";
import { SignerService, sha256Hex, type SignerOptions } from "../src/signer/index.js";
import { createSignerBackup, restoreSignerBackup } from "../src/signer/recovery.js";
import { START } from "./specification/signer-model.js";
import { request, typed, assets, payee } from "./specification/fixtures.js";

const key = "recovery-fixture-key-".repeat(3);
function fixture(dir: string) {
  const account = privateKeyToAccount(generatePrivateKey());
  const path = join(dir, "ledger.db"),
    audit = join(dir, "audit.jsonl");
  const policy = {
    assets: [
      {
        network: "eip155:84532",
        asset: assets[0],
        symbol: "UNIT",
        decimals: 0,
        maxPerPayment: "1",
        dailyBudget: "1",
        totalBudget: "1",
        domainName: "Mock token",
        domainVersion: "1",
      },
    ],
    allowedPayTo: [payee],
  };
  const opts: Omit<SignerOptions, "store" | "auditPath"> = {
    account,
    production: true,
    keyProtection: "external",
    walletPolicy: policy,
    agents: { a: { tokenSha256: sha256Hex("agent"), policy } },
    adminTokenSha256: sha256Hex("admin"),
    auditKey: key,
    now: () => START,
  };
  const input = typed(request(1, { amount: 1 }), START);
  input.message.from = account.address;
  return { path, audit, opts, input };
}
it("recovers a halted signer after source disk loss, refuses nonce replay and preserves exhausted lifetime cap", async () => {
  const dir = mkdtempSync(join(tmpdir(), "asg-backup-"));
  try {
    const f = fixture(dir);
    let store = new SqliteStore(f.path);
    const signer = new SignerService({ ...f.opts, store, auditPath: f.audit, auditMaxBytes: 4096 });
    await signer.signTypedData("a", f.input);
    for (let i = 0; i < 12; i++) {
      signer.halt("rotation exercise");
      signer.resume();
    }
    signer.halt("maintenance");
    store.close();
    const backup = join(dir, "backup"),
      restored = join(dir, "restored");
    const anchor = createSignerBackup(f.path, f.audit, backup, key);
    rmSync(f.path);
    const auditFiles = readdirSync(dir).filter((name) => name.startsWith("audit.jsonl"));
    expect(auditFiles.length).toBeGreaterThan(1);
    for (const name of auditFiles) rmSync(join(dir, name)); // simulate loss of active and rotated audit files
    restoreSignerBackup(backup, restored, anchor, anchor.head, key);
    store = new SqliteStore(join(restored, "ledger.db"));
    try {
      const service = new SignerService({ ...f.opts, store, auditPath: join(restored, "audit.jsonl"), auditCheckpoint: anchor.head });
      expect(service.haltedReason()).toBe("maintenance");
      await expect(service.signTypedData("a", f.input)).rejects.toMatchObject({ code: "HALTED" });
      service.resume();
      await expect(service.signTypedData("a", f.input)).rejects.toMatchObject({ code: "NONCE_REUSED" });
      const next = typed(request(2, { amount: 1 }), START);
      next.message.from = f.opts.account.address;
      await expect(service.signTypedData("a", next)).rejects.toMatchObject({ code: "OVER_DAILY_BUDGET" });
    } finally {
      store.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
it("rejects rollback, tampered or truncated backup bytes, bad audit key, projection drift and existing destination", async () => {
  const dir = mkdtempSync(join(tmpdir(), "asg-backup-negative-"));
  try {
    const f = fixture(dir);
    const store = new SqliteStore(f.path);
    const svc = new SignerService({ ...f.opts, store, auditPath: f.audit });
    await svc.signTypedData("a", f.input);
    expect(() => createSignerBackup(f.path, f.audit, join(dir, "running"), key)).toThrow("halted");
    svc.halt();
    const backup = join(dir, "backup");
    const anchor = createSignerBackup(f.path, f.audit, backup, key); // WAL may coexist; no writer is active
    svc.resume();
    svc.halt("new checkpoint");
    const latest = svc.audit.head;
    store.close();
    expect(() => restoreSignerBackup(backup, join(dir, "stale"), anchor, latest, key)).toThrow("roll back");
    expect(() => restoreSignerBackup(backup, backup, anchor, anchor.head, key)).toThrow();
    expect(() => restoreSignerBackup(backup, join(dir, "wrong-key"), anchor, anchor.head, "x".repeat(32))).toThrow("audit");
    expect(existsSync(join(dir, "wrong-key"))).toBe(false);
    const db = new DatabaseSync(f.path);
    db.exec("UPDATE signer_totals SET amount='0'");
    db.close();
    expect(() => createSignerBackup(f.path, f.audit, join(dir, "bad-projection"), key)).toThrow("projection");
    const ledger = join(backup, "ledger.db"),
      saved = join(dir, "saved");
    copyFileSync(ledger, saved);
    writeFileSync(ledger, readFileSync(ledger).subarray(0, 100));
    expect(() => restoreSignerBackup(backup, join(dir, "truncated"), anchor, anchor.head, key)).toThrow("hash mismatch");
    copyFileSync(saved, ledger);
    const manifest = join(backup, "manifest.json");
    writeFileSync(manifest, readFileSync(manifest, "utf8") + " ");
    expect(() => restoreSignerBackup(backup, join(dir, "tampered"), anchor, anchor.head, key)).toThrow("manifest");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

it("does not commit a partial source row or projection when SQLite actually reports FULL", () => {
  const dir = mkdtempSync(join(tmpdir(), "asg-sqlite-full-"));
  const path = join(dir, "ledger.db");
  const store = new SqliteStore(path);
  try {
    // SQLite's own page limit fault injection, not mocked storage or a filled host disk.
    const db = (store as unknown as { db: DatabaseSync }).db;
    const limit = Number(db.prepare("PRAGMA page_count").get()?.page_count);
    db.exec(`PRAGMA max_page_count=${limit}`);
    const r = {
      id: "oversize",
      createdAt: START,
      expiresAt: START + 60_000,
      state: "signed" as const,
      network: "eip155:84532",
      asset: assets[0],
      amount: "1",
      payTo: payee,
      scheme: "exact",
      host: "a",
      url: "x".repeat(1_000_000),
    };
    expect(() => store.atomically((tx) => tx.insert(r))).toThrow(/full/i);
    expect(store.atomically((tx) => tx.get(r.id))).toBeUndefined();
    expect(store.atomically((tx) => tx.signerExposure!(r.network, r.asset, START).lifetime)).toBe(0n);
    // The connection is usable again after the failed transaction, once capacity is restored.
    db.exec("PRAGMA max_page_count=1073741823");
    store.atomically((tx) => tx.insert({ ...r, url: "https://test.invalid" }));
    expect(store.atomically((tx) => tx.signerExposure!(r.network, r.asset, START).lifetime)).toBe(1n);
  } finally {
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

it("refuses independently inconsistent checkpoint, inventory, and identity even with matching manifest digest", async () => {
  const dir = mkdtempSync(join(tmpdir(), "asg-backup-contract-"));
  const f = fixture(dir);
  const store = new SqliteStore(f.path);
  try {
    const service = new SignerService({ ...f.opts, store, auditPath: f.audit });
    await service.signTypedData("a", f.input);
    service.halt();
    const backup = join(dir, "backup");
    const anchor = createSignerBackup(f.path, f.audit, backup, key);
    const manifestPath = join(backup, "manifest.json");
    const original = readFileSync(manifestPath, "utf8");
    const manifest = JSON.parse(original) as {
      version: number;
      wallet: string;
      head: typeof anchor.head;
      files: { name: string; bytes: number; sha256: string }[];
    };
    // Same sequence with different hash, or same hash with different sequence, must independently fail.
    for (const latest of [
      { ...anchor.head, hash: "f".repeat(64) },
      { ...anchor.head, seq: anchor.head.seq + 1 },
      { ...anchor.head, seq: 0 },
      { ...anchor.head, hash: "x" + anchor.head.hash },
      { ...anchor.head, hash: anchor.head.hash + "x" },
    ]) {
      const dst = join(dir, "checkpoint");
      expect(() => restoreSignerBackup(backup, dst, anchor, latest, key)).toThrow(
        latest.seq === 0 || latest.hash.length !== 64 ? "invalid recovery checkpoint" : "roll back",
      );
      expect(existsSync(dst)).toBe(false);
    }
    type M = typeof manifest;
    const cases: [M, string][] = [
      [{ ...manifest, version: 2 }, "identity"],
      [{ ...manifest, wallet: "0x" + "f".repeat(40) }, "identity"],
      [{ ...manifest, head: { ...manifest.head, seq: manifest.head.seq + 1 } }, "identity"],
      [{ ...manifest, files: [...manifest.files, manifest.files[0]!] }, "inventory"],
      [{ ...manifest, files: manifest.files.filter((f) => f.name !== "ledger.db") }, "incomplete"],
      [{ ...manifest, files: manifest.files.filter((f) => f.name !== "audit.jsonl") }, "incomplete"],
      [{ ...manifest, files: [{ ...manifest.files[0]!, name: "../ledger.db" }, ...manifest.files.slice(1)] }, "inventory"],
      [
        { ...manifest, files: [{ ...manifest.files[0]!, bytes: manifest.files[0]!.bytes + 1 }, ...manifest.files.slice(1)] },
        "hash mismatch",
      ],
      [{ ...manifest, files: [{ ...manifest.files[0]!, sha256: "f".repeat(64) }, ...manifest.files.slice(1)] }, "hash mismatch"],
    ];
    for (const [invalid, reason] of cases) {
      const body = JSON.stringify(invalid);
      writeFileSync(manifestPath, body);
      // Even if a trusted operator retained this malformed manifest's digest, semantic validation must stop it.
      const dst = join(dir, "invalid");
      expect(() =>
        restoreSignerBackup(backup, dst, { ...anchor, manifestSha256: createHash("sha256").update(body).digest("hex") }, anchor.head, key),
      ).toThrow(reason);
      expect(existsSync(dst)).toBe(false);
    }
    writeFileSync(manifestPath, original);
    const restored = join(dir, "valid");
    restoreSignerBackup(backup, restored, anchor, anchor.head, key);
    for (const name of ["ledger.db", "audit.jsonl"]) expect(statSync(join(restored, name)).mode & 0o777).toBe(0o600);
    expect(statSync(restored).mode & 0o777).toBe(0o700);
    // A symlink with identical bytes is not an acceptable backup input.
    const ledger = join(backup, "ledger.db");
    const elsewhere = join(dir, "other.db");
    copyFileSync(ledger, elsewhere);
    rmSync(ledger);
    symlinkSync(elsewhere, ledger);
    expect(() => restoreSignerBackup(backup, join(dir, "symlink"), anchor, anchor.head, key)).toThrow("regular file");
    rmSync(ledger);
    mkdirSync(ledger);
    expect(() => restoreSignerBackup(backup, join(dir, "directory"), anchor, anchor.head, key)).toThrow("regular file");
  } finally {
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

it("refuses an abandoned writer, a missing projection row, and inconsistent ledger identity", async () => {
  const dir = mkdtempSync(join(tmpdir(), "asg-backup-source-"));
  const f = fixture(dir);
  const store = new SqliteStore(f.path);
  try {
    const svc = new SignerService({ ...f.opts, store, auditPath: f.audit });
    await svc.signTypedData("a", f.input);
    svc.halt();
    const dest = join(dir, "backup");
    writeFileSync(f.audit + ".lock", "abandoned");
    expect(() => createSignerBackup(f.path, f.audit, dest, key)).toThrow("writer lock");
    rmSync(f.audit + ".lock");
    expect(() => createSignerBackup(f.path, f.audit, dest, "short")).toThrow("original keyed");
    const db = new DatabaseSync(f.path);
    try {
      db.exec("PRAGMA user_version=3");
      expect(() => createSignerBackup(f.path, f.audit, dest, key)).toThrow("schema v4");
      db.exec("PRAGMA user_version=6");
      db.exec("UPDATE flags SET value='false' WHERE key='signerProduction'");
      expect(() => createSignerBackup(f.path, f.audit, dest, key)).toThrow("strict-profile");
      db.exec("UPDATE flags SET value='true' WHERE key='signerProduction'");
      db.exec("DELETE FROM signer_totals");
      expect(() => createSignerBackup(f.path, f.audit, dest, key)).toThrow("projection is incomplete");
      expect(existsSync(dest)).toBe(false);
    } finally {
      db.close();
    }
  } finally {
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
