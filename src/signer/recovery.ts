/** Offline backup / restore for stopped, halted strict-profile signers. Does not initialize a signer or invoke a key. */
import { DatabaseSync } from "node:sqlite";
import { createHash } from "node:crypto";
import {
  chmodSync,
  closeSync,
  copyFileSync,
  existsSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { AuditLog } from "../audit.js";

export interface RecoveryHead {
  seq: number;
  hash: string;
}
export interface RecoveryAnchor {
  wallet: string;
  head: RecoveryHead;
  manifestSha256: string;
}
type FileDigest = { name: string; bytes: number; sha256: string };
type Manifest = { version: 1; wallet: string; head: RecoveryHead; files: FileDigest[] };
const hashPattern = /^[a-f0-9]{64}$/;
function head(value: unknown): RecoveryHead {
  if (
    !value ||
    typeof value !== "object" ||
    !("seq" in value) ||
    !("hash" in value) ||
    typeof value.seq !== "number" ||
    !Number.isSafeInteger(value.seq) ||
    value.seq <= 0 ||
    typeof value.hash !== "string" ||
    !hashPattern.test(value.hash)
  )
    throw new Error("invalid recovery checkpoint");
  return { seq: value.seq, hash: value.hash };
}
function same(a: RecoveryHead, b: RecoveryHead) {
  return a.seq === b.seq && a.hash === b.hash;
}
function sync(path: string) {
  const fd = openSync(path, "r");
  try {
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}
function digest(path: string): Omit<FileDigest, "name"> {
  const st = lstatSync(path);
  if (!st.isFile() || st.isSymbolicLink()) throw new Error("recovery input must be a regular file");
  const fd = openSync(path, "r");
  const buf = Buffer.allocUnsafe(1024 * 1024),
    hash = createHash("sha256");
  let bytes = 0;
  try {
    for (let n; (n = readSync(fd, buf, 0, buf.length, null)) > 0;) {
      hash.update(buf.subarray(0, n));
      bytes += n;
    }
  } finally {
    closeSync(fd);
  }
  if (bytes !== st.size) throw new Error("file changed while hashing");
  return { bytes, sha256: hash.digest("hex") };
}
function copied(source: string, dest: string) {
  digest(source);
  copyFileSync(source, dest);
  chmodSync(dest, 0o600);
  sync(dest);
}
function readHead(path: string, auditKey: string, expected: RecoveryHead) {
  if (!AuditLog.verifyRotated(path, { key: auditKey, head: expected }).ok) throw new Error("audit history or checkpoint invalid");
  const raw = readFileSync(path, "utf8").trimEnd();
  if (!raw) throw new Error("missing active audit history");
  const last = head(JSON.parse(raw.slice(raw.lastIndexOf("\n") + 1)));
  if (!same(last, expected)) throw new Error("audit and ledger heads differ");
}

/** Offline cross-check against the authoritative rows, independent of online projection code. */
function verifyProjection(db: DatabaseSync, version: number) {
  const sums = new Map<string, bigint>();
  const states = version >= 6 ? "('signed','settled','signing','ambiguous')" : "('signed','settled')";
  for (const r of db.prepare("SELECT network,asset,host,state,created_at,amount FROM spends WHERE state IN " + states).iterate()) {
    const amount = BigInt(String(r.amount));
    if (amount < 0n) throw new Error("negative source amount");
    for (const b of r.state === "signing" || r.state === "ambiguous"
      ? [Number.MIN_SAFE_INTEGER]
      : [Number.MIN_SAFE_INTEGER, Math.floor(Number(r.created_at) / 3_600_000)]) {
      const k = JSON.stringify([r.network, String(r.asset).toLowerCase(), r.host, r.state, b]);
      sums.set(k, (sums.get(k) ?? 0n) + amount);
    }
  }
  for (const r of db.prepare("SELECT network,asset,host,state,bucket,amount FROM signer_totals").iterate()) {
    const k = JSON.stringify([r.network, r.asset, r.host, r.state, r.bucket]);
    if (BigInt(String(r.amount)) !== (sums.get(k) ?? 0n)) throw new Error("signer projection differs from source");
    sums.delete(k);
  }
  if ([...sums.values()].some((v) => v !== 0n)) throw new Error("signer projection is incomplete");
}
function inspect(path: string) {
  const db = new DatabaseSync(path, { readOnly: true });
  try {
    const version = db.prepare("PRAGMA user_version").get()?.user_version;
    if (version !== 4 && version !== 5 && version !== 6) throw new Error("backup requires schema v4, v5 or v6");
    if (
      db
        .prepare("PRAGMA integrity_check")
        .all()
        .some((r) => Object.values(r)[0] !== "ok")
    )
      throw new Error("SQLite integrity check failed");
    const flag = (key: string) => db.prepare("SELECT value FROM flags WHERE key=?").get(key)?.value;
    const wallet = flag("signerWallet");
    if (
      typeof wallet !== "string" ||
      !/^0x[a-f0-9]{40}$/.test(wallet) ||
      flag("signerProduction") !== "true" ||
      typeof flag("halted") !== "string"
    )
      throw new Error("backup requires a halted strict-profile signer");
    const saved = flag("auditCheckpoint");
    if (typeof saved !== "string") throw new Error("ledger lacks audit checkpoint");
    verifyProjection(db, version);
    return { wallet, head: head(JSON.parse(saved)) };
  } finally {
    db.close();
  }
}
function protectedDirectory(path: string, fn: () => void) {
  mkdirSync(path, { mode: 0o700 }); // never overwrite an existing directory
  try {
    fn();
    sync(path);
    sync(dirname(resolve(path)));
  } catch (e) {
    rmSync(path, { recursive: true, force: true });
    throw e;
  }
}
const auditName = /^audit\.jsonl(?:\.[0-9]+)?$/;
const fileName = (name: string) => name === "ledger.db" || auditName.test(name);
function auditFiles(path: string) {
  const base = basename(path);
  const start = base + ".";
  const names = readdirSync(dirname(path)).filter((f) => f === base || (f.startsWith(start) && /^\d+$/.test(f.slice(start.length))));
  return names.map((f) => ({ source: join(dirname(path), f), name: "audit.jsonl" + f.slice(base.length) }));
}

/** Halt and completely stop all signer processes before calling. VACUUM INTO includes committed WAL data. */
export function createSignerBackup(ledgerPath: string, auditPath: string, destination: string, auditKey: string): RecoveryAnchor {
  if (auditKey.length < 32) throw new Error("recovery requires the original keyed audit secret");
  if (existsSync(auditPath + ".lock")) throw new Error("audit writer lock exists; stop the signer and investigate");
  const before = inspect(ledgerPath);
  readHead(auditPath, auditKey, before.head);
  let anchor!: RecoveryAnchor;
  protectedDirectory(destination, () => {
    const snapshot = join(destination, "ledger.db");
    const source = new DatabaseSync(ledgerPath, { readOnly: true });
    try {
      source.prepare("VACUUM INTO ?").run(snapshot);
    } finally {
      source.close();
    }
    chmodSync(snapshot, 0o600);
    sync(snapshot);
    const state = inspect(snapshot);
    if (state.wallet !== before.wallet || !same(state.head, before.head)) throw new Error("source changed during backup");
    for (const f of auditFiles(auditPath)) copied(f.source, join(destination, f.name));
    readHead(join(destination, "audit.jsonl"), auditKey, state.head);
    const after = inspect(ledgerPath);
    if (after.wallet !== state.wallet || !same(after.head, state.head) || existsSync(auditPath + ".lock"))
      throw new Error("source changed during backup");
    const manifest: Manifest = {
      version: 1,
      wallet: state.wallet,
      head: state.head,
      files: readdirSync(destination)
        .sort()
        .map((name) => ({ name, ...digest(join(destination, name)) })),
    };
    const body = JSON.stringify(manifest);
    const manifestPath = join(destination, "manifest.json");
    writeFileSync(manifestPath, body, { mode: 0o600, flag: "wx" });
    sync(manifestPath);
    anchor = { wallet: state.wallet, head: state.head, manifestSha256: createHash("sha256").update(body).digest("hex") };
  });
  return anchor;
}

/** Require an independently retained anchor AND latest trusted audit head, never take them from the backup directory. */
export function restoreSignerBackup(
  source: string,
  destination: string,
  anchor: RecoveryAnchor,
  latest: RecoveryHead,
  auditKey: string,
): void {
  if (auditKey.length < 32 || !hashPattern.test(anchor.manifestSha256) || !same(head(anchor.head), head(latest)))
    throw new Error("backup would roll back the latest trusted checkpoint");
  const path = join(source, "manifest.json");
  if (digest(path).sha256 !== anchor.manifestSha256) throw new Error("backup manifest differs from trusted anchor");
  const manifest = JSON.parse(readFileSync(path, "utf8")) as Manifest;
  if (
    manifest.version !== 1 ||
    manifest.wallet !== anchor.wallet ||
    !same(head(manifest.head), head(latest)) ||
    !Array.isArray(manifest.files)
  )
    throw new Error("backup identity mismatch");
  const names = new Set<string>();
  for (const file of manifest.files) {
    if (typeof file.name !== "string" || !fileName(file.name) || names.has(file.name)) throw new Error("invalid backup file inventory");
    names.add(file.name);
    const d = digest(join(source, file.name));
    if (d.bytes !== file.bytes || d.sha256 !== file.sha256) throw new Error("backup file hash mismatch");
  }
  if (!names.has("ledger.db") || !names.has("audit.jsonl")) throw new Error("backup is incomplete");
  protectedDirectory(destination, () => {
    for (const file of manifest.files) {
      const dst = join(destination, file.name);
      copied(join(source, file.name), dst);
      if (digest(dst).sha256 !== file.sha256) throw new Error("restored bytes differ");
    }
    const result = inspect(join(destination, "ledger.db"));
    if (result.wallet !== anchor.wallet || !same(result.head, latest)) throw new Error("restored ledger checkpoint mismatch");
    readHead(join(destination, "audit.jsonl"), auditKey, latest);
    // Leave persisted halt intact. No key use, epoch change, repair or resume here.
  });
}
