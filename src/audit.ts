import { createHash, createHmac } from "node:crypto";
import { appendFileSync, existsSync, readFileSync, statSync } from "node:fs";
import type { AuditEntry } from "./types.js";

const GENESIS = "0".repeat(64);

/** JSON with sorted keys so the hash does not depend on property order. */
function canonical(v: unknown): string {
  if (v === null || typeof v !== "object") return JSON.stringify(v) ?? "null";
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  const o = v as Record<string, unknown>;
  return `{${Object.keys(o)
    .sort()
    .filter((k) => o[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonical(o[k])}`)
    .join(",")}}`;
}

/** Plain SHA-256, or HMAC-SHA-256 when a key is given. The key is never written to the log. */
const hashOf = (e: Omit<AuditEntry, "hash">, key?: Buffer) =>
  (key ? createHmac("sha256", key) : createHash("sha256")).update(canonical(e)).digest("hex");

const MIN_KEY_BYTES = 32;
function toKey(k: string | Uint8Array | undefined): Buffer | undefined {
  if (k === undefined) return undefined;
  const b = typeof k === "string" ? Buffer.from(k, "utf8") : Buffer.from(k);
  if (b.length < MIN_KEY_BYTES)
    throw new Error(`audit key must be at least ${MIN_KEY_BYTES} bytes (for example 32 random bytes as base64url); got ${b.length}`);
  return b;
}

export interface VerifyOptions {
  /** Required to verify a log that was written with a key. */
  key?: string | Uint8Array;
  /**
   * The last known good position, kept somewhere the log's writer cannot reach (another machine, a ticket, a printout).
   * Verification fails if the file no longer contains that entry, which is how a cut-off tail is noticed.
   */
  head?: { seq: number; hash: string };
}

export type VerifyResult = { ok: true } | { ok: false; brokenAtLine: number; reason?: string };

/** The log could not be written (full disk, missing directory, permissions) or its last line is damaged. */
export class AuditWriteError extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "AuditWriteError";
  }
}

export interface AuditOptions {
  /** JSON-lines file. Omit to keep the log in memory only. */
  path?: string;
  /** Called with every entry (ship it to your SIEM, Slack, etc.). Errors are swallowed. */
  onEvent?: (e: AuditEntry) => void;
  now?: () => number;
  /**
   * Secret (at least 32 bytes) that turns the hash chain into an HMAC chain. Without it anyone who can write the file can
   * rewrite all of it and recompute every hash; with it they also need this key. Keep it away from the log file (an
   * environment variable of the process, a secret store). A log written with a key cannot be opened without it.
   */
  key?: string | Uint8Array;
}

/**
 * Append-only log where every entry commits to the previous one (SHA-256 chain).
 * Editing or deleting a line in the middle is detectable with verify().
 * Limits: the chain is an unkeyed SHA-256, so it detects accidental or partial edits but not someone who can rewrite the
 * whole file and recompute every hash. It cannot detect truncation of the tail either: ship entries off-box with onEvent.
 * Use one log file per writing process; concurrent writers re-sync before each append but can still race.
 */
export class AuditLog {
  private seq = 0;
  private prev = GENESIS;
  private size = -1; // file size after our last write; if it differs, another writer appended and we re-sync first
  readonly entries: AuditEntry[] = [];
  private readonly key: Buffer | undefined;
  constructor(private opts: AuditOptions = {}) {
    this.key = toKey(opts.key);
    if (opts.path && existsSync(opts.path)) {
      const res = AuditLog.verifyFile(opts.path, this.key ? { key: this.key } : {});
      if (!res.ok) {
        const hint = this.key
          ? " (or the file was written with a different key or without one)"
          : " (or it was written with an audit key, which must be supplied)";
        throw new Error(`audit log ${opts.path} is corrupt at line ${res.brokenAtLine}${hint}: refusing to continue`);
      }
      const lines = readFileSync(opts.path, "utf8").split("\n").filter(Boolean);
      const last = lines.length ? (JSON.parse(lines[lines.length - 1] as string) as AuditEntry) : undefined;
      if (last) {
        this.seq = last.seq;
        this.prev = last.hash;
      }
    }
  }
  /** Position of the newest entry. Store it somewhere else and pass it to verifyFile(..., { head }) later to detect a cut-off tail. */
  get head(): { seq: number; hash: string } {
    return { seq: this.seq, hash: this.prev };
  }

  private resyncFromFile(): void {
    const path = this.opts.path;
    if (!path || !existsSync(path)) return;
    const size = statSync(path).size;
    if (size === this.size) return;
    const lines = readFileSync(path, "utf8").split("\n").filter(Boolean);
    let last: AuditEntry | undefined;
    try {
      last = lines.length ? (JSON.parse(lines[lines.length - 1] as string) as AuditEntry) : undefined;
    } catch (cause) {
      // A write that was cut short (power loss, disk full) leaves half a line. Appending after it would hide the damage
      // inside the chain, so stop and let a human look at the file.
      throw new AuditWriteError(`audit log ${path} ends in a damaged line; repair or move the file before continuing`, { cause });
    }
    if (last && last.seq >= this.seq) {
      this.seq = last.seq;
      this.prev = last.hash;
    }
  }
  /**
   * Add one entry. Throws AuditWriteError if it could not be stored; in that case nothing is remembered in memory
   * either, so the chain in memory and the chain on disk never disagree about what was written.
   */
  append(event: string, data: Record<string, unknown> = {}): AuditEntry {
    let entry: AuditEntry;
    try {
      this.resyncFromFile();
      const base = { seq: this.seq + 1, ts: new Date((this.opts.now ?? Date.now)()).toISOString(), event, data, prevHash: this.prev };
      entry = { ...base, hash: hashOf(base, this.key) };
      if (this.opts.path) {
        appendFileSync(this.opts.path, JSON.stringify(entry) + "\n", { mode: 0o600 });
        this.size = statSync(this.opts.path).size;
      }
    } catch (e) {
      this.size = -1; // whatever happened to the file, look at it again before the next attempt
      if (e instanceof AuditWriteError) throw e;
      throw new AuditWriteError(`audit log could not be written: ${e instanceof Error ? e.message : String(e)}`, { cause: e });
    }
    this.seq = entry.seq;
    this.prev = entry.hash;
    this.entries.push(entry);
    if (this.entries.length > 10_000) this.entries.shift();
    try {
      this.opts.onEvent?.(entry);
    } catch {
      /* a broken sink must not stop payments from being logged */
    }
    return entry;
  }
  static verifyEntries(entries: AuditEntry[], opts: VerifyOptions = {}): VerifyResult {
    const key = toKey(opts.key);
    let prev = GENESIS;
    let seq = 0;
    for (let i = 0; i < entries.length; i++) {
      const e = entries[i] as AuditEntry;
      const { hash, ...rest } = e;
      if (e.prevHash !== prev || e.seq !== seq + 1 || hashOf(rest, key) !== hash) return { ok: false, brokenAtLine: i + 1 };
      prev = hash;
      seq = e.seq;
    }
    if (opts.head) {
      const at = entries[opts.head.seq - 1];
      if (!at || at.hash !== opts.head.hash)
        return {
          ok: false,
          brokenAtLine: entries.length + 1,
          reason: `entry ${opts.head.seq} is missing or different: the tail of the log was cut off or rewritten`,
        };
    }
    return { ok: true };
  }
  static verifyFile(path: string, opts: VerifyOptions = {}): VerifyResult {
    const lines = readFileSync(path, "utf8").split("\n").filter(Boolean);
    const parsed: AuditEntry[] = [];
    for (let i = 0; i < lines.length; i++) {
      try {
        parsed.push(JSON.parse(lines[i] as string) as AuditEntry);
      } catch {
        return { ok: false, brokenAtLine: i + 1 };
      }
    }
    return AuditLog.verifyEntries(parsed, opts);
  }
}
