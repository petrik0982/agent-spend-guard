import { createHash } from "node:crypto";
import { appendFileSync, existsSync, readFileSync, statSync } from "node:fs";
import type { AuditEntry } from "./types.js";

const GENESIS = "0".repeat(64);

/** JSON with sorted keys so the hash does not depend on property order. */
function canonical(v: unknown): string {
  if (v === null || typeof v !== "object") return JSON.stringify(v) ?? "null";
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  const o = v as Record<string, unknown>;
  return `{${Object.keys(o).sort().filter((k) => o[k] !== undefined).map((k) => `${JSON.stringify(k)}:${canonical(o[k])}`).join(",")}}`;
}

const hashOf = (e: Omit<AuditEntry, "hash">) => createHash("sha256").update(canonical(e)).digest("hex");

/** The log could not be written (full disk, missing directory, permissions) or its last line is damaged. */
export class AuditWriteError extends Error {
  constructor(message: string, options?: { cause?: unknown }) { super(message, options); this.name = "AuditWriteError"; }
}

export interface AuditOptions {
  /** JSON-lines file. Omit to keep the log in memory only. */
  path?: string;
  /** Called with every entry (ship it to your SIEM, Slack, etc.). Errors are swallowed. */
  onEvent?: (e: AuditEntry) => void;
  now?: () => number;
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
  constructor(private opts: AuditOptions = {}) {
    if (opts.path && existsSync(opts.path)) {
      const res = AuditLog.verifyFile(opts.path);
      if (!res.ok) throw new Error(`audit log ${opts.path} is corrupt at line ${res.brokenAtLine}: refusing to continue`);
      const lines = readFileSync(opts.path, "utf8").split("\n").filter(Boolean);
      const last = lines.length ? (JSON.parse(lines[lines.length - 1] as string) as AuditEntry) : undefined;
      if (last) {
        this.seq = last.seq;
        this.prev = last.hash;
      }
    }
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
    if (last && last.seq >= this.seq) { this.seq = last.seq; this.prev = last.hash; }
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
      entry = { ...base, hash: hashOf(base) };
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
    try { this.opts.onEvent?.(entry); } catch { /* a broken sink must not stop payments from being logged */ }
    return entry;
  }
  static verifyEntries(entries: AuditEntry[]): { ok: true } | { ok: false; brokenAtLine: number } {
    let prev = GENESIS;
    let seq = 0;
    for (let i = 0; i < entries.length; i++) {
      const e = entries[i] as AuditEntry;
      const { hash, ...rest } = e;
      if (e.prevHash !== prev || e.seq !== seq + 1 || hashOf(rest) !== hash) return { ok: false, brokenAtLine: i + 1 };
      prev = hash;
      seq = e.seq;
    }
    return { ok: true };
  }
  static verifyFile(path: string) {
    const lines = readFileSync(path, "utf8").split("\n").filter(Boolean);
    const parsed: AuditEntry[] = [];
    for (let i = 0; i < lines.length; i++) {
      try { parsed.push(JSON.parse(lines[i] as string) as AuditEntry); } catch { return { ok: false as const, brokenAtLine: i + 1 }; }
    }
    return AuditLog.verifyEntries(parsed);
  }
}
