import { createHash } from "node:crypto";
import { appendFileSync, existsSync, readFileSync } from "node:fs";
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
 * Note: a hash chain cannot detect truncation of the tail; ship entries off-box with onEvent for that.
 */
export class AuditLog {
  private seq = 0;
  private prev = GENESIS;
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
  append(event: string, data: Record<string, unknown> = {}): AuditEntry {
    const base = { seq: this.seq + 1, ts: new Date((this.opts.now ?? Date.now)()).toISOString(), event, data, prevHash: this.prev };
    const entry: AuditEntry = { ...base, hash: hashOf(base) };
    if (this.opts.path) appendFileSync(this.opts.path, JSON.stringify(entry) + "\n", { mode: 0o600 });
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
