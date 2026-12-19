import { createHash, createHmac } from "node:crypto";
import {
  closeSync,
  existsSync,
  fsyncSync,
  openSync,
  readFileSync,
  readSync,
  readdirSync,
  renameSync,
  rmSync,
  statSync,
  truncateSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { basename, dirname, join } from "node:path";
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
  /**
   * Flush every entry to the disk before `append` returns (fsync). On by default: the write-ahead entries
   * (`payment_reserved`, `sign_authorized`) are what lets a crash be reconstructed, and an entry that only reached the
   * operating system's cache can vanish in a power cut after a signature has left. Turn it off only for tests and benchmarks.
   */
  fsync?: boolean;
  /**
   * Start a new file when the current one reaches this size. The old file is renamed `<path>.<seq of its last entry>` and the
   * new one begins with a `log_rotated` entry that continues the same hash chain, so nothing can be dropped unnoticed
   * between files (see `AuditLog.verifyRotated`). Omit for a single, ever-growing file.
   */
  maxBytes?: number;
  /** Fail closed if a second writer or abandoned lock is present. */
  singleWriter?: boolean;
  /** Previously persisted or externally trusted checkpoint. */
  expectedHead?: { seq: number; hash: string };
}

/** Entry that starts every file after a rotation. It carries the chain on: its `seq` and `prevHash` follow the old file. */
export const ROTATED_EVENT = "log_rotated";

/** Last line of a file, read from the end in chunks: O(line), not O(file). Returns undefined for an empty file. */
function lastLine(path: string): { text: string; complete: boolean } | undefined {
  const fd = openSync(path, "r");
  try {
    const size = statSync(path).size;
    if (size === 0) return undefined;
    let chunk = 64 * 1024;
    for (;;) {
      const len = Math.min(chunk, size);
      const buf = Buffer.alloc(len);
      readSync(fd, buf, 0, len, size - len);
      const text = buf.toString("utf8");
      const complete = text.endsWith("\n");
      const body = complete ? text.slice(0, -1) : text;
      const nl = body.lastIndexOf("\n");
      if (nl >= 0 || len === size) return { text: nl >= 0 ? body.slice(nl + 1) : body, complete };
      chunk *= 4; // a line longer than the chunk: look further back
    }
  } finally {
    closeSync(fd);
  }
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
  private inode = -1;
  private mtime = -1;
  private size = -1; // file size after our last write; if it differs, another writer appended and we re-sync first
  readonly entries: AuditEntry[] = [];
  private readonly key: Buffer | undefined;
  constructor(private opts: AuditOptions = {}) {
    this.opts = { ...opts };
    this.key = toKey(opts.key);
    if (opts.maxBytes !== undefined && (!Number.isInteger(opts.maxBytes) || opts.maxBytes < 4096))
      throw new Error("audit maxBytes must be an integer of at least 4096");
    const path = opts.path;
    if (path) {
      if (opts.singleWriter && existsSync(`${path}.lock`)) throw new Error("audit writer lock exists; inspect before recovery");
      this.finishInterruptedRotation(path);
      if (!existsSync(dirname(path)) && opts.expectedHead && opts.expectedHead.seq > 0)
        throw new Error("audit checkpoint history is missing");
      if (existsSync(dirname(path))) {
        const res = AuditLog.verifyRotated(path, {
          ...(this.key ? { key: this.key } : {}),
          ...(opts.expectedHead ? { head: opts.expectedHead } : {}),
        });
        if (!res.ok) {
          const hint = this.key
            ? " (or the file was written with a different key or without one)"
            : " (or it was written with an audit key, which must be supplied)";
          throw new Error(`audit log ${path} is corrupt at line ${res.brokenAtLine}${hint}: refusing to continue`);
        }
        const last = existsSync(path) ? lastLine(path) : undefined;
        if (last) {
          const e = JSON.parse(last.text) as AuditEntry;
          this.seq = e.seq;
          this.prev = e.hash;
        }
        if (existsSync(path)) this.rememberFile(path);
      }
    }
  }
  /** Position of the newest entry. Store it somewhere else and pass it to verifyFile(..., { head }) later to detect a cut-off tail. */
  get head(): { seq: number; hash: string } {
    return { seq: this.seq, hash: this.prev };
  }

  /**
   * A rotation is two renames. If the process died between them the active file is missing and `<path>.next` holds the new
   * one: finish the job, otherwise a fresh chain would start from nothing and the break would go unnoticed.
   */
  private finishInterruptedRotation(path: string): void {
    const next = `${path}.next`;
    if (!existsSync(path) && existsSync(next)) {
      renameSync(next, path);
      this.syncDir(path);
    }
  }

  private resyncFromFile(): void {
    const path = this.opts.path;
    if (!path) return;
    if (!existsSync(path)) {
      if (this.seq > 0) throw new AuditWriteError("audit active file is missing");
      return;
    }
    const stat = statSync(path);
    if (stat.size === this.size && stat.ino === this.inode && stat.mtimeMs === this.mtime) return;
    try {
      if (this.size >= 0 && stat.size > this.size && stat.ino === this.inode) {
        // Verify just the newly appended suffix from our last known head, not the entire log on every writer handoff.
        const fd = openSync(path, "r");
        let tail: string;
        try {
          const bytes = Buffer.alloc(stat.size - this.size);
          if (readSync(fd, bytes, 0, bytes.length, this.size) !== bytes.length) throw new Error("short audit read");
          tail = bytes.toString("utf8");
        } finally {
          closeSync(fd);
        }
        if (!tail.endsWith("\n")) throw new Error("no newline at the end");
        let seq = this.seq;
        let prev = this.prev;
        for (const line of tail.trimEnd().split("\n")) {
          const { hash, ...entry } = JSON.parse(line) as AuditEntry;
          if (entry.seq !== seq + 1 || entry.prevHash !== prev || hashOf(entry, this.key) !== hash) throw new Error("invalid audit suffix");
          seq = entry.seq;
          prev = hash;
        }
        this.seq = seq;
        this.prev = prev;
      } else {
        const verified = AuditLog.verifyRotated(path, { ...(this.key ? { key: this.key } : {}), ...(this.seq ? { head: this.head } : {}) });
        if (!verified.ok) throw new Error(verified.reason ?? "audit history is corrupt");
        const l = lastLine(path);
        if (l) {
          const entry = JSON.parse(l.text) as AuditEntry;
          this.seq = entry.seq;
          this.prev = entry.hash;
        }
      }
      this.rememberFile(path);
    } catch (cause) {
      throw new AuditWriteError(`audit log ${path} ends in a damaged line or history; repair or move the file before continuing`, {
        cause,
      });
    }
  }

  private rememberFile(path: string): void {
    const stat = statSync(path);
    this.size = stat.size;
    this.inode = stat.ino;
    this.mtime = stat.mtimeMs;
  }

  /** One line, one write call, then fsync: a crash leaves either the whole line or (at worst) a torn last line. */
  private writeLine(path: string, line: string, flags: "a" | "w"): void {
    const fd = openSync(path, flags, 0o600);
    try {
      if (writeSync(fd, line) !== Buffer.byteLength(line)) throw new AuditWriteError("short audit write");
      if (this.opts.fsync !== false) fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
  }

  private build(event: string, data: Record<string, unknown>): AuditEntry {
    const base = {
      seq: this.seq + 1,
      ts: new Date((this.opts.now ?? Date.now)()).toISOString(),
      event,
      data: JSON.parse(JSON.stringify(data)) as Record<string, unknown>,
      prevHash: this.prev,
    };
    return { ...base, hash: hashOf(base, this.key) };
  }

  private commit(entry: AuditEntry): void {
    this.seq = entry.seq;
    this.prev = entry.hash;
    this.entries.push(structuredClone(entry));
    if (this.entries.length > 10_000) this.entries.shift();
  }

  /** Move the full file aside and start the next one with a marker that carries the chain on. */
  private rotate(path: string): AuditEntry {
    const aside = `${path}.${this.seq}`;
    if (existsSync(aside)) throw new AuditWriteError(`audit rotation target ${aside} already exists; refusing to overwrite it`);
    const marker = this.build(ROTATED_EVENT, { previousFile: basename(aside), previousSeq: this.seq });
    const next = `${path}.next`;
    this.writeLine(next, JSON.stringify(marker) + "\n", "w"); // 1: the new file exists, complete, under a temporary name
    renameSync(path, aside); // 2: the old one is out of the way
    renameSync(next, path); // 3: the new one takes its place
    this.syncDir(path);
    this.commit(marker);
    this.rememberFile(path);
    return marker;
  }

  private syncDir(path: string): void {
    if (this.opts.fsync === false) return;
    try {
      const fd = openSync(dirname(path), "r");
      try {
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
    } catch (error) {
      if (process.platform !== "win32") throw error;
    }
  }

  /**
   * Add one entry. Throws AuditWriteError if it could not be stored; in that case nothing is remembered in memory
   * either, so the chain in memory and the chain on disk never disagree about what was written.
   */
  append(event: string, data: Record<string, unknown> = {}): AuditEntry {
    let entry: AuditEntry;
    let lock: string | undefined;
    try {
      if (this.opts.path && this.opts.singleWriter) {
        const name = `${this.opts.path}.lock`;
        const fd = openSync(name, "wx", 0o600);
        lock = name;
        try {
          writeFileSync(fd, String(process.pid));
        } finally {
          closeSync(fd);
        }
      }
      this.resyncFromFile();
      const path = this.opts.path;
      if (path && this.opts.maxBytes !== undefined && existsSync(path) && statSync(path).size >= this.opts.maxBytes) {
        const m = this.rotate(path);
        this.fire(m);
      }
      entry = this.build(event, data);
      if (path) {
        const fresh = !existsSync(path);
        this.writeLine(path, JSON.stringify(entry) + "\n", "a");
        if (fresh) this.syncDir(path);
        this.rememberFile(path);
      }
    } catch (e) {
      this.size = -1; // whatever happened to the file, look at it again before the next attempt
      if (e instanceof AuditWriteError) throw e;
      throw new AuditWriteError(`audit log could not be written: ${e instanceof Error ? e.message : String(e)}`, { cause: e });
    } finally {
      if (lock) rmSync(lock);
    }
    this.commit(entry);
    this.fire(entry);
    return entry;
  }

  private fire(entry: AuditEntry): void {
    try {
      this.opts.onEvent?.(structuredClone(entry));
    } catch {
      /* a broken sink must not stop payments from being logged */
    }
  }

  /**
   * Operator action after a crash that tore the last line: move the damaged tail into `<path>.torn-<n>` and leave a log that
   * verifies again. Only an unterminated or unparsable LAST line is touched; damage anywhere else is not repairable here.
   * Returns what was moved, or undefined if there was nothing to repair.
   */
  static repairTail(path: string): { movedBytes: number; to: string } | undefined {
    const text = readFileSync(path, "utf8");
    const cut = text.lastIndexOf("\n", text.length - 2) + 1; // start of the last line
    const tail = text.slice(cut);
    const terminated = tail.endsWith("\n");
    let parses = true;
    try {
      JSON.parse(terminated ? tail.slice(0, -1) : tail);
    } catch {
      parses = false;
    }
    if (terminated && parses) return undefined;
    if (!terminated && parses) {
      // a complete entry that only lacks its newline: add it rather than lose the entry
      writeFileSync(path, text + "\n");
      return { movedBytes: 0, to: path };
    }
    let n = 1;
    while (existsSync(`${path}.torn-${n}`)) n++;
    const to = `${path}.torn-${n}`;
    writeFileSync(to, tail, { mode: 0o600 });
    truncateSync(path, Buffer.byteLength(text.slice(0, cut)));
    return { movedBytes: Buffer.byteLength(tail), to };
  }

  static verifyEntries(entries: AuditEntry[], opts: VerifyOptions = {}): VerifyResult {
    const key = toKey(opts.key);
    let prev = GENESIS;
    let seq = 0;
    // a file that begins with a rotation marker continues a chain that started in an earlier file
    const first = entries[0];
    if (first && first.event === ROTATED_EVENT && first.seq > 1) {
      prev = first.prevHash;
      seq = first.seq - 1;
    }
    const firstSeq = seq + 1;
    for (let i = 0; i < entries.length; i++) {
      const e = entries[i] as AuditEntry;
      if (!e || typeof e !== "object") return { ok: false, brokenAtLine: i + 1 };
      const { hash, ...rest } = e;
      if (e.prevHash !== prev || e.seq !== seq + 1 || hashOf(rest, key) !== hash) return { ok: false, brokenAtLine: i + 1 };
      prev = hash;
      seq = e.seq;
    }
    if (opts.head && !(opts.head.seq === 0 && opts.head.hash === GENESIS && firstSeq === 1)) {
      const at = entries[opts.head.seq - firstSeq];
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
    const contents = readFileSync(path, "utf8");
    if (contents && !contents.endsWith("\n")) return { ok: false, brokenAtLine: contents.split("\n").length };
    const lines = contents.split("\n").filter(Boolean);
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

  /**
   * Verify the active file and every rotated file next to it as ONE chain: each file on its own, and each file must start
   * exactly where the previous one ended. A missing or swapped middle file is found here, not by verifyFile on a single file.
   */
  static verifyRotated(path: string, opts: VerifyOptions = {}): VerifyResult {
    const dir = dirname(path);
    const base = basename(path);
    const rotated = readdirSync(dir)
      .map((f) => ({ f, m: new RegExp(`^${base.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\.(\\d+)$`).exec(f) }))
      .filter((x): x is { f: string; m: RegExpExecArray } => x.m !== null)
      .map((x) => ({ file: join(dir, x.f), last: Number(x.m[1]) }))
      .sort((a, b) => a.last - b.last);
    const files = [...rotated.map((r) => r.file), path];
    let expectPrev = GENESIS;
    let expectSeq = 0;
    let headSeen = !opts.head || (opts.head.seq === 0 && opts.head.hash === GENESIS);
    for (let i = 0; i < files.length; i++) {
      const f = files[i] as string;
      if (!existsSync(f) || statSync(f).size === 0) {
        if (rotated.length === 0) continue;
        return { ok: false, brokenAtLine: 0, reason: `missing or empty audit segment: ${basename(f)}` };
      }
      const r = AuditLog.verifyFile(f, opts.key !== undefined ? { key: opts.key } : {});
      if (!r.ok) return { ok: false, brokenAtLine: r.brokenAtLine, reason: `${basename(f)}: ${r.reason ?? "chain broken"}` };
      const lines = readFileSync(f, "utf8").split("\n").filter(Boolean);
      const firstE = JSON.parse(lines[0] as string) as AuditEntry;
      const lastE = JSON.parse(lines[lines.length - 1] as string) as AuditEntry;
      if (firstE.prevHash !== expectPrev || firstE.seq !== expectSeq + 1)
        return {
          ok: false,
          brokenAtLine: 1,
          reason: `${basename(f)} does not continue the previous file: a file is missing or was replaced`,
        };
      if (i < rotated.length && (rotated[i] as { last: number }).last !== lastE.seq)
        return {
          ok: false,
          brokenAtLine: lines.length,
          reason: `${basename(f)} is named for entry ${(rotated[i] as { last: number }).last} but ends at ${lastE.seq}`,
        };
      if (opts.head && opts.head.seq >= firstE.seq && opts.head.seq <= lastE.seq) {
        const at = JSON.parse(lines[opts.head.seq - firstE.seq]!) as AuditEntry;
        headSeen = at.hash === opts.head.hash;
      }
      expectPrev = lastE.hash;
      expectSeq = lastE.seq;
    }
    if (opts.head && !headSeen)
      return {
        ok: false,
        brokenAtLine: 0,
        reason: `recorded audit head ${opts.head.seq} is missing or different`,
      };
    return { ok: true };
  }
}
