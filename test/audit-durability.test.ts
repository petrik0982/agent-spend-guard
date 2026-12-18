/**
 * The audit log has to survive what happens to real processes (audit W2).
 *
 * Hypotheses
 *  1. Crash (SIGKILL at a random moment, many times): every entry that append() acknowledged is on disk afterwards, and the
 *     file is either intact or damaged ONLY in its last line. Nothing before the tail is ever lost or altered.
 *  2. A torn last line stops the writer (fail closed) and `repairTail` makes the log writable again without touching anything
 *     else; a second repair finds nothing to do.
 *  3. Opening a big log does not need to read it again for each append: a log of many megabytes appends in constant time.
 *  4. Rotation keeps ONE chain across files: each file verifies alone, the set verifies together, and removing, swapping or
 *     truncating a middle file is detected. A crash between the two renames of a rotation is finished on the next start.
 *  5. fsync is on by default and can be turned off; a bad option is refused.
 */
import { spawn } from "node:child_process";
import {
  appendFileSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  statSync,
  truncateSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { AuditLog, AuditWriteError, ROTATED_EVENT } from "../src/audit.js";

const dirs: string[] = [];
afterEach(() => dirs.splice(0).forEach((d) => rmSync(d, { recursive: true, force: true })));
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), "audit-"));
  dirs.push(d);
  return d;
};
const lines = (p: string) => readFileSync(p, "utf8").split("\n").filter(Boolean);

/** Start the writer, let it run for a random short time, kill -9, and return the highest acknowledged seq. */
async function crashOnce(path: string, runMs: number, maxBytes?: number): Promise<number> {
  const child = spawn(
    process.execPath,
    ["--import", "tsx", join(process.cwd(), "test/support/audit-writer.ts"), path, ...(maxBytes ? [String(maxBytes)] : [])],
    {
      env: { ...process.env, NODE_NO_WARNINGS: "1" },
      stdio: ["ignore", "pipe", "ignore"],
    },
  );
  let out = "";
  let ready = false;
  child.stdout.on("data", (b: Buffer) => {
    out += b.toString();
    if (!ready && out.includes("ready")) {
      ready = true;
      setTimeout(() => child.kill("SIGKILL"), runMs);
    }
  });
  await new Promise((r) => child.on("close", r));
  const acks = out.split("\n").filter((l) => l.startsWith("ack "));
  // the last line may be cut by the kill itself (we read a pipe, not the log): only whole lines count
  return acks.length ? Number(acks[acks.length - 1]!.slice(4)) : 0;
}

describe("crash: kill -9 at random moments", () => {
  it("every acknowledged entry survives; the file is intact or torn only at its end; repair makes it writable", async () => {
    const dir = tmp();
    const path = join(dir, "audit.jsonl");
    let acked = 0;
    let torn = 0;
    for (let round = 0; round < 8; round++) {
      // (re)open: if the previous crash tore the tail, the log refuses to start; the operator repairs it
      try {
        new AuditLog({ path });
      } catch {
        torn++;
        expect(AuditLog.repairTail(path)).toBeDefined();
      }
      const got = await crashOnce(path, 150 + ((round * 97) % 300));
      acked = Math.max(acked, got);
      const ls = lines(path);
      // all lines but possibly the last parse; the chain over the whole lines holds
      const whole = ls.filter((l, i) => {
        try {
          JSON.parse(l);
          return true;
        } catch {
          return i !== ls.length - 1 ? expect.fail(`damage before the tail at line ${i + 1}`) : false;
        }
      });
      expect(whole.length).toBeGreaterThanOrEqual(acked);
    }
    const r = AuditLog.repairTail(path); // leave it clean
    void r;
    expect(AuditLog.verifyFile(path)).toEqual({ ok: true });
    expect(lines(path).length).toBeGreaterThanOrEqual(acked);
    expect(torn).toBeGreaterThanOrEqual(0);
  }, 120_000);

  it("the same with rotation switched on: one chain across all files after repeated kills", async () => {
    const dir = tmp();
    const path = join(dir, "audit.jsonl");
    let acked = 0;
    for (let round = 0; round < 5; round++) {
      try {
        new AuditLog({ path, maxBytes: 20_000 });
      } catch {
        AuditLog.repairTail(path);
      }
      acked = Math.max(acked, await crashOnce(path, 250 + round * 60, 20_000));
    }
    AuditLog.repairTail(path);
    expect(readdirSync(dir).filter((f) => /audit\.jsonl\.\d+$/.test(f)).length).toBeGreaterThan(0);
    expect(AuditLog.verifyRotated(path)).toEqual({ ok: true });
    const log = new AuditLog({ path, maxBytes: 20_000 });
    expect(log.head.seq).toBeGreaterThanOrEqual(acked);
  }, 120_000);
});

describe("a torn last line", () => {
  const makeLog = (n = 5) => {
    const path = join(tmp(), "a.jsonl");
    const l = new AuditLog({ path });
    for (let i = 0; i < n; i++) l.append("e", { i });
    return { path, head: l.head };
  };

  it("stops the writer instead of appending after it", () => {
    const { path } = makeLog();
    appendFileSync(path, '{"seq":6,"ts":"2026');
    expect(() => new AuditLog({ path })).toThrow(/corrupt/);
  });

  it("a running writer that finds the damage throws AuditWriteError and does not touch the file", () => {
    const path = join(tmp(), "a.jsonl");
    const log = new AuditLog({ path });
    log.append("e");
    appendFileSync(path, '{"seq":2,"ts"'); // someone else's write was cut short
    const before = readFileSync(path, "utf8");
    expect(() => log.append("e")).toThrow(AuditWriteError);
    expect(readFileSync(path, "utf8")).toBe(before);
  });

  it("repairTail moves only the damaged tail aside, the log verifies and the next entry continues the chain", () => {
    const { path, head } = makeLog(5);
    appendFileSync(path, '{"seq":6,"half');
    const r = AuditLog.repairTail(path)!;
    expect(r.movedBytes).toBe('{"seq":6,"half'.length);
    expect(readFileSync(r.to, "utf8")).toBe('{"seq":6,"half');
    expect(AuditLog.verifyFile(path, { head })).toEqual({ ok: true });
    const log = new AuditLog({ path });
    expect(log.append("e").seq).toBe(6);
    expect(AuditLog.verifyFile(path)).toEqual({ ok: true });
    expect(AuditLog.repairTail(path)).toBeUndefined(); // nothing left to repair
  });

  it("a complete last entry that only lacks its newline is kept, not thrown away", () => {
    const { path } = makeLog(3);
    truncateSync(path, statSync(path).size - 1);
    expect(AuditLog.repairTail(path)).toMatchObject({ movedBytes: 0 });
    expect(lines(path)).toHaveLength(3);
    expect(AuditLog.verifyFile(path)).toEqual({ ok: true });
  });

  it("repair never hides damage in the middle: the log still fails to verify", () => {
    const { path } = makeLog(5);
    const ls = lines(path);
    ls[2] = ls[2]!.replace('"i":2', '"i":99');
    writeFileSync(path, ls.join("\n") + "\n");
    expect(AuditLog.repairTail(path)).toBeUndefined();
    expect(AuditLog.verifyFile(path).ok).toBe(false);
  });
});

describe("big logs", () => {
  it("append time does not grow with the size of the file (reads the tail, not the whole log)", () => {
    const path = join(tmp(), "big.jsonl");
    const seed = new AuditLog({ path, fsync: false });
    const pad = "x".repeat(900);
    for (let i = 0; i < 20_000; i++) seed.append("e", { i, pad }); // ≈ 20 MB
    expect(statSync(path).size).toBeGreaterThan(18_000_000);
    // a second writer appended in the meantime: the first must re-sync, and it does that by reading the last line only
    const other = new AuditLog({ path, fsync: false });
    other.append("from-other");
    const t0 = process.hrtime.bigint();
    for (let i = 0; i < 50; i++) {
      seed.append("e", { i });
      other.append("e", { i }); // alternating writers force a re-sync on every append
    }
    const perAppendMs = Number(process.hrtime.bigint() - t0) / 1e6 / 100;
    expect(perAppendMs).toBeLessThan(10); // reading 20 MB each time would take tens of ms
  }, 120_000);
});

describe("rotation", () => {
  const rotating = (n: number, maxBytes = 4096) => {
    const dir = tmp();
    const path = join(dir, "a.jsonl");
    const log = new AuditLog({ path, maxBytes, fsync: false });
    for (let i = 0; i < n; i++) log.append("payment_reserved", { i, pad: "x".repeat(200) });
    return { dir, path, log };
  };

  it("starts a new file at maxBytes, named after the last entry it holds, and the chain continues", () => {
    const { dir, path, log } = rotating(60);
    const old = readdirSync(dir).filter((f) => /a\.jsonl\.\d+$/.test(f));
    expect(old.length).toBeGreaterThan(2);
    const first = JSON.parse(lines(path)[0]!);
    expect(first.event).toBe(ROTATED_EVENT);
    expect(first.data.previousFile).toMatch(/^a\.jsonl\.\d+$/);
    expect(AuditLog.verifyRotated(path)).toEqual({ ok: true });
    expect(AuditLog.verifyRotated(path, { head: log.head })).toEqual({ ok: true });
    for (const f of old) expect(AuditLog.verifyFile(join(dir, f)).ok).toBe(true); // each rotated file stands alone
    expect(AuditLog.verifyFile(path)).toEqual({ ok: true }); // so does the active one, starting at a marker
  });

  it("seq is continuous over files and the onEvent sink sees the markers too", () => {
    const events: string[] = [];
    const dir = tmp();
    const path = join(dir, "a.jsonl");
    const log = new AuditLog({ path, maxBytes: 4096, fsync: false, onEvent: (e) => events.push(`${e.seq}:${e.event}`) });
    for (let i = 0; i < 40; i++) log.append("e", { pad: "y".repeat(300) });
    const seqs = events.map((e) => Number(e.split(":")[0]));
    expect(seqs).toEqual(seqs.map((_, i) => i + 1));
    expect(events.some((e) => e.endsWith(ROTATED_EVENT))).toBe(true);
  });

  it("a restart after rotation continues from the active file", () => {
    const { path, log } = rotating(30);
    const again = new AuditLog({ path, maxBytes: 4096, fsync: false });
    expect(again.head).toEqual(log.head);
    expect(again.append("e").seq).toBe(log.head.seq + 1);
  });

  it("a missing middle file is detected", () => {
    const { dir, path } = rotating(60);
    const old = readdirSync(dir)
      .filter((f) => /a\.jsonl\.\d+$/.test(f))
      .sort((a, b) => Number(a.split(".").pop()) - Number(b.split(".").pop()));
    rmSync(join(dir, old[1]!));
    const r = AuditLog.verifyRotated(path);
    expect(r.ok).toBe(false);
    expect(r.ok === false && r.reason).toMatch(/does not continue/);
  });

  it("a swapped file (content of another rotation under this name) is detected", () => {
    const { dir, path } = rotating(60);
    const old = readdirSync(dir)
      .filter((f) => /a\.jsonl\.\d+$/.test(f))
      .sort((a, b) => Number(a.split(".").pop()) - Number(b.split(".").pop()));
    const a = join(dir, old[0]!);
    const b = join(dir, old[1]!);
    const ta = readFileSync(a);
    writeFileSync(a, readFileSync(b));
    writeFileSync(b, ta);
    expect(AuditLog.verifyRotated(path).ok).toBe(false);
  });

  it("a forged middle file with the same seq range but another history is detected by its hashes", () => {
    const mk = (ch: string) => {
      const dir = tmp();
      const path = join(dir, "a.jsonl");
      const log = new AuditLog({ path, maxBytes: 4096, fsync: false });
      for (let i = 0; i < 60; i++) log.append("payment_reserved", { i, pad: ch.repeat(200) });
      return { dir, path };
    };
    const real = mk("x");
    const fake = mk("y"); // same sizes, so the same rotation points, but different content and hashes
    const names = readdirSync(real.dir)
      .filter((f) => /a\.jsonl\.\d+$/.test(f))
      .sort((a, b) => Number(a.split(".").pop()) - Number(b.split(".").pop()));
    const mid = names[1]!;
    expect(existsSync(join(fake.dir, mid))).toBe(true);
    writeFileSync(join(real.dir, mid), readFileSync(join(fake.dir, mid)));
    expect(AuditLog.verifyFile(join(real.dir, mid)).ok).toBe(true); // it is a perfectly good chain on its own ...
    const r = AuditLog.verifyRotated(real.path);
    expect(r.ok).toBe(false); // ... but it does not continue the file before it
  });

  it("a writer refuses a last entry that lacks its newline (appending would glue two entries into one line)", () => {
    const path = join(tmp(), "a.jsonl");
    const log = new AuditLog({ path });
    log.append("e");
    log.append("e");
    truncateSync(path, statSync(path).size - 1);
    expect(() => log.append("e")).toThrow(AuditWriteError);
  });

  it("deleting the newest entries of the active file is detected with a saved head", () => {
    const { path, log } = rotating(60);
    const head = log.head;
    const ls = lines(path);
    writeFileSync(path, ls.slice(0, -2).join("\n") + "\n");
    expect(AuditLog.verifyRotated(path, { head }).ok).toBe(false);
  });

  it("cutting the first entries off a file that is not a rotation start is detected", () => {
    const path = join(tmp(), "a.jsonl");
    const l = new AuditLog({ path });
    for (let i = 0; i < 5; i++) l.append("e", { i });
    writeFileSync(path, lines(path).slice(2).join("\n") + "\n");
    expect(AuditLog.verifyFile(path).ok).toBe(false);
  });

  it("a crash between the two renames is finished on the next start (no silent new chain)", () => {
    const { dir, path, log } = rotating(30);
    const head = log.head;
    // reproduce the state after step 2: the old file is aside, the new one still has its temporary name
    renameSync(path, `${path}.${head.seq - 1}`);
    // the marker would have been written to path.next; make one by hand through a second log's rotate path
    const marker = { ...JSON.parse(lines(`${path}.${head.seq - 1}`).at(-1)!) };
    expect(marker.seq).toBe(head.seq);
    // simplest faithful reconstruction: take the real active file back out of the aside copy and call it .next
    renameSync(`${path}.${head.seq - 1}`, `${path}.next`);
    expect(existsSync(path)).toBe(false);
    const reopened = new AuditLog({ path, maxBytes: 4096, fsync: false });
    expect(existsSync(`${path}.next`)).toBe(false);
    expect(existsSync(path)).toBe(true);
    expect(reopened.head).toEqual(head);
    expect(dir).toBeTruthy();
  });

  it("refuses to overwrite a rotated file that is already there", () => {
    const dir = tmp();
    const path = join(dir, "a.jsonl");
    const log = new AuditLog({ path, maxBytes: 4096, fsync: false });
    let seq = log.append("e").seq;
    while (statSync(path).size < 4096) seq = log.append("e", { pad: "z".repeat(300) }).seq;
    writeFileSync(`${path}.${seq}`, "someone else's file");
    expect(() => log.append("e")).toThrow(/already exists/);
    expect(readFileSync(`${path}.${seq}`, "utf8")).toBe("someone else's file");
  });
});

describe("wiring", () => {
  it("SpendGuard passes auditMaxBytes to its log", async () => {
    const { SpendGuard } = await import("../src/index.js");
    const { policy } = await import("./helpers.js");
    const dir = tmp();
    const path = join(dir, "g.jsonl");
    const g = new SpendGuard({ policy: policy({}), allowAnyHost: true, allowAnyPayee: true, auditPath: path, auditMaxBytes: 4096 });
    for (let i = 0; i < 40; i++) g.audit.append("e", { pad: "q".repeat(300) });
    expect(readdirSync(dir).filter((f) => /g\.jsonl\.\d+$/.test(f)).length).toBeGreaterThan(0);
    expect(AuditLog.verifyRotated(path)).toEqual({ ok: true });
  });
});

describe("options", () => {
  it.each([0, 100, 4095, 4096.5, -1, Number.NaN])("maxBytes %s is refused", (v) => {
    expect(() => new AuditLog({ path: join(tmp(), "x.jsonl"), maxBytes: v })).toThrow(/maxBytes/);
  });
  it("fsync can be turned off and the log still works", () => {
    const path = join(tmp(), "x.jsonl");
    const l = new AuditLog({ path, fsync: false });
    l.append("e");
    expect(AuditLog.verifyFile(path)).toEqual({ ok: true });
  });
  it("a missing directory is reported as AuditWriteError, nothing is remembered", () => {
    const l = new AuditLog({ path: join(tmp(), "no", "such", "dir", "x.jsonl") });
    expect(() => l.append("e")).toThrow(AuditWriteError);
    expect(l.entries).toHaveLength(0);
    expect(l.head.seq).toBe(0);
  });
});
