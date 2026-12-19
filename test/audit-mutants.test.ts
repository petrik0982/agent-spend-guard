/**
 * Mutation round for src/audit.ts (Stryker found 68 surviving mutants, 72.7 % killed). Each test below pins a behaviour that a
 * survivor changed without any test noticing: what goes into the hash, the exact verification verdicts and line numbers, the
 * boundary of rotation, the naming of repaired files, big lines, and the in-memory cap.
 * Not pinned on purpose: the fsync calls themselves (a power cut is the only way to see them) and the directory fsync.
 */
import { createHash } from "node:crypto";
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
import { AuditLog, AuditWriteError } from "../src/audit.js";
import type { AuditEntry } from "../src/types.js";

const dirs: string[] = [];
afterEach(() => dirs.splice(0).forEach((d) => rmSync(d, { recursive: true, force: true })));
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), "am-"));
  dirs.push(d);
  return d;
};
const lines = (p: string) => readFileSync(p, "utf8").split("\n").filter(Boolean);
const fixedNow = () => Date.UTC(2026, 0, 1);
const mem = (opts = {}) => new AuditLog({ now: fixedNow, ...opts });

describe("what is hashed", () => {
  it("does not depend on the order of keys, at any depth, nor on keys whose value is undefined", () => {
    const a = mem().append("e", { a: 1, b: [1, { z: 1, y: 2 }], c: { q: 1, p: 2 } });
    const b = mem().append("e", { c: { p: 2, q: 1 }, b: [1, { y: 2, z: 1 }], a: 1, gone: undefined });
    expect(b.hash).toBe(a.hash);
  });
  it("does depend on values, array order, array vs object, null vs missing and string vs number", () => {
    const h = (d: Record<string, unknown>) => mem().append("e", d).hash;
    const base = h({ a: [1, 2] });
    for (const other of [{ a: [2, 1] }, { a: { 0: 1, 1: 2 } }, { a: [1, 2, 3] }, { a: ["1", 2] }, { a: null }, {}, { a: [1, 2], b: null }])
      expect(h(other), JSON.stringify(other)).not.toBe(base);
  });
  it("is the SHA-256 of the canonical JSON of the entry without its hash (checked against an independent computation)", () => {
    const e = mem().append("evt", { x: 1 });
    const { hash, ...rest } = e;
    const canonical = `{"data":{"x":1},"event":"evt","prevHash":"${"0".repeat(64)}","seq":1,"ts":${JSON.stringify(rest.ts)}}`;
    expect(hash).toBe(createHash("sha256").update(canonical).digest("hex"));
  });
});

describe("keys and errors", () => {
  it("a key of exactly 32 bytes is accepted, 31 is not", () => {
    expect(() => mem({ key: "k".repeat(32) })).not.toThrow();
    expect(() => mem({ key: "k".repeat(31) })).toThrow(/at least 32 bytes.*got 31/);
    expect(() => mem({ key: new Uint8Array(32) })).not.toThrow();
  });
  it("AuditWriteError carries its name and cause", () => {
    const cause = new Error("c");
    const e = new AuditWriteError("m", { cause });
    expect(e.name).toBe("AuditWriteError");
    expect(e.cause).toBe(cause);
    expect(e).toBeInstanceOf(Error);
  });
  it("write failures say what happened and keep the original error as the cause", () => {
    const l = new AuditLog({ path: join(tmp(), "no", "dir", "x.jsonl") });
    try {
      l.append("e");
      expect.unreachable();
    } catch (e) {
      expect(e).toBeInstanceOf(AuditWriteError);
      expect((e as Error).message).toMatch(/^audit log could not be written: /);
      expect((e as Error).cause).toBeInstanceOf(Error);
    }
  });
  it("the damaged-line error names the file, says what to do and carries the cause", () => {
    const path = join(tmp(), "a.jsonl");
    const l = new AuditLog({ path });
    l.append("e");
    appendFileSync(path, '{"seq"');
    try {
      l.append("e");
      expect.unreachable();
    } catch (e) {
      expect((e as Error).message).toContain(path);
      expect((e as Error).message).toContain("ends in a damaged line");
      expect((e as Error).cause).toBeDefined();
    }
  });
});

describe("reading the end of a file", () => {
  it("a last entry longer than the read chunk (64 KiB) is found and continued", () => {
    const path = join(tmp(), "a.jsonl");
    const l = new AuditLog({ path, fsync: false });
    l.append("small");
    l.append("huge", { pad: "x".repeat(300_000) });
    const again = new AuditLog({ path, fsync: false });
    expect(again.head).toEqual(l.head);
    expect(again.append("next").seq).toBe(3);
    expect(AuditLog.verifyFile(path)).toEqual({ ok: true });
  });
  it("a file that is empty is a fresh log", () => {
    const path = join(tmp(), "a.jsonl");
    writeFileSync(path, "");
    const l = new AuditLog({ path });
    expect(l.head).toEqual({ seq: 0, hash: "0".repeat(64) });
    expect(l.append("e").seq).toBe(1);
  });
  it("a writer that finds another writer's entries re-reads them (seq never goes backwards, never repeats)", () => {
    const path = join(tmp(), "a.jsonl");
    const a = new AuditLog({ path });
    const b = new AuditLog({ path });
    a.append("a1");
    b.append("b1");
    a.append("a2");
    b.append("b2");
    expect(lines(path).map((x) => (JSON.parse(x) as AuditEntry).seq)).toEqual([1, 2, 3, 4]);
    expect(AuditLog.verifyFile(path)).toEqual({ ok: true });
  });
  it("a writer re-reads the file after a failed write (it does not trust its idea of the size)", () => {
    const path = join(tmp(), "a.jsonl");
    const a = new AuditLog({ path });
    a.append("e1");
    appendFileSync(path, "garbage-without-newline");
    expect(() => a.append("e2")).toThrow(AuditWriteError);
    truncateSync(path, statSync(path).size - "garbage-without-newline".length); // the operator fixed it by hand
    expect(a.append("e3").seq).toBe(2);
    expect(AuditLog.verifyFile(path)).toEqual({ ok: true });
  });
});

describe("memory", () => {
  it("keeps the last 10 000 entries in memory and no more", () => {
    const l = mem();
    for (let i = 0; i < 10_002; i++) l.append("e", { i });
    expect(l.entries).toHaveLength(10_000);
    expect(l.entries[0]!.seq).toBe(3);
    expect(l.entries.at(-1)!.seq).toBe(10_002);
  });
  it("exactly 10 000 entries are all kept", () => {
    const l = mem();
    for (let i = 0; i < 10_000; i++) l.append("e");
    expect(l.entries).toHaveLength(10_000);
    expect(l.entries[0]!.seq).toBe(1);
  });
});

describe("rotation boundary", () => {
  it("a file of exactly maxBytes is rotated at the next append; one byte less is not", () => {
    const path = join(tmp(), "a.jsonl");
    const seed = new AuditLog({ path, fsync: false });
    while (!existsSync(path) || statSync(path).size < 4096) seed.append("e", { pad: "p".repeat(100) });
    const size = statSync(path).size;
    const lastSeq = seed.head.seq;
    new AuditLog({ path, fsync: false, maxBytes: size + 1 }).append("no-rotation");
    expect(existsSync(`${path}.${lastSeq}`)).toBe(false);
    const size2 = statSync(path).size;
    const l = new AuditLog({ path, fsync: false, maxBytes: size2 });
    const before = l.head.seq;
    l.append("rotation");
    expect(existsSync(`${path}.${before}`)).toBe(true);
    expect((JSON.parse(lines(path)[0]!) as AuditEntry).event).toBe("log_rotated");
  });
});

describe("repairTail details", () => {
  const log3 = () => {
    const path = join(tmp(), "a.jsonl");
    const l = new AuditLog({ path });
    for (let i = 0; i < 3; i++) l.append("e", { i });
    return path;
  };
  it("names successive torn files torn-1, torn-2, ... and never overwrites one", () => {
    const path = log3();
    appendFileSync(path, "{half");
    const r1 = AuditLog.repairTail(path)!;
    expect(r1.to).toBe(`${path}.torn-1`);
    appendFileSync(path, "{another");
    const r2 = AuditLog.repairTail(path)!;
    expect(r2.to).toBe(`${path}.torn-2`);
    expect(readFileSync(`${path}.torn-1`, "utf8")).toBe("{half");
    expect(readFileSync(`${path}.torn-2`, "utf8")).toBe("{another");
  });
  it("the file with the torn bytes is private (mode 600)", () => {
    const path = log3();
    appendFileSync(path, "{half");
    const r = AuditLog.repairTail(path)!;
    expect(statSync(r.to).mode & 0o777).toBe(0o600);
  });
  it("a complete entry without its newline gets exactly one newline, nothing else changes", () => {
    const path = log3();
    const before = readFileSync(path, "utf8");
    truncateSync(path, before.length - 1);
    AuditLog.repairTail(path);
    expect(readFileSync(path, "utf8")).toBe(before);
  });
  it("a torn tail on a log of one line is moved and leaves an empty, valid file", () => {
    const path = join(tmp(), "a.jsonl");
    writeFileSync(path, '{"seq":1,"half');
    const r = AuditLog.repairTail(path)!;
    expect(r.movedBytes).toBe('{"seq":1,"half'.length);
    expect(readFileSync(path, "utf8")).toBe("");
  });
  it("a log whose last line is whole needs no repair", () => {
    expect(AuditLog.repairTail(log3())).toBeUndefined();
  });
});

describe("verification verdicts, exactly", () => {
  const build = (n = 4) => {
    const l = mem();
    for (let i = 0; i < n; i++) l.append("e", { i });
    return l.entries.map((e) => ({ ...e }));
  };
  it("a good chain is ok", () => expect(AuditLog.verifyEntries(build())).toEqual({ ok: true }));
  it("reports the first bad entry by its line number, for each kind of damage on its own", () => {
    const wrongPrev = build();
    wrongPrev[2]!.prevHash = "1".repeat(64);
    expect(AuditLog.verifyEntries(wrongPrev)).toEqual({ ok: false, brokenAtLine: 3 });
    const wrongSeq = build();
    wrongSeq[1]!.seq = 5;
    expect(AuditLog.verifyEntries(wrongSeq)).toEqual({ ok: false, brokenAtLine: 2 });
    const wrongHash = build();
    wrongHash[3]!.data = { i: 99 };
    expect(AuditLog.verifyEntries(wrongHash)).toEqual({ ok: false, brokenAtLine: 4 });
    const first = build();
    first[0]!.hash = "2".repeat(64);
    expect(AuditLog.verifyEntries(first).ok).toBe(false);
  });
  it("a missing entry in the middle is found at the entry after the gap", () => {
    const e = build(5);
    e.splice(2, 1);
    expect(AuditLog.verifyEntries(e)).toEqual({ ok: false, brokenAtLine: 3 });
  });
  it("head: the right head is ok; a different hash, a too-high seq or seq 0 are all refused, with the line after the end", () => {
    const e = build(4);
    expect(AuditLog.verifyEntries(e, { head: { seq: 4, hash: e[3]!.hash } })).toEqual({ ok: true });
    expect(AuditLog.verifyEntries(e, { head: { seq: 2, hash: e[1]!.hash } })).toEqual({ ok: true });
    for (const head of [
      { seq: 4, hash: "9".repeat(64) },
      { seq: 5, hash: e[3]!.hash },
      { seq: 0, hash: "0".repeat(64) },
    ]) {
      const r = AuditLog.verifyEntries(e, { head });
      expect(r).toMatchObject({ ok: false, brokenAtLine: 5 });
      expect(r.ok === false && r.reason).toMatch(/cut off or rewritten/);
    }
  });
  it("verifyFile gives the line number of the first line that is not JSON", () => {
    const path = join(tmp(), "a.jsonl");
    const l = new AuditLog({ path });
    l.append("a");
    l.append("b");
    const ls = lines(path);
    writeFileSync(path, [ls[0], "not json", ls[1]].join("\n") + "\n");
    expect(AuditLog.verifyFile(path)).toEqual({ ok: false, brokenAtLine: 2 });
  });
});

describe("verifyRotated, exactly", () => {
  const rotated = () => {
    const dir = tmp();
    const path = join(dir, "a.jsonl");
    const l = new AuditLog({ path, maxBytes: 4096, fsync: false });
    for (let i = 0; i < 60; i++) l.append("e", { pad: "x".repeat(200), i });
    const old = readdirSync(dir)
      .filter((f) => /a\.jsonl\.\d+$/.test(f))
      .sort((a, b) => Number(a.split(".").pop()) - Number(b.split(".").pop()));
    return { dir, path, old, head: l.head };
  };
  it("a plain log with no rotated siblings verifies, and so does a missing or empty active file next to rotated ones", () => {
    const path = join(tmp(), "a.jsonl");
    new AuditLog({ path }).append("e");
    expect(AuditLog.verifyRotated(path)).toEqual({ ok: true });
    const r = rotated();
    writeFileSync(r.path, "");
    expect(AuditLog.verifyRotated(r.path)).toEqual({ ok: true });
    rmSync(r.path);
    expect(AuditLog.verifyRotated(r.path)).toEqual({ ok: true });
  });
  it("a rotated file renamed to another number is named for an entry it does not end at", () => {
    const r = rotated();
    renameSync(join(r.dir, r.old[0]!), join(r.dir, "a.jsonl.1"));
    const v = AuditLog.verifyRotated(r.path);
    expect(v.ok).toBe(false);
    expect(v.ok === false && v.reason).toMatch(/a\.jsonl\.1 is named for entry 1 but ends at \d+/);
  });
  it("damage inside a rotated file is reported with that file's name", () => {
    const r = rotated();
    const f = join(r.dir, r.old[1]!);
    writeFileSync(f, readFileSync(f, "utf8").replace('"i":', '"i":1'));
    const v = AuditLog.verifyRotated(r.path);
    expect(v.ok).toBe(false);
    expect(v.ok === false && v.reason).toContain(r.old[1]!);
  });
  it("a missing file in the middle says the chain does not continue", () => {
    const r = rotated();
    rmSync(join(r.dir, r.old[1]!));
    const v = AuditLog.verifyRotated(r.path);
    expect(v.ok === false && v.reason).toMatch(/does not continue the previous file/);
  });
  it("a saved head newer than the log says the tail was cut off, naming both entries", () => {
    const r = rotated();
    const v = AuditLog.verifyRotated(r.path, { head: { seq: r.head.seq + 3, hash: "0".repeat(64) } });
    expect(v.ok).toBe(false);
    expect(v.ok === false && v.reason).toBe(
      `the log ends at entry ${r.head.seq} but entry ${r.head.seq + 3} was recorded: the tail was cut off`,
    );
  });
  it("a keyed log is verified with the key and refused without it", () => {
    const dir = tmp();
    const path = join(dir, "a.jsonl");
    const key = "k".repeat(40);
    const l = new AuditLog({ path, maxBytes: 4096, fsync: false, key });
    for (let i = 0; i < 40; i++) l.append("e", { pad: "x".repeat(200) });
    expect(AuditLog.verifyRotated(path, { key })).toEqual({ ok: true });
    expect(AuditLog.verifyRotated(path).ok).toBe(false);
  });
});
