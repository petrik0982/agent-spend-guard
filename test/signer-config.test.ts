/**
 * parseSignerConfig is the gate every signer.config.json passes at start-up (audit items P3 and P4). The CLI tests
 * start real processes, which the coverage tool cannot see, so the rules themselves are pinned here directly.
 */
import { describe, expect, it } from "vitest";
import { parseSignerConfig } from "../src/signer/config.js";
import { sha256Hex } from "../src/signer/index.js";

const agents = { a: { tokenSha256: sha256Hex("t".repeat(30)), policy: { assets: [] } } };
const base = { adminTokenSha256: sha256Hex("admin-token-" + "x".repeat(24)), agents, dbPath: "/d/s.db", auditPath: "/d/a.jsonl" };
const flags = { ephemeral: false, stdoutAudit: false };
const parse = (over: Record<string, unknown> = {}, f = flags) => parseSignerConfig({ ...base, ...over }, f);

describe("parseSignerConfig", () => {
  it("fills the listen defaults and keeps the paths", () => {
    const c = parse();
    expect(c.listen).toEqual({ host: "127.0.0.1", port: 4030 });
    expect(c.dbPath).toBe("/d/s.db");
    expect(c.auditPath).toBe("/d/a.jsonl");
  });
  it("accepts listen host/port, keyFile and killSwitchFile", () => {
    const c = parse({ listen: { host: "0.0.0.0", port: 0 }, keyFile: "/k", killSwitchFile: "/stop" });
    expect(c.listen).toEqual({ host: "0.0.0.0", port: 0 });
    expect(c.keyFile).toBe("/k");
    expect(c.killSwitchFile).toBe("/stop");
  });
  it.each([null, [], "x", 5])("rejects a config that is %j instead of an object", (bad) => {
    expect(() => parseSignerConfig(bad, flags)).toThrow(/JSON object/);
  });
  it("requires adminTokenSha256 and at least one agent", () => {
    expect(() => parse({ adminTokenSha256: undefined })).toThrow(/adminTokenSha256/);
    expect(() => parse({ agents: {} })).toThrow(/at least one agent/);
    expect(() => parse({ agents: [] })).toThrow(/at least one agent/);
    expect(() => parse({ agents: null })).toThrow(/at least one agent/);
  });
  it("refuses unknown keys at the top level and in listen, with a hint", () => {
    expect(() => parse({ dbpath: "x" })).toThrow(/dbpath.*dbPath/);
    expect(() => parse({ listen: { hots: "x" } })).toThrow(/hots.*host/);
  });
  it.each([
    ["host", 5],
    ["host", ""],
    ["port", "4030"],
    ["port", -1],
    ["port", 70000],
    ["port", 1.5],
  ])("rejects listen.%s = %j", (k, v) => {
    expect(() => parse({ listen: { [k]: v } })).toThrow(/listen/);
  });
  it.each(["dbPath", "auditPath", "keyFile", "killSwitchFile"])("%s must be a non-empty string", (k) => {
    expect(() => parse({ [k]: 5 })).toThrow(new RegExp(k));
    expect(() => parse({ [k]: "" })).toThrow(new RegExp(k));
  });
  it("needs dbPath unless --ephemeral, and auditPath unless --stdout-audit", () => {
    expect(() => parse({ dbPath: undefined })).toThrow(/--ephemeral/);
    expect(() => parse({ auditPath: undefined })).toThrow(/--stdout-audit/);
    const weak = parse({ dbPath: undefined, auditPath: undefined }, { ephemeral: true, stdoutAudit: true });
    expect(weak.dbPath).toBeUndefined();
    expect(weak.auditPath).toBeUndefined();
  });
  it("one weak flag does not excuse the other missing setting", () => {
    expect(() => parse({ dbPath: undefined }, { ephemeral: false, stdoutAudit: true })).toThrow(/dbPath/);
    expect(() => parse({ auditPath: undefined }, { ephemeral: true, stdoutAudit: false })).toThrow(/auditPath/);
  });
});

describe("auditKeyEnv", () => {
  it("is optional and kept when it is a variable name", () => {
    expect(parse().auditKeyEnv).toBeUndefined();
    expect(parse({ auditKeyEnv: "SIGNER_AUDIT_KEY" }).auditKeyEnv).toBe("SIGNER_AUDIT_KEY");
  });
  it.each(["my key", "abc-def", "x".repeat(40) + "=", "1ABC"])("rejects %j: it must be a NAME, so a pasted secret is refused", (bad) => {
    expect(() => parse({ auditKeyEnv: bad })).toThrow(/NAME of an environment variable/);
  });
  it("auditMaxBytes: accepted from 4096 up, refused below, fractional or not a number", () => {
    expect(parse({ auditMaxBytes: 4096 }).auditMaxBytes).toBe(4096);
    expect(parse().auditMaxBytes).toBeUndefined();
    for (const bad of [0, 4095, 5000.5, "10000", null, -5]) expect(() => parse({ auditMaxBytes: bad })).toThrow(/auditMaxBytes/);
  });
});
