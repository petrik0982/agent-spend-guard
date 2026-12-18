import { describe, it, expect } from "vitest";
import { AuditLog } from "../src/audit.js";

describe("two writers on one file", () => {
  it("re-syncs before appending so the chain stays valid", async () => {
    const { mkdtempSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const { join } = await import("node:path");
    const path = join(mkdtempSync(join(tmpdir(), "audit-")), "a.jsonl");
    const a = new AuditLog({ path });
    const b = new AuditLog({ path });
    a.append("x");
    b.append("y");
    a.append("z");
    b.append("w");
    expect(AuditLog.verifyFile(path)).toEqual({ ok: true });
    expect(() => new AuditLog({ path })).not.toThrow();
  });
});
