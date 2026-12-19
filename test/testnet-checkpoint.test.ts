import { expect, it } from "vitest";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AuditLog } from "../src/audit.js";
import { SqliteStore } from "../src/store-sqlite.js";
import { loadScenario, saveScenario, writeOnce } from "../examples/live/testnet-checkpoint.js";
import type { SpendRecord } from "../src/types.js";

it("pins a completed scenario, refuses missing, tampered, changed or wrong-candidate evidence and never replaces it", () => {
  const dir = mkdtempSync(join(tmpdir(), "asg-checkpoint-"));
  const key = "a".repeat(64);
  try {
    expect(() => loadScenario(dir, "candidate")).toThrow();
    writeFileSync(join(dir, "audit-key"), key);
    const signer = new SqliteStore(join(dir, "ledger.db"));
    const guard = new SqliteStore(join(dir, "guard.db"));
    try {
      const logs = ["signer", "guard"].map((name) => new AuditLog({ key, path: join(dir, name + "-audit.jsonl") }));
      logs.forEach((log) => log.append("halted", {}));
      signer.setFlag("halted", "complete");
      signer.setFlag("auditCheckpoint", JSON.stringify(logs[0]!.head));
      const payer = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        receiver = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
      const rows: SpendRecord[] = ["1", "2"].map((id) => ({
        id,
        createdAt: 1,
        expiresAt: 2,
        state: "signed",
        network: "eip155:84532",
        asset: receiver,
        amount: "1000",
        payTo: receiver,
        scheme: "exact",
        host: "live",
        url: "agent:live",
      }));
      signer.atomically((tx) => rows.forEach((r) => tx.insert(r)));
      guard.setFlag("halted", "complete");
      guard.atomically((tx) => rows.forEach((r) => tx.insert(r)));
      const facts: Parameters<typeof saveScenario>[1] = {
        candidate: "candidate",
        started: "test",
        keyArnSha256: "test",
        payer,
        receiver,
        before: { number: 1n, hash: "0x1234", payerBalance: 2000n, receiverBalance: 0n },
        signed: rows,
        guard: rows,
        providerCalls: 2,
        refusedChecks: [
          "NONCE_REUSED",
          "PAYEE_NOT_ALLOWED",
          "OVER_PER_PAYMENT",
          "DOMAIN_MISMATCH",
          "EXPIRED",
          "HALTED",
          "NONCE_REUSED",
          "OVER_DAILY_BUDGET",
        ],
        signerHead: logs[0]!.head,
        guardHead: logs[1]!.head,
      };
      expect(() => saveScenario(dir, { ...facts, refusedChecks: [] })).toThrow();
      expect(() => saveScenario(dir, { ...facts, signed: rows.map((r) => ({ ...r, amount: "1" })) })).toThrow("source ledger differs");
      saveScenario(dir, facts);
      expect(loadScenario(dir, "candidate")).toEqual(facts);
      expect(() => loadScenario(dir, "other")).toThrow("another candidate");
      expect(() => saveScenario(dir, facts)).toThrow();
      const path = join(dir, "scenario-complete.json");
      const original = readFileSync(path, "utf8");
      writeFileSync(path, original.replace("candidate", "different"));
      expect(() => loadScenario(dir, "candidate")).toThrow("authentication failed");
      writeFileSync(path, original);
      writeOnce(dir, "qualification.json", "one");
      expect(() => writeOnce(dir, "qualification.json", "two")).toThrow();
      expect(readFileSync(join(dir, "qualification.json"), "utf8")).toBe("one");
      signer.setFlag("halted", undefined);
      expect(() => loadScenario(dir, "candidate")).toThrow("must remain halted");
      signer.setFlag("halted", "complete");
      signer.atomically((tx) => tx.update("1", { state: "ambiguous" }));
      expect(() => loadScenario(dir, "candidate")).toThrow("state changed");
    } finally {
      signer.close();
      guard.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
