/**
 * What happens when the audit log cannot be written (disk full, directory gone, permissions).
 *
 * Principle under test: no money may move without a record that it was about to, and a failed log must not turn a
 * payment that already happened into an error that throws the content away.
 *   before a signature exists  -> refuse (fail closed), count nothing
 *   after a signature exists   -> keep the result, stop all further payments (halt), keep counting the spend
 *
 * The failure is injected by making append() throw for one named event, which hits exactly the step under test.
 * One test uses a real deleted directory to prove the same path happens with a real I/O error.
 */
import { mkdtempSync, rmSync, appendFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { AuditLog, AuditWriteError, usdc } from "../src/index.js";
import { SignerService, sha256Hex, type SignerAgent } from "../src/signer/index.js";
import { BASE_SEPOLIA, USDC_BASE_SEPOLIA, PAY_TO } from "../examples/mock-x402-server.js";
import { policy, rig, type Rig } from "./helpers.js";

const dirs: string[] = [];
const rigs: Rig[] = [];
afterEach(async () => {
  await Promise.all(rigs.splice(0).map((r) => r.server.close()));
  dirs.splice(0).forEach((d) => rmSync(d, { recursive: true, force: true }));
  vi.restoreAllMocks();
});
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), "auditfail-"));
  dirs.push(d);
  return d;
};

/** Make the log fail for these events only, the way a full disk would: the entry is not written, append() throws. */
function failOn(log: AuditLog, ...events: string[]) {
  const real = log.append.bind(log);
  vi.spyOn(log, "append").mockImplementation((event, data) => {
    if (events.includes(event)) throw new AuditWriteError(`injected: cannot write ${event}`, { cause: new Error("ENOSPC") });
    return real(event, data);
  });
}

describe("agent side (SpendGuard)", () => {
  it("refuses to sign when the reservation cannot be logged, and the reservation does not count", async () => {
    const r = await rig({ "/a": { price: "100000" } }, policy());
    rigs.push(r);
    failOn(r.guard.audit, "payment_reserved");

    await expect(r.pay(`${r.server.url}/a`)).rejects.toThrow(/AUDIT_UNAVAILABLE/);

    expect(r.server.paid()).toEqual([]); // nothing was signed or sent
    expect(r.scheme.signed).toHaveLength(0);
    expect(r.guard.stats().assets[0]?.used24h).toBe("0"); // the failed reservation was released
  });

  it("a denial is still a denial when the denial itself cannot be logged", async () => {
    const r = await rig({ "/a": { price: "100000" } }, policy({ blockedHosts: ["127.0.0.1"] }));
    rigs.push(r);
    failOn(r.guard.audit, "payment_denied", "options_filtered");
    await expect(r.pay(`${r.server.url}/a`)).rejects.toThrow();
    expect(r.server.paid()).toEqual([]);
  });

  it("keeps the paid content when the settlement cannot be logged, then halts further payments", async () => {
    const r = await rig({ "/a": { price: "100000" }, "/b": { price: "100000" } }, policy());
    rigs.push(r);
    failOn(r.guard.audit, "payment_settled");

    const res = await r.pay(`${r.server.url}/a`);
    expect(res.status).toBe(200); // already paid: the caller gets what was bought
    expect(r.guard.stats().assets[0]?.used24h).toBe("0.1"); // and the spend is on the books
    expect(r.guard.stats().halted).toMatch(/audit log/i);

    vi.restoreAllMocks(); // the disk is back, but the guard stays halted until a human resumes
    await expect(r.pay(`${r.server.url}/b`)).rejects.toThrow(/HALTED/);
    expect(r.server.paid()).toHaveLength(1);
  });

  it("reports the failure to the operator instead of swallowing it", async () => {
    const seen: string[] = [];
    const r = await rig({ "/a": { price: "100000" } }, policy(), { onAuditFailure: (e) => seen.push(e.message) });
    rigs.push(r);
    failOn(r.guard.audit, "payment_signed");
    await r.pay(`${r.server.url}/a`);
    expect(seen.length).toBeGreaterThan(0);
  });

  it("with a real I/O error (log directory deleted) no payment is made", async () => {
    const dir = tmp();
    const r = await rig({ "/a": { price: "100000" } }, policy(), { auditPath: join(dir, "audit.jsonl") });
    rigs.push(r);
    rmSync(dir, { recursive: true, force: true });
    await expect(r.pay(`${r.server.url}/a`)).rejects.toThrow();
    expect(r.server.paid()).toEqual([]);
  });
});

describe("signer side (SignerService)", () => {
  const account = privateKeyToAccount(generatePrivateKey());
  const TOKEN = "agent-token-" + "a".repeat(24);
  const agents = (): Record<string, SignerAgent> => ({
    a: {
      tokenSha256: sha256Hex(TOKEN),
      policy: {
        assets: [
          {
            network: BASE_SEPOLIA,
            asset: USDC_BASE_SEPOLIA,
            symbol: "USDC",
            decimals: 6,
            maxPerPayment: usdc("1"),
            dailyBudget: usdc("5"),
          },
        ],
        allowedPayTo: [PAY_TO],
      },
    },
  });
  const typed = () => ({
    domain: { name: "USDC", version: "2", chainId: 84532, verifyingContract: USDC_BASE_SEPOLIA },
    types: {
      TransferWithAuthorization: [
        { name: "from", type: "address" },
        { name: "to", type: "address" },
        { name: "value", type: "uint256" },
        { name: "validAfter", type: "uint256" },
        { name: "validBefore", type: "uint256" },
        { name: "nonce", type: "bytes32" },
      ],
    },
    primaryType: "TransferWithAuthorization",
    message: {
      from: account.address,
      to: PAY_TO,
      value: usdc("0.10"),
      validAfter: String(Math.floor(Date.now() / 1000) - 600),
      validBefore: String(Math.floor(Date.now() / 1000) + 60),
      nonce: "0x" + randomBytes(32).toString("hex"),
    },
  });

  it("signs nothing when the intent cannot be logged first", async () => {
    const svc = new SignerService({ account, agents: agents(), adminTokenSha256: sha256Hex("x".repeat(32)) });
    failOn(svc.audit, "sign_authorized");
    await expect(svc.signTypedData("a", typed())).rejects.toMatchObject({ code: "AUDIT_UNAVAILABLE", status: 503 });
    // nothing was signed, so the budget is untouched
    expect(svc.stats("a").agents[0]?.assets[0]?.signed24h).toBe("0");
  });

  it("returns a signature that already exists, counts it, and halts when the follow-up entry cannot be written", async () => {
    const svc = new SignerService({ account, agents: agents(), adminTokenSha256: sha256Hex("x".repeat(32)) });
    failOn(svc.audit, "signed");
    const sig = await svc.signTypedData("a", typed());
    expect(sig).toMatch(/^0x[0-9a-f]+$/);
    expect(svc.stats("a").agents[0]?.assets[0]?.signed24h).toBe("0.1");
    expect(svc.haltedReason()).toMatch(/audit log/i);
    vi.restoreAllMocks();
    await expect(svc.signTypedData("a", typed())).rejects.toMatchObject({ code: "HALTED" });
  });

  it("a denial is still reported as a denial when it cannot be logged", async () => {
    const svc = new SignerService({ account, agents: agents(), adminTokenSha256: sha256Hex("x".repeat(32)) });
    failOn(svc.audit, "sign_denied");
    await expect(svc.signTypedData("a", { ...typed(), primaryType: "Permit" })).rejects.toMatchObject({ code: expect.any(String) });
  });
});

describe("the log itself", () => {
  it("reports a failed write as AuditWriteError and leaves the chain valid", () => {
    const dir = tmp();
    const path = join(dir, "a.jsonl");
    const log = new AuditLog({ path });
    log.append("one");
    rmSync(dir, { recursive: true, force: true });
    expect(() => log.append("two")).toThrow(AuditWriteError);
    expect(log.entries.map((e) => e.event)).toEqual(["one"]); // a line that was not written is not remembered either
  });

  it("refuses to extend a file whose last line is torn, instead of burying the damage", () => {
    const dir = tmp();
    const path = join(dir, "a.jsonl");
    const a = new AuditLog({ path });
    a.append("one");
    appendFileSync(path, '{"seq":2,"ts":"2026-01-01T00:00:00.000Z","ev'); // power cut in the middle of a write
    expect(() => a.append("two")).toThrow(AuditWriteError);
    expect(() => new AuditLog({ path })).toThrow(/corrupt/);
  });
});
