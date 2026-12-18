import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { wrapFetchWithPayment, x402Client } from "@x402/fetch";
import { SqliteStore } from "../src/store-sqlite.js";
import { AuditLog, MemoryStore, SpendGuard, usdc } from "../src/index.js";
import { MockExactScheme } from "../examples/mock-scheme.js";
import { ATTACKER, BASE_SEPOLIA } from "../examples/mock-x402-server.js";
import { policy, rig, type Rig } from "./helpers.js";

const open: Rig[] = [];
const dirs: string[] = [];
const make = async (...a: Parameters<typeof rig>) => {
  const r = await rig(...a);
  open.push(r);
  return r;
};
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), "asg-"));
  dirs.push(d);
  return d;
};
afterEach(async () => {
  await Promise.all(open.splice(0).map((r) => r.server.close()));
  dirs.splice(0).forEach((d) => rmSync(d, { recursive: true, force: true }));
});

describe("happy path", () => {
  it("pays a fair price, records it, and keeps the books", async () => {
    const r = await make({ "/weather": { price: usdc("0.01") } }, policy());
    const res = await r.pay(`${r.server.url}/weather`);
    expect(res.status).toBe(200);
    expect(r.server.paid()).toEqual(["10000"]);
    expect(r.guard.stats().assets[0]).toMatchObject({ used24h: "0.01", remaining24h: "4.99" });
    const events = r.guard.audit.entries.map((e) => e.event);
    expect(events).toEqual(expect.arrayContaining(["payment_reserved", "payment_signed", "payment_settled"]));
  });
  it("free resources cost nothing and never touch the guard", async () => {
    const r = await make({}, policy());
    expect((await r.pay(`${r.server.url}/nothing`)).status).toBe(404);
    expect(r.guard.stats().assets[0]?.used24h).toBe("0");
  });
});

describe("hostile server behaviour", () => {
  it("greedy server lists an expensive option first: the guard steers the client to the fair one", async () => {
    const r = await make({ "/greedy": { price: usdc("0.01"), behavior: "greedy" } }, policy());
    expect((await r.pay(`${r.server.url}/greedy`)).status).toBe(200);
    expect(r.server.paid()).toEqual(["10000"]);
    expect(r.scheme.signed.map((s) => s.amount)).toEqual(["10000"]);
  });
  it("server that only offers an expensive price is refused and nothing is signed", async () => {
    const r = await make({ "/pricey": { price: usdc("20") } }, policy());
    await expect(r.pay(`${r.server.url}/pricey`)).rejects.toThrow();
    expect(r.scheme.signed).toHaveLength(0);
    expect(r.server.paid()).toHaveLength(0);
  });
  it("402 that claims to be another host is denied (resource spoofing)", async () => {
    const r = await make({ "/spoof": { price: usdc("0.01"), behavior: "spoof-resource" } }, policy());
    await expect(r.pay(`${r.server.url}/spoof`)).rejects.toThrow(/RESOURCE_HOST_MISMATCH/);
    expect(r.scheme.signed).toHaveLength(0);
  });
  it("asks for a 24h authorization: filtered out, nothing signed", async () => {
    const r = await make({ "/long": { price: usdc("0.01"), behavior: "long-timeout" } }, policy());
    await expect(r.pay(`${r.server.url}/long`)).rejects.toThrow();
    expect(r.scheme.signed).toHaveLength(0);
  });
  it("asks for an unknown token: filtered out, nothing signed", async () => {
    const r = await make({ "/w": { price: usdc("0.01"), behavior: "wrong-asset" } }, policy());
    await expect(r.pay(`${r.server.url}/w`)).rejects.toThrow();
    expect(r.scheme.signed).toHaveLength(0);
  });
  it("payee on the block list is refused", async () => {
    const r = await make({ "/drain": { price: usdc("0.5"), payTo: ATTACKER } }, policy({ blockedPayTo: [ATTACKER] }));
    await expect(r.pay(`${r.server.url}/drain`)).rejects.toThrow();
    expect(r.scheme.signed).toHaveLength(0);
  });
  it("payee not on the allow-list is refused", async () => {
    const r = await make(
      { "/d": { price: usdc("0.5"), payTo: ATTACKER } },
      policy({ allowedPayTo: ["0x1111111111111111111111111111111111111111"] }),
    );
    await expect(r.pay(`${r.server.url}/d`)).rejects.toThrow();
    expect(r.scheme.signed).toHaveLength(0);
  });
  it("price creeping up on every call stops at the daily budget", async () => {
    const r = await make(
      { "/bump": { price: usdc("0.30"), behavior: "price-bump" } },
      policy({ duplicateWindowSeconds: 0 }, { maxPerPayment: usdc("5") }),
    );
    let ok = 0,
      blocked = 0;
    for (let i = 0; i < 10; i++) {
      try {
        const res = await r.pay(`${r.server.url}/bump`);
        if (res.status === 200) ok++;
      } catch {
        blocked++;
      }
    }
    const spent = r.server.paid().reduce((s, a) => s + BigInt(a), 0n);
    // 0.30 + 0.60 + 0.90 + 1.20 = 3.00, the next (1.50) would reach 4.50, then 1.80 would pass 5.00: the guard must stop before that.
    expect(spent).toBeLessThanOrEqual(BigInt(usdc("5")));
    expect(ok).toBe(r.server.paid().length);
    expect(ok).toBeGreaterThanOrEqual(4);
    expect(blocked).toBeGreaterThan(0);
    expect(r.codes()).toContain("OVER_DAILY_BUDGET");
  });
});

describe("agent failure modes", () => {
  it("tight loop on one endpoint is cut off by duplicate detection", async () => {
    const r = await make({ "/w": { price: usdc("0.01") } }, policy({ duplicateWindowSeconds: 3 }));
    await r.pay(`${r.server.url}/w`);
    await expect(r.pay(`${r.server.url}/w`)).rejects.toThrow(/DUPLICATE/);
    expect(r.server.paid()).toHaveLength(1);
  });
  it("runaway rate across many endpoints hits the per-minute cap", async () => {
    const routes = Object.fromEntries(Array.from({ length: 10 }, (_, i) => [`/p${i}`, { price: usdc("0.01") }]));
    const r = await make(routes, policy({ maxPaymentsPerMinute: 4 }));
    const results = await Promise.allSettled(Array.from({ length: 10 }, (_, i) => r.pay(`${r.server.url}/p${i}`)));
    expect(results.filter((x) => x.status === "fulfilled")).toHaveLength(4);
    expect(r.server.paid()).toHaveLength(4);
  });
  it("20 parallel requests with budget for 5 pay exactly 5 (no check-then-spend race)", async () => {
    const routes = Object.fromEntries(Array.from({ length: 20 }, (_, i) => [`/p${i}`, { price: usdc("1") }]));
    const r = await make(routes, policy({ maxPaymentsPerMinute: 100 }));
    const results = await Promise.allSettled(Array.from({ length: 20 }, (_, i) => r.pay(`${r.server.url}/p${i}`)));
    expect(results.filter((x) => x.status === "fulfilled")).toHaveLength(5);
    expect(r.server.paid()).toHaveLength(5);
    expect(r.scheme.signed).toHaveLength(5);
  });
  it("a paid response without a receipt still counts against the budget (fail closed)", async () => {
    const r = await make({ "/n": { price: usdc("1"), behavior: "no-receipt" } }, policy());
    await r.pay(`${r.server.url}/n`);
    expect(r.guard.audit.entries.map((e) => e.event)).toContain("payment_unconfirmed");
    expect(r.guard.stats().assets[0]?.used24h).toBe("1");
  });
});

describe("integration mistakes the guard catches", () => {
  it("forgetting guard.fetch() while host rules exist denies the payment instead of trusting the server's claim", async () => {
    const r = await make({ "/w": { price: usdc("0.01") } }, policy({ allowedHosts: ["127.0.0.1"] }));
    await expect(r.payWithoutContext(`${r.server.url}/w`)).rejects.toThrow(/REQUEST_CONTEXT_MISSING/);
    expect(r.scheme.signed).toHaveLength(0);
  });
  it("host allow-list works through guard.fetch()", async () => {
    const ok = await make({ "/w": { price: usdc("0.01") } }, policy({ allowedHosts: ["127.0.0.1"] }));
    expect((await ok.pay(`${ok.server.url}/w`)).status).toBe(200);
    const no = await make({ "/w": { price: usdc("0.01") } }, policy({ allowedHosts: ["only-this.example.com"] }));
    await expect(no.pay(`${no.server.url}/w`)).rejects.toThrow(/HOST_NOT_ALLOWED/);
  });
  it("a redirect from an allowed host to another host is judged by where the 402 really came from", async () => {
    const target = await make({ "/w": { price: usdc("0.01") } }, policy({ allowedHosts: ["127.0.0.1"] }));
    const port = Number(new URL(target.server.url).port);
    const hop = createServer((_q, s) => {
      s.writeHead(302, { location: `http://localhost:${port}/w` }).end();
    });
    await new Promise<void>((res) => hop.listen(0, "127.0.0.1", res));
    try {
      const url = `http://127.0.0.1:${(hop.address() as AddressInfo).port}/start`;
      await expect(target.pay(url)).rejects.toThrow(/HOST_NOT_ALLOWED/);
      expect(target.scheme.signed).toHaveLength(0);
    } finally {
      hop.close();
    }
  });
});

describe("kill switch", () => {
  it("halt() stops payments immediately, resume() restores them", async () => {
    const r = await make({ "/w": { price: usdc("0.01") } }, policy({ duplicateWindowSeconds: 0 }));
    r.guard.halt("incident 42");
    await expect(r.pay(`${r.server.url}/w`)).rejects.toThrow(/HALTED/);
    r.guard.resume();
    expect((await r.pay(`${r.server.url}/w`)).status).toBe(200);
  });
  it("a kill-switch file stops payments with no code change or restart", async () => {
    const f = join(tmp(), "STOP");
    const r = await make({ "/w": { price: usdc("0.01") } }, policy({ duplicateWindowSeconds: 0 }), { killSwitchFile: f });
    expect((await r.pay(`${r.server.url}/w`)).status).toBe(200);
    writeFileSync(f, "");
    await expect(r.pay(`${r.server.url}/w`)).rejects.toThrow(/HALTED/);
    rmSync(f);
    expect((await r.pay(`${r.server.url}/w`)).status).toBe(200);
  });
});

describe("human approval", () => {
  const pol = () => policy({}, { approvalAbove: usdc("0.10") });
  const routes = { "/big": { price: usdc("0.50") } };
  it("pays when the approver says yes, and shows the approver what it is approving", async () => {
    let seen: unknown;
    const r = await make(routes, pol(), {
      approver: (q) => {
        seen = q;
        return true;
      },
    });
    expect((await r.pay(`${r.server.url}/big`)).status).toBe(200);
    expect(seen).toMatchObject({ display: "0.5 USDC", symbol: "USDC" });
  });
  it("refuses when the approver says no", async () => {
    const r = await make(routes, pol(), { approver: () => false });
    await expect(r.pay(`${r.server.url}/big`)).rejects.toThrow(/APPROVAL_DENIED/);
    expect(r.scheme.signed).toHaveLength(0);
  });
  it("refuses when no approver is configured (fail closed)", async () => {
    const r = await make(routes, pol());
    await expect(r.pay(`${r.server.url}/big`)).rejects.toThrow(/NEEDS_APPROVAL_NO_APPROVER/);
  });
  it("refuses when the approver crashes", async () => {
    const r = await make(routes, pol(), {
      approver: () => {
        throw new Error("slack down");
      },
    });
    await expect(r.pay(`${r.server.url}/big`)).rejects.toThrow(/APPROVAL_DENIED/);
  });
  it("refuses when nobody answers in time", async () => {
    const r = await make(routes, pol(), { approver: () => new Promise<boolean>(() => {}), approvalTimeoutMs: 50 });
    await expect(r.pay(`${r.server.url}/big`)).rejects.toThrow(/APPROVAL_TIMEOUT/);
  });
  it("small payments never bother the approver", async () => {
    let asked = 0;
    const r = await make({ "/s": { price: usdc("0.05") } }, pol(), {
      approver: () => {
        asked++;
        return true;
      },
    });
    await r.pay(`${r.server.url}/s`);
    expect(asked).toBe(0);
  });
});

describe("audit log", () => {
  it("is a verifiable hash chain and detects edits", async () => {
    const dir = tmp();
    const path = join(dir, "audit.jsonl");
    const r = await make({ "/w": { price: usdc("0.01") } }, policy(), { auditPath: path });
    await r.pay(`${r.server.url}/w`);
    expect(AuditLog.verifyFile(path)).toEqual({ ok: true });
    const lines = (await import("node:fs")).readFileSync(path, "utf8").split("\n").filter(Boolean);
    const i = lines.findIndex((l) => l.includes('"payment_reserved"'));
    expect(i).toBeGreaterThan(0);
    lines[i] = lines[i]!.replace('"payment_reserved"', '"payment_nothing"');
    writeFileSync(path, lines.join("\n") + "\n");
    expect(AuditLog.verifyFile(path)).toMatchObject({ ok: false, brokenAtLine: i + 1 });
  });
  it("detects a deleted line in the middle", async () => {
    const dir = tmp();
    const path = join(dir, "audit.jsonl");
    const r = await make({ "/w": { price: usdc("0.01") } }, policy(), { auditPath: path });
    await r.pay(`${r.server.url}/w`);
    const lines = (await import("node:fs")).readFileSync(path, "utf8").split("\n").filter(Boolean);
    lines.splice(2, 1);
    writeFileSync(path, lines.join("\n") + "\n");
    expect(AuditLog.verifyFile(path).ok).toBe(false);
  });
  it("continues the chain across restarts and refuses to extend a corrupt file", () => {
    const path = join(tmp(), "a.jsonl");
    const a = new AuditLog({ path });
    a.append("x");
    a.append("y");
    const b = new AuditLog({ path });
    b.append("z");
    expect(AuditLog.verifyFile(path)).toEqual({ ok: true });
    writeFileSync(path, "garbage\n");
    expect(() => new AuditLog({ path })).toThrow(/corrupt/);
  });
  it("never logs payment signatures", async () => {
    const r = await make({ "/w": { price: usdc("0.01") } }, policy());
    await r.pay(`${r.server.url}/w`);
    expect(JSON.stringify(r.guard.audit.entries)).not.toContain("mock-sig");
  });
  it("a failing log sink cannot break payments", async () => {
    const r = await make({ "/w": { price: usdc("0.01") } }, policy(), {
      onAuditEvent: () => {
        throw new Error("sink down");
      },
    });
    expect((await r.pay(`${r.server.url}/w`)).status).toBe(200);
  });
});

describe("persistence", () => {
  it("SQLite store: spend survives a restart and two guards share one budget", async () => {
    const db = join(tmp(), "spend.db");
    const pol = policy({ duplicateWindowSeconds: 0 }, { dailyBudget: usdc("2"), maxPerPayment: usdc("1.5") });
    const first = await make({ "/a": { price: usdc("1.5") } }, pol, { store: new SqliteStore(db) });
    await first.pay(`${first.server.url}/a`);
    // A second process (new guard, same database file) must see the first one's spend.
    const second = await make({ "/b": { price: usdc("1.5") } }, pol, { store: new SqliteStore(db) });
    await expect(second.pay(`${second.server.url}/b`)).rejects.toThrow(/OVER_DAILY_BUDGET/);
    expect(existsSync(db)).toBe(true);
  });
  it("halt flag persists in the store", async () => {
    const db = join(tmp(), "spend.db");
    const a = new SpendGuard({ policy: policy(), store: new SqliteStore(db), allowAnyHost: true, allowAnyPayee: true });
    a.halt("compromise");
    const b = new SpendGuard({ policy: policy(), store: new SqliteStore(db), allowAnyHost: true, allowAnyPayee: true });
    expect(b.haltedReason()).toBe("compromise");
  });
  it("store is optional; the memory store is the default", () => {
    const g = new SpendGuard({ policy: policy(), store: new MemoryStore(), allowAnyHost: true, allowAnyPayee: true });
    expect(g.stats().assets[0]?.used24h).toBe("0");
  });
});

describe("official SDK compatibility", () => {
  it("coexists with the SDK's own per-payment spend controls (stricter one wins)", async () => {
    const { startMockServer } = await import("../examples/mock-x402-server.js");
    const server = await startMockServer({ "/w": { price: usdc("0.5") } });
    try {
      const scheme = new MockExactScheme();
      const client = new x402Client().register(BASE_SEPOLIA, scheme).setSpendControls({ maxAmountPerPayment: "$0.10" });
      new SpendGuard({ policy: policy(), allowAnyHost: true, allowAnyPayee: true }).attach(client);
      await expect(wrapFetchWithPayment(fetch, client)(`${server.url}/w`)).rejects.toThrow();
      expect(scheme.signed).toHaveLength(0);
    } finally {
      await server.close();
    }
  });
});
