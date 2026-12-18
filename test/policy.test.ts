import { describe, expect, it } from "vitest";
import { evaluate, hostMatches, resolvePolicy, usdc } from "../src/index.js";
import type { PaymentInput, SpendRecord } from "../src/index.js";
import { BASE_SEPOLIA, PAY_TO, USDC_BASE_SEPOLIA } from "../examples/mock-x402-server.js";
import { policy } from "./helpers.js";

const NOW = 1_800_000_000_000;
const HOUR = 3_600_000;
const input = (o: Partial<PaymentInput> = {}): PaymentInput => ({
  url: "https://api.example.com/x",
  requestUrl: "https://api.example.com/x",
  requestHost: "api.example.com",
  network: BASE_SEPOLIA,
  asset: USDC_BASE_SEPOLIA,
  amount: usdc("0.10"),
  payTo: PAY_TO,
  scheme: "exact",
  maxTimeoutSeconds: 60,
  ...o,
});
const rec = (o: Partial<SpendRecord> = {}): SpendRecord => ({
  id: Math.random().toString(36),
  createdAt: NOW - HOUR,
  expiresAt: NOW - HOUR + 120_000,
  state: "settled",
  network: BASE_SEPOLIA,
  asset: USDC_BASE_SEPOLIA,
  amount: usdc("1"),
  payTo: PAY_TO,
  scheme: "exact",
  host: "api.example.com",
  url: "https://api.example.com/x",
  ...o,
});
const run = (pol: ReturnType<typeof policy>, i: PaymentInput, records: SpendRecord[] = []) =>
  evaluate(resolvePolicy(pol), i, { records, now: NOW });
const code = (d: ReturnType<typeof run>) => (d.action === "deny" ? d.code : d.action);

describe("hostMatches", () => {
  it("exact and wildcard", () => {
    expect(hostMatches("api.example.com", "api.example.com")).toBe(true);
    expect(hostMatches("a.example.com", "*.example.com")).toBe(true);
    expect(hostMatches("a.b.example.com", "*.example.com")).toBe(true);
  });
  it("wildcard does not match the apex or look-alikes", () => {
    expect(hostMatches("example.com", "*.example.com")).toBe(false);
    expect(hostMatches("evilexample.com", "*.example.com")).toBe(false);
    expect(hostMatches("example.com.evil.com", "*.example.com")).toBe(false);
    expect(hostMatches("example.com.evil.com", "example.com")).toBe(false);
  });
});

describe("resolvePolicy", () => {
  it("refuses empty or malformed configs", () => {
    expect(() => resolvePolicy({ assets: [] })).toThrow();
    expect(() => resolvePolicy(policy({}, { dailyBudget: "5.0" }))).toThrow();
    expect(() => resolvePolicy(policy({}, { maxPerPayment: "-1" }))).toThrow();
    expect(() => resolvePolicy(policy({ maxPaymentsPerMinute: 0 }))).toThrow();
  });
  it("freezes the resolved policy so nothing can loosen it at runtime", () => {
    const p = resolvePolicy(policy());
    expect(() => {
      (p as { requireHttps: boolean }).requireHttps = false;
    }).toThrow();
  });
});

describe("evaluate: stateless rules", () => {
  it("allows a normal payment", () => expect(code(run(policy(), input()))).toBe("allow"));
  it.each(["0", "-1", "1e6", "0x10", "1.5", "", "abc"])("denies malformed amount %j", (amount) => {
    expect(code(run(policy(), input({ amount })))).toBe("INVALID_AMOUNT");
  });
  it("denies unknown assets and networks", () => {
    expect(code(run(policy(), input({ asset: "0xdead" })))).toBe("ASSET_NOT_ALLOWED");
    expect(code(run(policy(), input({ network: "eip155:1" })))).toBe("ASSET_NOT_ALLOWED");
  });
  it("matches asset addresses case-insensitively", () => {
    expect(code(run(policy(), input({ asset: USDC_BASE_SEPOLIA.toLowerCase() })))).toBe("allow");
  });
  it("denies other schemes", () => expect(code(run(policy(), input({ scheme: "upto" })))).toBe("SCHEME_NOT_ALLOWED"));
  it("per-payment cap: equal is fine, one atomic unit over is not", () => {
    expect(code(run(policy(), input({ amount: usdc("1") })))).toBe("allow");
    expect(code(run(policy(), input({ amount: "1000001" })))).toBe("OVER_PER_PAYMENT");
  });
  it("denies long-lived authorizations", () => {
    expect(code(run(policy(), input({ maxTimeoutSeconds: 301 })))).toBe("TIMEOUT_TOO_LONG");
    expect(code(run(policy(), input({ maxTimeoutSeconds: Number.NaN })))).toBe("TIMEOUT_TOO_LONG");
  });
  it("payee allow/block lists, case-insensitive", () => {
    expect(code(run(policy({ allowedPayTo: [PAY_TO.toUpperCase()] }), input()))).toBe("allow");
    expect(code(run(policy({ allowedPayTo: ["0x2222222222222222222222222222222222222222"] }), input()))).toBe("PAYEE_NOT_ALLOWED");
    expect(code(run(policy({ blockedPayTo: [PAY_TO] }), input()))).toBe("PAYEE_BLOCKED");
  });
});

describe("evaluate: hosts and URLs", () => {
  const pol = () => policy({ allowedHosts: ["api.example.com", "*.trusted.io"] });
  it("allows listed hosts and wildcard subdomains", () => {
    expect(code(run(pol(), input()))).toBe("allow");
    const u = "https://data.trusted.io/q";
    expect(code(run(pol(), input({ url: u, requestUrl: u })))).toBe("allow");
  });
  it("denies unlisted hosts", () => {
    const u = "https://evil.com/q";
    expect(code(run(pol(), input({ url: u, requestUrl: u })))).toBe("HOST_NOT_ALLOWED");
  });
  it("userinfo trick: https://api.example.com@evil.com is evil.com", () => {
    const u = "https://api.example.com@evil.com/q";
    expect(code(run(pol(), input({ url: u, requestUrl: u })))).toBe("HOST_NOT_ALLOWED");
  });
  it("lookalike suffix is rejected", () => {
    const u = "https://api.example.com.evil.com/q";
    expect(code(run(pol(), input({ url: u, requestUrl: u })))).toBe("HOST_NOT_ALLOWED");
  });
  it("blocked host wins", () => {
    expect(code(run(policy({ blockedHosts: ["api.example.com"] }), input()))).toBe("HOST_BLOCKED");
  });
  it("server claiming a different host than requested is denied", () => {
    expect(code(run(policy(), input({ url: "https://trusted.example.com/x" })))).toBe("RESOURCE_HOST_MISMATCH");
  });
  it("denies plain http, except localhost when explicitly allowed", () => {
    const h = "http://api.example.com/x";
    expect(code(run(policy(), input({ url: h, requestUrl: h })))).toBe("INSECURE_URL");
    const l = "http://localhost:4020/x";
    expect(code(run(policy(), input({ url: l, requestUrl: l })))).toBe("allow");
    expect(code(run(policy({ allowInsecureLocalhost: false }), input({ url: l, requestUrl: l })))).toBe("INSECURE_URL");
  });
  it("fails closed when host rules exist but the real request URL is unknown", () => {
    const i = input();
    delete i.requestUrl;
    delete i.requestHost;
    expect(code(run(policy({ allowedHosts: ["api.example.com"] }), i))).toBe("REQUEST_CONTEXT_MISSING");
  });
});

describe("evaluate: budgets", () => {
  it("daily budget boundary is exact", () => {
    const spent = [rec({ amount: usdc("4.9") })];
    expect(code(run(policy(), input({ amount: usdc("0.10") }), spent))).toBe("allow");
    expect(code(run(policy(), input({ amount: "100001" }), spent))).toBe("OVER_DAILY_BUDGET");
  });
  it("spend older than 24h rolls off", () => {
    const old = [rec({ amount: usdc("5"), createdAt: NOW - 25 * HOUR })];
    expect(code(run(policy(), input(), old))).toBe("allow");
    const recent = [rec({ amount: usdc("5"), createdAt: NOW - 23 * HOUR })];
    expect(code(run(policy(), input(), recent))).toBe("OVER_DAILY_BUDGET");
  });
  it("reservations count until their authorization expires, then stop counting", () => {
    const live = [rec({ state: "signed", amount: usdc("5"), createdAt: NOW - 1000, expiresAt: NOW + 60_000 })];
    expect(code(run(policy(), input(), live))).toBe("OVER_DAILY_BUDGET");
    const dead = [rec({ state: "signed", amount: usdc("5"), createdAt: NOW - 200_000, expiresAt: NOW - 1 })];
    expect(code(run(policy(), input(), dead))).toBe("allow");
  });
  it("failed payments do not count", () => {
    expect(code(run(policy(), input(), [rec({ state: "failed", amount: usdc("5") })]))).toBe("allow");
  });
  it("budgets are per asset/network", () => {
    const other = [rec({ network: "eip155:8453", amount: usdc("5") })];
    expect(code(run(policy(), input(), other))).toBe("allow");
  });
  it("lifetime budget counts older spend too", () => {
    const old = [rec({ amount: usdc("9.95"), createdAt: NOW - 30 * 24 * HOUR })];
    expect(code(run(policy({}, { totalBudget: usdc("10") }), input({ amount: usdc("0.10") }), old))).toBe("OVER_TOTAL_BUDGET");
  });
});

describe("evaluate: velocity, duplicates, approvals", () => {
  it("rate limit", () => {
    const burst = Array.from({ length: 3 }, (_, i) =>
      rec({ createdAt: NOW - 1000 * (i + 1), amount: "1", url: `https://api.example.com/${i}` }),
    );
    expect(code(run(policy({ maxPaymentsPerMinute: 3 }), input(), burst))).toBe("RATE_LIMIT");
    expect(code(run(policy({ maxPaymentsPerMinute: 4 }), input(), burst))).toBe("allow");
  });
  it("duplicate payments inside the window look like a loop", () => {
    const prev = [rec({ createdAt: NOW - 1000, amount: usdc("0.10") })];
    expect(code(run(policy({ duplicateWindowSeconds: 3 }), input(), prev))).toBe("DUPLICATE");
    expect(code(run(policy({ duplicateWindowSeconds: 0 }), input(), prev))).toBe("allow");
    expect(code(run(policy({ duplicateWindowSeconds: 3 }), input(), [rec({ createdAt: NOW - 5000, amount: usdc("0.10") })]))).toBe("allow");
  });
  it("approval threshold", () => {
    const pol = policy({}, { approvalAbove: usdc("0.50") });
    expect(code(run(pol, input({ amount: usdc("0.50") })))).toBe("allow");
    expect(code(run(pol, input({ amount: usdc("0.51") })))).toBe("approve");
  });
  it("new payee approval only until the first settled payment", () => {
    const pol = policy({ approveNewPayees: true });
    expect(code(run(pol, input()))).toBe("approve");
    expect(code(run(pol, input(), [rec({ createdAt: NOW - 10 * 24 * HOUR })]))).toBe("allow");
  });
});
