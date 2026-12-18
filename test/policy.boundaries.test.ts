/**
 * Pins found by mutation testing (Stryker, src/policy.ts, first run: 83 survivors, score 75.9 %).
 *
 * A mutant is a deliberate small bug (a `>` turned into `>=`, a check removed). A survivor means no test noticed.
 * Each block below names the rule it protects and tests it from both sides of its boundary. The rules that are
 * equivalent mutants (the code cannot behave differently) are listed in docs/MUTATION-LEDGER.md instead.
 */
import { describe, expect, it } from "vitest";
import { evaluate, hostMatches, normalizeHost, resolvePolicy, usdc } from "../src/index.js";
import type { GuardPolicy, PaymentInput, SpendRecord } from "../src/index.js";
import { assertKnownKeys, parseHttpUrl, recordCounts } from "../src/policy.js";
import { BASE_SEPOLIA, PAY_TO, USDC_BASE_SEPOLIA, ATTACKER } from "../examples/mock-x402-server.js";
import { policy, rule } from "./helpers.js";

const NOW = 1_800_000_000_000;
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
  createdAt: NOW - 3_600_000,
  expiresAt: NOW - 3_600_000 + 120_000,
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
const run = (pol: GuardPolicy, i: PaymentInput, records: SpendRecord[] = []) => evaluate(resolvePolicy(pol), i, { records, now: NOW });
const verdict = (d: ReturnType<typeof run>) => (d.action === "deny" ? d.code : d.action);
const message = (d: ReturnType<typeof run>) => (d.action === "deny" ? d.message : d.action === "approve" ? d.reason : "");

describe("host spelling", () => {
  it("normalizeHost trims, lower-cases, drops trailing dots and only paired IPv6 brackets", () => {
    expect(normalizeHost("  Example.COM.. ")).toBe("example.com");
    expect(normalizeHost("example.com")).toBe("example.com");
    expect(normalizeHost("[::1]")).toBe("::1");
    expect(normalizeHost("[abc")).toBe("[abc"); // a lone bracket is not an IPv6 literal
    expect(normalizeHost("abc]")).toBe("abc]");
  });
  it("a wildcard needs at least one label in front: the bare suffix is not a host", () => {
    expect(hostMatches(".example.com", "*.example.com")).toBe(false);
    expect(hostMatches("a.example.com", "*.example.com")).toBe(true);
  });
});

describe("hints for misspelled keys", () => {
  const msg = (key: string) => {
    try {
      assertKnownKeys({ [key]: 1 }, ["schemes", "assets"], "policy");
    } catch (e) {
      return (e as Error).message;
    }
    return "";
  };
  it("suggests the key when it is up to three edits away, and not beyond", () => {
    expect(msg("schem")).toMatch(/did you mean "schemes"\?/); // 2 edits
    expect(msg("sche")).toMatch(/did you mean "schemes"\?/); // 3 edits: the limit itself
    expect(msg("sch")).not.toMatch(/did you mean/); // 4 edits
    expect(msg("zzzzzzzzzzzz")).not.toMatch(/did you mean|Stryker/);
  });
  it("is not fooled by letters in front: an inserted prefix still counts as edits", () => {
    expect(msg("xxxschemes")).toMatch(/did you mean "schemes"\?/); // 3 insertions
    expect(msg("xxxxschemes")).not.toMatch(/did you mean/); // 4
  });
  it("names where it happened", () => {
    expect(msg("nope")).toMatch(/^policy: unknown key "nope"/);
  });
});

describe("what resolvePolicy refuses, and what it says", () => {
  const base = (a: Partial<GuardPolicy["assets"][number]> = {}, p: Partial<GuardPolicy> = {}): GuardPolicy => policy(p, a);
  it("needs at least one asset", () => {
    expect(() => resolvePolicy(undefined as unknown as GuardPolicy)).toThrow(/policy.assets must list at least one allowed asset/);
    expect(() => resolvePolicy({ assets: [] })).toThrow(/policy.assets must list at least one allowed asset/);
    expect(() => resolvePolicy({ assets: "x" as never })).toThrow(/policy.assets must list/);
  });
  it("names the place of an unknown key", () => {
    expect(() => resolvePolicy({ ...base(), allowedPayto: [] } as never)).toThrow(/^policy: unknown key "allowedPayto"/);
    expect(() => resolvePolicy(base({ maxPerpayment: "1" } as never))).toThrow(/^policy asset USDC: unknown key "maxPerpayment"/);
    expect(() => resolvePolicy({ assets: [{ ...rule(), symbol: undefined, bogus: 1 } as never] })).toThrow(/^policy asset \?: unknown key/);
  });
  it.each(["maxPerPayment", "dailyBudget", "totalBudget", "approvalAbove"] as const)(
    "refuses %s that is not an atomic integer, naming it",
    (k) => {
      for (const bad of ["1.5", "-1", "abc", "1e6"]) {
        expect(() => resolvePolicy(base({ [k]: bad }))).toThrow(
          new RegExp(`policy asset USDC: ${k} must be an atomic-unit integer string`),
        );
      }
    },
  );
  it("accepts the optional amounts when they are valid", () => {
    expect(() => resolvePolicy(base({ totalBudget: usdc("50"), approvalAbove: usdc("0.5") }))).not.toThrow();
  });
  it("decimals: 0 and 36 are fine, -1, 37, 1.5 and NaN are not", () => {
    for (const ok of [0, 6, 36]) expect(() => resolvePolicy(base({ decimals: ok }))).not.toThrow();
    for (const bad of [-1, 37, 1.5, Number.NaN])
      expect(() => resolvePolicy(base({ decimals: bad }))).toThrow(/policy asset USDC: bad decimals/);
  });
  it("numbers: the lower bound is allowed, below it is not, and the message names the field", () => {
    expect(() => resolvePolicy(base({}, { maxTimeoutSeconds: 1 }))).not.toThrow();
    expect(() => resolvePolicy(base({}, { maxTimeoutSeconds: 0 }))).toThrow(/policy.maxTimeoutSeconds must be a number >= 1/);
    expect(() => resolvePolicy(base({}, { maxPaymentsPerMinute: 0 }))).toThrow(/policy.maxPaymentsPerMinute must be a number >= 1/);
    expect(() => resolvePolicy(base({}, { duplicateWindowSeconds: 0 }))).not.toThrow();
    expect(() => resolvePolicy(base({}, { duplicateWindowSeconds: -1 }))).toThrow(/policy.duplicateWindowSeconds must be a number >= 0/);
    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY])
      expect(() => resolvePolicy(base({}, { maxTimeoutSeconds: bad }))).toThrow(/maxTimeoutSeconds/);
  });
  it("defaults are the careful ones", () => {
    const p = resolvePolicy({ assets: [rule()] });
    expect(p).toMatchObject({
      schemes: ["exact"],
      requireHttps: true,
      allowInsecureLocalhost: false,
      requireResourceHostMatch: true,
      maxTimeoutSeconds: 300,
      maxPaymentsPerMinute: 30,
      duplicateWindowSeconds: 3,
      approveNewPayees: false,
    });
  });
  it("plain http is refused by default, and allowed only for localhost when asked", () => {
    const http = input({ url: "http://api.example.com/x", requestUrl: "http://api.example.com/x" });
    expect(verdict(run({ assets: [rule()] }, http))).toBe("INSECURE_URL");
    expect(message(run({ assets: [rule()] }, http))).toMatch(/plain http/);
    const local = input({ url: "http://localhost/x", requestUrl: "http://localhost/x", requestHost: "localhost" });
    expect(verdict(run({ assets: [rule()] }, local))).toBe("INSECURE_URL");
    expect(verdict(run({ assets: [rule()], allowInsecureLocalhost: true }, local))).toBe("allow");
    expect(verdict(run({ assets: [rule()], allowInsecureLocalhost: true }, http))).toBe("INSECURE_URL"); // not local
  });
});

describe("which URLs count as URLs", () => {
  it("only http and https", () => {
    expect(parseHttpUrl("https://a.example/x")?.hostname).toBe("a.example");
    expect(parseHttpUrl("http://a.example/x")?.hostname).toBe("a.example");
    for (const bad of ["ftp://a.example/x", "file:///etc/passwd", "javascript:alert(1)", "data:text/plain,hi", "not a url", ""])
      expect(parseHttpUrl(bad)).toBeNull();
  });
});

describe("which records still count", () => {
  const r = (state: SpendRecord["state"], expiresAt: number) => rec({ state, expiresAt });
  it("settled always, failed never, reserved and signed only until they expire (the expiry instant itself is over)", () => {
    expect(recordCounts(r("settled", NOW - 1), NOW)).toBe(true);
    expect(recordCounts(r("failed", NOW + 1_000_000), NOW)).toBe(false);
    for (const s of ["reserved", "signed"] as const) {
      expect(recordCounts(r(s, NOW + 1), NOW)).toBe(true);
      expect(recordCounts(r(s, NOW), NOW)).toBe(false);
      expect(recordCounts(r(s, NOW - 1), NOW)).toBe(false);
    }
  });
});

describe("single-payment checks", () => {
  it("authorization validity: the limit is allowed, one second more is not, nonsense is not", () => {
    expect(
      verdict(run({ assets: [rule()], allowInsecureLocalhost: true, maxTimeoutSeconds: 300 }, input({ maxTimeoutSeconds: 300 }))),
    ).toBe("allow");
    const over = run({ assets: [rule()], maxTimeoutSeconds: 300 }, input({ maxTimeoutSeconds: 301 }));
    expect(verdict(over)).toBe("TIMEOUT_TOO_LONG");
    expect(message(over)).toMatch(/301s exceeds 300s/);
    expect(verdict(run({ assets: [rule()] }, input({ maxTimeoutSeconds: Number.NaN })))).toBe("TIMEOUT_INVALID");
  });
  it("messages say what was refused", () => {
    const p = { assets: [rule()] };
    expect(message(run(p, input({ scheme: "upto" })))).toMatch(/scheme "upto" is not allowed/);
    expect(message(run(p, input({ asset: "0x00000000000000000000000000000000000000aa" })))).toMatch(
      /asset 0x0+aa on eip155:84532 is not allowed/,
    );
    expect(message(run(p, input({ amount: "0" })))).toMatch(/not a positive integer/);
    expect(message(run({ ...p, blockedPayTo: [ATTACKER] }, input({ payTo: ATTACKER })))).toMatch(/recipient is blocked/);
    expect(message(run({ ...p, allowedPayTo: [PAY_TO] }, input({ payTo: ATTACKER })))).toMatch(/not on the allow-list/);
    expect(message(run(p, input({ amount: usdc("2") })))).toMatch(/per-payment limit of 1 USDC/);
  });
});

describe("when the guard needs to know the request URL", () => {
  const noRequest = input({ requestUrl: "" });
  const ctxMissing = (pol: GuardPolicy) => verdict(run(pol, noRequest));
  it("any one of the three host rules is enough to need it", () => {
    expect(ctxMissing({ assets: [rule()], requireResourceHostMatch: true })).toBe("REQUEST_CONTEXT_MISSING");
    expect(ctxMissing({ assets: [rule()], requireResourceHostMatch: false, allowedHosts: ["api.example.com"] })).toBe(
      "REQUEST_CONTEXT_MISSING",
    );
    expect(ctxMissing({ assets: [rule()], requireResourceHostMatch: false, blockedHosts: ["evil.example"] })).toBe(
      "REQUEST_CONTEXT_MISSING",
    );
    expect(message(run({ assets: [rule()] }, noRequest))).toMatch(/call the API through guard.fetch\(\)/);
  });
  it("with none of them it is not needed, and the URL in the 402 is used", () => {
    expect(ctxMissing({ assets: [rule()], requireResourceHostMatch: false })).toBe("allow");
  });
  it("an unusable URL in the 402 is refused when nothing else names the host", () => {
    const d = run({ assets: [rule()], requireResourceHostMatch: false }, input({ url: "not a url", requestUrl: "" }));
    expect(verdict(d)).toBe("INSECURE_URL");
    expect(message(d)).toMatch(/not a valid http\(s\) URL/);
  });
  it("a block list blocks when ANY pattern matches, not only when all do", () => {
    const d = run({ assets: [rule()], blockedHosts: ["other.example", "api.example.com"] }, input());
    expect(verdict(d)).toBe("HOST_BLOCKED");
    expect(message(d)).toMatch(/host api.example.com is blocked/);
  });
  it("messages for the host rules", () => {
    expect(message(run({ assets: [rule()], allowedHosts: ["other.example"] }, input()))).toMatch(
      /host api.example.com is not on the allow-list/,
    );
    const d = run({ assets: [rule()] }, input({ url: "https://trusted.example/x" }));
    expect(verdict(d)).toBe("RESOURCE_HOST_MISMATCH");
    expect(message(d)).toMatch(/on behalf of trusted.example, but api.example.com was requested/);
  });
});

describe("budgets", () => {
  it("only records of the same network and asset count against an asset's budget", () => {
    const other = rec({ asset: "0x00000000000000000000000000000000000000aa", amount: usdc("100") });
    const otherNet = rec({ network: "eip155:1", amount: usdc("100") });
    expect(verdict(run({ assets: [rule()] }, input(), [other, otherNet]))).toBe("allow");
    expect(verdict(run({ assets: [rule()] }, input(), [rec({ amount: usdc("4.95") })]))).toBe("OVER_DAILY_BUDGET");
  });
  it("the daily message shows both numbers", () => {
    expect(message(run({ assets: [rule()] }, input(), [rec({ amount: usdc("4.95") })]))).toMatch(
      /daily budget of 5 USDC \(spent or reserved: 4.95\)/,
    );
  });
  it("the lifetime budget: reaching it exactly is fine, one unit over is not, and it is only read when set", () => {
    const total = { assets: [rule({ totalBudget: usdc("2"), dailyBudget: usdc("50"), maxPerPayment: usdc("5") })] };
    expect(
      verdict(
        run(total, input({ amount: usdc("1") }), [
          rec({ amount: usdc("1"), createdAt: NOW - 3 * 86_400_000, expiresAt: NOW - 3 * 86_400_000 }),
        ]),
      ),
    ).toBe("allow");
    const over = run(total, input({ amount: usdc("1.000001") }), [
      rec({ amount: usdc("1"), createdAt: NOW - 3 * 86_400_000, expiresAt: NOW - 3 * 86_400_000 }),
    ]);
    expect(verdict(over)).toBe("OVER_TOTAL_BUDGET");
    expect(message(over)).toMatch(/total budget of 2 USDC/);
    expect(verdict(run({ assets: [rule()] }, input(), [rec({ amount: usdc("1") })]))).toBe("allow");
  });
});

describe("rate limit", () => {
  const p = { assets: [rule()], maxPaymentsPerMinute: 2, duplicateWindowSeconds: 0 };
  const recent = (o: Partial<SpendRecord> = {}) => rec({ createdAt: NOW - 10_000, expiresAt: NOW + 50_000, state: "signed", ...o });
  it("denies when the count in the last minute reaches the limit, not before", () => {
    expect(verdict(run(p, input(), [recent()]))).toBe("allow");
    const d = run(p, input(), [recent(), recent()]);
    expect(verdict(d)).toBe("RATE_LIMIT");
    expect(message(d)).toMatch(/more than 2 payments in the last minute/);
  });
  it("failed payments and payments older than a minute do not count; the minute mark itself is outside", () => {
    expect(verdict(run(p, input(), [recent(), recent({ state: "failed" })]))).toBe("allow");
    expect(verdict(run(p, input(), [recent(), recent({ createdAt: NOW - 60_001 })]))).toBe("allow");
    expect(verdict(run(p, input(), [recent(), recent({ createdAt: NOW - 60_000 })]))).toBe("allow");
    expect(verdict(run(p, input(), [recent(), recent({ createdAt: NOW - 59_999 })]))).toBe("RATE_LIMIT");
  });
});

describe("duplicates", () => {
  const p = { assets: [rule()], duplicateWindowSeconds: 3 };
  const same = (o: Partial<SpendRecord> = {}) =>
    rec({ createdAt: NOW - 1_000, expiresAt: NOW + 59_000, state: "signed", amount: usdc("0.10"), ...o });
  it("an identical recent payment is a loop", () => {
    const d = run(p, input(), [same()]);
    expect(verdict(d)).toBe("DUPLICATE");
    expect(message(d)).toMatch(/within 3s; looks like a loop/);
  });
  it("any single difference makes it a different payment", () => {
    expect(verdict(run(p, input(), [same({ url: "https://api.example.com/other" })]))).toBe("allow");
    expect(verdict(run(p, input(), [same({ payTo: ATTACKER })]))).toBe("allow");
    expect(verdict(run(p, input(), [same({ amount: usdc("0.2") })]))).toBe("allow");
    expect(verdict(run(p, input(), [same({ asset: "0x00000000000000000000000000000000000000aa" })]))).toBe("allow");
    expect(verdict(run(p, input(), [same({ network: "eip155:1" })]))).toBe("allow");
    expect(verdict(run(p, input(), [same({ state: "failed" })]))).toBe("allow");
  });
  it("addresses and tokens are compared without regard to letter case", () => {
    const upper = same({ payTo: PAY_TO.toUpperCase().replace("0X", "0x"), asset: USDC_BASE_SEPOLIA.toUpperCase().replace("0X", "0x") });
    expect(verdict(run(p, input(), [upper]))).toBe("DUPLICATE");
  });
  it("the window: its edge is outside, and a window of 0 turns the check off", () => {
    expect(verdict(run(p, input(), [same({ createdAt: NOW - 3_000 })]))).toBe("allow");
    expect(verdict(run(p, input(), [same({ createdAt: NOW - 2_999 })]))).toBe("DUPLICATE");
    expect(verdict(run({ ...p, duplicateWindowSeconds: 0 }, input(), [same()]))).toBe("allow");
  });
  it("is compared against the URL that was requested, not the one the 402 claims", () => {
    const i = input({ url: "https://api.example.com/claimed", requestUrl: "https://api.example.com/x" });
    expect(verdict(run({ ...p, requireResourceHostMatch: false }, i, [same({ url: "https://api.example.com/x" })]))).toBe("DUPLICATE");
  });
});

describe("approval", () => {
  it("above the threshold asks, at the threshold does not, and says why", () => {
    const p = { assets: [rule({ approvalAbove: usdc("0.10") })], duplicateWindowSeconds: 0 };
    expect(verdict(run(p, input({ amount: usdc("0.10") })))).toBe("allow");
    const d = run(p, input({ amount: usdc("0.100001") }));
    expect(d.action).toBe("approve");
    expect(message(d)).toMatch(/above approval threshold of 0.1 USDC/);
  });
  it("a new recipient is one that has no SETTLED payment, compared without regard to case", () => {
    const p = { assets: [rule()], approveNewPayees: true, duplicateWindowSeconds: 0 };
    const first = run(p, input());
    expect(first.action).toBe("approve");
    expect(message(first)).toMatch(/first payment to this recipient/);
    expect(run(p, input(), [rec({ state: "signed", expiresAt: NOW + 1_000 })]).action).toBe("approve"); // not settled: not known yet
    expect(run(p, input(), [rec({ state: "failed" })]).action).toBe("approve");
    expect(run(p, input(), [rec({ payTo: ATTACKER })]).action).toBe("approve"); // a different recipient settled
    expect(run(p, input(), [rec()]).action).toBe("allow");
    expect(run(p, input(), [rec({ payTo: PAY_TO.toUpperCase().replace("0X", "0x") })]).action).toBe("allow");
  });
});

/** Second round: the 8 survivors of the re-run, the killable ones. */
describe("second round of survivors", () => {
  const DAY = 86_400_000;
  const global = (o: Partial<GuardPolicy> = {}): GuardPolicy => ({
    assets: [rule({ usdPegged: true, dailyBudget: usdc("50"), maxPerPayment: usdc("5") })],
    globalDailyBudgetUsd: usdc("10"),
    duplicateWindowSeconds: 0,
    ...o,
  });
  it("a pattern that merely ends in '*.' is not a wildcard", () => {
    expect(hostMatches("a*", "a*.")).toBe(true); // the exact (odd) spelling matches itself, nothing else
    expect(hostMatches("a.b", "a*.")).toBe(false);
  });
  it("the combined budget names the assets that are not marked and says what is wrong", () => {
    expect(() =>
      resolvePolicy({
        assets: [rule({ usdPegged: true }), rule({ symbol: "EURC", asset: "0x00000000000000000000000000000000000000ee" })],
        globalDailyBudgetUsd: usdc("10"),
      }),
    ).toThrow(/needs every asset to be marked usdPegged: true \(not marked: EURC\)\. A price the guard cannot know cannot be added up\./);
  });
  it("the combined budget uses the same 24 h edge as the per-asset one: a record exactly a day old is out", () => {
    const old = (d: number) => rec({ amount: usdc("10"), createdAt: NOW - DAY + d, expiresAt: NOW - DAY + d });
    expect(verdict(run(global(), input({ amount: usdc("1") }), [old(0)]))).toBe("allow");
    expect(verdict(run(global(), input({ amount: usdc("1") }), [old(1)]))).toBe("OVER_GLOBAL_BUDGET");
  });
  it("the combined budget message shows the limit and what is already spent", () => {
    const d = run(global(), input({ amount: usdc("1") }), [rec({ amount: usdc("9.5"), createdAt: NOW - 1_000, expiresAt: NOW })]);
    expect(verdict(d)).toBe("OVER_GLOBAL_BUDGET");
    expect(message(d)).toMatch(/combined daily budget of 10 USD across all assets \(spent or reserved: 9.5\)/);
  });
  it("with the duplicate check off, even a record dated in the future is no duplicate", () => {
    const future = rec({ createdAt: NOW + 5_000, expiresAt: NOW + 65_000, state: "signed", amount: usdc("0.10") });
    expect(verdict(run({ assets: [rule()], duplicateWindowSeconds: 0 }, input(), [future]))).toBe("allow");
    expect(verdict(run({ assets: [rule()], duplicateWindowSeconds: 3 }, input(), [future]))).toBe("DUPLICATE");
  });
});

describe("validity of the authorization (audit W3): both ends are checked", () => {
  const p = { assets: [rule()], maxTimeoutSeconds: 300 };
  it.each([
    0,
    -1,
    0.5,
    9,
    9.999,
    Number.NaN,
    Number.POSITIVE_INFINITY,
    Number.NEGATIVE_INFINITY,
    "60" as unknown as number,
    null as unknown as number,
  ])("%j is refused as TIMEOUT_INVALID", (v) => {
    expect(verdict(run(p, input({ maxTimeoutSeconds: v })))).toBe("TIMEOUT_INVALID");
  });
  it("10 s and the maximum are fine, one second over is too long", () => {
    expect(verdict(run(p, input({ maxTimeoutSeconds: 10 })))).toBe("allow");
    expect(verdict(run(p, input({ maxTimeoutSeconds: 300 })))).toBe("allow");
    expect(verdict(run(p, input({ maxTimeoutSeconds: 301 })))).toBe("TIMEOUT_TOO_LONG");
  });
  it("when the policy maximum is below 10 s the lower bound follows it, so a legal setting is not unreachable", () => {
    expect(verdict(run({ assets: [rule()], maxTimeoutSeconds: 5 }, input({ maxTimeoutSeconds: 5 })))).toBe("allow");
    expect(verdict(run({ assets: [rule()], maxTimeoutSeconds: 5 }, input({ maxTimeoutSeconds: 4 })))).toBe("TIMEOUT_INVALID");
  });
});
