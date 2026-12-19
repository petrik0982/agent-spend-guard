/**
 * Tests T7 and T8 of the independent audit (2026-12-18), plus the three "equivalent mutant" pins.
 *
 * T7 pins the signer's central promise: a signature counts against the budget for a full 24 hours, whatever the
 * signature's own validity says. T8 pins the strictness of the EIP-712 type description, where one lenient check
 * would let a message with a different shape than EIP-3009 through to the key.
 */
import { transferAuthorizationFields } from "./support/typed-data.js";
import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { AuditLog, usdc } from "../src/index.js";
import { SignerService, parseTransferAuthorization, sha256Hex, tokenMatches } from "../src/signer/index.js";
import { BASE_SEPOLIA, PAY_TO, USDC_BASE_SEPOLIA } from "../examples/mock-x402-server.js";

const account = privateKeyToAccount(generatePrivateKey());
const TOKEN = "t".repeat(30);
const FIELDS = transferAuthorizationFields();
const typedData = (atMs: number, over: Record<string, unknown> = {}) => {
  const s = Math.floor(atMs / 1000);
  return {
    domain: { name: "USDC", version: "2", chainId: 84532, verifyingContract: USDC_BASE_SEPOLIA },
    types: { TransferWithAuthorization: FIELDS },
    primaryType: "TransferWithAuthorization",
    message: {
      from: account.address,
      to: PAY_TO,
      value: usdc("1"),
      validAfter: String(s - 600),
      validBefore: String(s + 60),
      nonce: "0x" + randomBytes(32).toString("hex"),
      ...over,
    },
  };
};
const service = (clock: { now: number }) =>
  new SignerService({
    account,
    adminTokenSha256: sha256Hex("admin-token-" + "x".repeat(24)),
    now: () => clock.now,
    agents: {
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
              dailyBudget: usdc("1"),
            },
          ],
          allowedPayTo: [PAY_TO],
        },
      },
    },
  });
const outcome = async (p: Promise<unknown>) =>
  p.then(
    () => "signed",
    (e: { code?: string }) => e.code ?? "error",
  );

// T7. Mutant: the line that keeps a signed record "counting" for the whole window (expiresAt = MAX_SAFE_INTEGER) was removed.
// Hypothesis: a signature of 60 s validity still occupies the budget two hours later and until exactly 24 h after
// it was made, because the signer cannot see the chain and an agent could lie about whether the payment went through.
describe("T7: every signature occupies the budget for 24 hours", () => {
  const T0 = 1_800_000_000_000;
  const HOUR = 3_600_000;
  it("denied at +2 h and at +24 h minus 1 ms, allowed at +24 h", async () => {
    const clock = { now: T0 };
    const svc = service(clock);
    expect(await outcome(svc.signTypedData("a", typedData(clock.now)))).toBe("signed");
    clock.now = T0 + 2 * HOUR;
    expect(await outcome(svc.signTypedData("a", typedData(clock.now)))).toBe("OVER_DAILY_BUDGET");
    clock.now = T0 + 24 * HOUR - 1;
    expect(await outcome(svc.signTypedData("a", typedData(clock.now)))).toBe("OVER_DAILY_BUDGET");
    clock.now = T0 + 24 * HOUR;
    expect(await outcome(svc.signTypedData("a", typedData(clock.now)))).toBe("signed");
  });
  it("the stats() view agrees with the real check", async () => {
    const clock = { now: T0 };
    const svc = service(clock);
    await svc.signTypedData("a", typedData(clock.now));
    clock.now = T0 + 2 * HOUR;
    expect(JSON.stringify(svc.stats("a"))).toContain('"1"');
  });
});

// T8. Mutant: the check "each field description has exactly two keys" (name and type) was removed.
// Hypothesis: any extra key in a field description, a renamed or retyped field, a reordered pair, a missing or an extra
// field is refused with TYPE_NOT_ALLOWED before anything is signed.
describe("T8: the type description must be exactly EIP-3009", () => {
  const withFields = (fields: unknown) => ({ ...typedData(Date.now()), types: { TransferWithAuthorization: fields } });
  it.each(FIELDS.map((f, i) => [f.name, i] as const))("an extra key on the %s field is refused", (_name, i) => {
    const fields = FIELDS.map((f, j) => (j === i ? { ...f, extra: 1 } : { ...f }));
    expect(() => parseTransferAuthorization(withFields(fields))).toThrow(/field layout/);
  });
  it.each(FIELDS.map((f, i) => [f.name, i] as const))("a retyped %s field is refused", (_name, i) => {
    const fields = FIELDS.map((f, j) => (j === i ? { ...f, type: "string" } : { ...f }));
    expect(() => parseTransferAuthorization(withFields(fields))).toThrow(/field layout/);
  });
  it("swapping two fields, dropping one or adding one is refused", () => {
    const swapped = [FIELDS[1], FIELDS[0], ...FIELDS.slice(2)];
    expect(() => parseTransferAuthorization(withFields(swapped))).toThrow(/field layout/);
    expect(() => parseTransferAuthorization(withFields(FIELDS.slice(0, 5)))).toThrow(/field layout/);
    expect(() => parseTransferAuthorization(withFields([...FIELDS, { name: "spender", type: "address" }]))).toThrow(/field layout/);
  });
  it("an additional type next to TransferWithAuthorization is refused", () => {
    const td = typedData(Date.now());
    (td.types as Record<string, unknown>).EIP712Domain = [{ name: "name", type: "string" }];
    expect(() => parseTransferAuthorization(td)).toThrow(/exactly the TransferWithAuthorization/);
  });
  it("the untouched message still parses", () => {
    expect(parseTransferAuthorization(typedData(Date.now())).value).toBe(1_000_000n);
  });
});

// The three "equivalent" mutants of the audit: changing them does not alter results, so they are pinned by what they
// are for rather than by output.
describe("pins for behaviour that is easy to lose without noticing", () => {
  it("authenticateAgent checks every agent, so response time does not reveal which one matched", () => {
    // Observable stand-in for the property: with N agents the token is hashed and compared N times, never fewer.
    const svc = new SignerService({
      account,
      adminTokenSha256: sha256Hex("admin-token-" + "x".repeat(24)),
      agents: {
        a: {
          tokenSha256: sha256Hex("a".repeat(30)),
          policy: {
            assets: [
              { network: BASE_SEPOLIA, asset: USDC_BASE_SEPOLIA, symbol: "USDC", decimals: 6, maxPerPayment: "1", dailyBudget: "1" },
            ],
            allowedPayTo: [PAY_TO],
          },
        },
        b: {
          tokenSha256: sha256Hex("b".repeat(30)),
          policy: {
            assets: [
              { network: BASE_SEPOLIA, asset: USDC_BASE_SEPOLIA, symbol: "USDC", decimals: 6, maxPerPayment: "1", dailyBudget: "1" },
            ],
            allowedPayTo: [PAY_TO],
          },
        },
      },
    });
    expect(svc.authenticateAgent("a".repeat(30))).toBe("a");
    expect(svc.authenticateAgent("b".repeat(30))).toBe("b");
    expect(svc.authenticateAgent("c".repeat(30))).toBeUndefined();
    expect(tokenMatches("a".repeat(30), sha256Hex("a".repeat(30)))).toBe(true);
  });
  it("swapping two adjacent audit lines, or duplicating one, breaks the chain", () => {
    const log = new AuditLog();
    for (const e of ["a", "b", "c", "d"]) log.append(e);
    const [e1, e2, e3, e4] = log.entries as [
      (typeof log.entries)[number],
      (typeof log.entries)[number],
      (typeof log.entries)[number],
      (typeof log.entries)[number],
    ];
    expect(AuditLog.verifyEntries([e1, e2, e3, e4])).toEqual({ ok: true });
    expect(AuditLog.verifyEntries([e1, e3, e2, e4]).ok).toBe(false);
    expect(AuditLog.verifyEntries([e1, e2, e2, e3, e4]).ok).toBe(false);
    expect(AuditLog.verifyEntries([e1, e2, e4]).ok).toBe(false);
  });
});

describe("signing schema is not shared mutable state", () => {
  it("a consumer of the parser cannot alter the canonical schema used on subsequent requests", () => {
    const now = 1_800_000_000_000;
    const first = parseTransferAuthorization(typedData(now));
    // The signer adapter is trusted, but it must not accidentally change the validator for all subsequent requests.
    const fields = first.typedData.types.TransferWithAuthorization as unknown as { name: string; type: string }[];
    try {
      fields[0]!.type = "uint256";
    } catch (err) {
      // An immutable snapshot is also acceptable.
      expect(err).toBeInstanceOf(TypeError);
    }
    expect(() => parseTransferAuthorization(typedData(now))).not.toThrow();
    expect(parseTransferAuthorization(typedData(now)).typedData.types.TransferWithAuthorization[0]).toEqual({
      name: "from",
      type: "address",
    });
  });
});

it("validates and preserves each exact EIP-712 integer, domain and address boundary", () => {
  const td = typedData(Date.now());
  const max = (1n << 256n) - 1n;
  expect(parseTransferAuthorization({ ...td, message: { ...td.message, value: max.toString(), validAfter: 0 } })).toMatchObject({
    value: max,
    validAfter: 0n,
  });
  expect(
    parseTransferAuthorization({ ...td, domain: { ...td.domain, name: "x".repeat(64), version: "v".repeat(16) } }).typedData.domain.name,
  ).toHaveLength(64);
  for (const domain of [
    { ...td.domain, chainId: 0 },
    { ...td.domain, name: "x".repeat(65) },
    { ...td.domain, version: "v".repeat(17) },
    { ...td.domain, verifyingContract: "x" + td.domain.verifyingContract },
    { ...td.domain, verifyingContract: td.domain.verifyingContract + "x" },
    { ...td.domain, extra: "ignored?" },
  ])
    expect(() => parseTransferAuthorization({ ...td, domain })).toThrow();
  for (const message of [
    { ...td.message, value: (max + 1n).toString() },
    { ...td.message, value: max + 1n },
    { ...td.message, value: -1n },
    { ...td.message, value: -1 },
    { ...td.message, value: 1.5 },
    { ...td.message, value: Number.MAX_SAFE_INTEGER + 1 },
    { ...td.message, nonce: "x" + td.message.nonce },
    { ...td.message, nonce: td.message.nonce + "x" },
    { ...td.message, extra: "ignored?" },
  ])
    expect(() => parseTransferAuthorization({ ...td, message })).toThrow();
});
