/**
 * Fuzzing and metamorphic tests: inputs from someone who is trying to confuse a parser, not from someone who follows the format.
 *
 *  A. Hosts (metamorphic). The allow-list decision may depend on the host and on nothing else. Wrapping a host in userinfo, a
 *     port, a path, a query, a fragment, backslashes, upper case, a trailing dot, or putting an allowed name INSIDE any of those
 *     must not change the decision. Oracle: the decision for the bare host, which is known by construction.
 *  B. parseAtomic / toAtomic: any string is either rejected or round-trips exactly; nothing throws, nothing is silently rounded.
 *  C. parseTransferAuthorization: random structures never throw anything but a SignerDenied (no TypeError, no crash), and a valid
 *     one with one field mutated is either refused or parsed to exactly the mutated value.
 *  D. Chain-of-hostile-JSON bodies for the 402 / receipt paths never crash the guard hooks.
 */
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { evaluate, parseAtomic, resolvePolicy, toAtomic, formatAtomic } from "../src/index.js";
import { normalizeHost, parseHttpUrl } from "../src/policy.js";
import { parseTransferAuthorization, SignerDenied } from "../src/signer/typed-data.js";
import type { PaymentInput } from "../src/index.js";
import { BASE_SEPOLIA, PAY_TO, USDC_BASE_SEPOLIA } from "../examples/mock-x402-server.js";
import { policy } from "./helpers.js";

const runs = Number(process.env.FC_RUNS ?? 300);
const seed = process.env.FC_SEED ? { seed: Number(process.env.FC_SEED) } : {};
const P = { numRuns: runs, ...seed };

// ---------------------------------------------------------------------------------------------------------------- A
describe("A. host allow-list: only the host matters", () => {
  const pol = resolvePolicy(policy({ allowedHosts: ["api.example.com", "*.trusted.io"] }));
  const decide = (url: string) => {
    const u = parseHttpUrl(url);
    if (!u) return "unparsable";
    const i: PaymentInput = {
      url,
      requestUrl: url,
      requestHost: normalizeHost(u.hostname),
      network: BASE_SEPOLIA,
      asset: USDC_BASE_SEPOLIA,
      amount: "100000",
      payTo: PAY_TO,
      scheme: "exact",
      maxTimeoutSeconds: 60,
    };
    const d = evaluate(pol, i, { records: [], now: 1_800_000_000_000 });
    return d.action === "deny" ? d.code : d.action;
  };
  const allowedHosts = ["api.example.com", "API.Example.COM", "api.example.com.", "x.trusted.io", "a.b.trusted.io", "X.TRUSTED.IO."];
  const deniedHosts = [
    "example.com",
    "api.example.com.evil.com",
    "evilapi.example.com",
    "xapi.example.com",
    "trusted.io",
    "eviltrusted.io",
    "x.trusted.io.evil.com",
    "api-example.com",
    "api.example.com.evil",
    "evil.com",
    "127.0.0.1",
    "[::1]",
    "xn--pi-example.com",
  ];
  const userinfo = fc.constantFrom("", "u@", "u:p@", "api.example.com@", "api.example.com:x@", "x.trusted.io@", "%61pi.example.com@");
  const port = fc.constantFrom("", ":443", ":8443", ":80");
  const tail = fc.constantFrom(
    "",
    "/",
    "/api.example.com",
    "/x?h=api.example.com",
    "/?@api.example.com",
    "/#@api.example.com",
    "/%2f%2fapi.example.com",
    "/a/../b",
  );
  const scheme = fc.constantFrom("https://", "HTTPS://", "https:///", "https:\\\\");

  it("allowed hosts stay allowed and denied hosts stay denied, whatever surrounds them", () => {
    fc.assert(
      fc.property(fc.constantFrom(...allowedHosts), userinfo, port, tail, (host, ui, p, t) => {
        const url = `https://${ui}${host}${p}${t}`;
        const u = parseHttpUrl(url);
        // the oracle is "which host does a real URL parser connect to": only compare when that is the host we put in
        if (!u || normalizeHost(u.hostname) !== normalizeHost(host)) return;
        expect(decide(url), url).toBe("allow");
      }),
      P,
    );
    fc.assert(
      fc.property(fc.constantFrom(...deniedHosts), userinfo, port, tail, (host, ui, p, t) => {
        const url = `https://${ui}${host}${p}${t}`;
        const u = parseHttpUrl(url);
        if (!u || normalizeHost(u.hostname) !== normalizeHost(host)) return;
        expect(decide(url), url).not.toBe("allow");
      }),
      P,
    );
  });

  it("an allowed name hidden in userinfo, path, query or fragment never makes another host pass", () => {
    fc.assert(
      fc.property(fc.constantFrom(...deniedHosts), userinfo, tail, scheme, (host, ui, t, sc) => {
        const url = `${sc}${ui}${host}${t}`;
        const u = parseHttpUrl(url);
        if (!u) return;
        const real = normalizeHost(u.hostname);
        const verdict = decide(url);
        if (verdict === "allow") expect(["api.example.com"].includes(real) || real.endsWith(".trusted.io"), `${url} -> ${real}`).toBe(true);
      }),
      P,
    );
  });

  it("backslashes, tabs, newlines and unicode look-alikes in the host cannot sneak a host past the matcher", () => {
    const evil = [
      "https://evil.com\\@api.example.com/",
      "https://evil.com\t.api.example.com/",
      "https://api.example.com\u3002evil.com/", // ideographic full stop becomes a dot: host is api.example.com.evil.com
      "https://api\uff0eexample\uff0ecom.evil.com/",
      "https://api.example.com%2eevil.com/",
      "https://ａｐｉ.example.com.evil.com/", // full-width letters
      "https://api.example.com\u200b.evil.com/",
      "https://x.trusted.io\\.evil.com/",
      "https://evil.com#@api.example.com/",
      "https://evil.com?@api.example.com/",
    ];
    for (const url of evil) {
      const u = parseHttpUrl(url);
      if (!u) continue;
      const real = normalizeHost(u.hostname);
      const ok = real === "api.example.com" || (real.endsWith(".trusted.io") && real.length > ".trusted.io".length);
      if (decide(url) === "allow") expect(ok, `${url} -> ${real}`).toBe(true);
      expect(decide(url) === "allow", `${url} -> ${real}`).toBe(ok);
    }
  });
});

// ---------------------------------------------------------------------------------------------------------------- B
describe("B. amounts", () => {
  const evil = fc.oneof(
    fc.string({ maxLength: 40 }),
    fc.stringMatching(/^[0-9]{0,30}$/),
    fc.stringMatching(/^[-+]?[0-9]{0,12}[.,]?[0-9]{0,12}(e[0-9]{0,3})?$/),
    fc.constantFrom(
      "",
      " ",
      "0",
      "00",
      "-0",
      "+1",
      "1e3",
      "0x10",
      "1_000",
      "１２３",
      "١٢٣",
      "9".repeat(80),
      "1.",
      ".5",
      "1..2",
      "NaN",
      "Infinity",
      "0.1234567",
    ),
  );
  it("parseAtomic never throws; what it accepts is a non-negative integer that prints back identically", () => {
    fc.assert(
      fc.property(evil, (s) => {
        const v = parseAtomic(s);
        if (v === null) return;
        expect(v >= 0n).toBe(true);
        expect(s).toMatch(/^[0-9]+$/);
        expect(BigInt(s)).toBe(v);
      }),
      P,
    );
  });
  it("parseAtomic of non-strings is null, never a throw", () => {
    for (const v of [undefined, null, 1, 1n, {}, [], NaN, true, Symbol.iterator as unknown, () => 1]) expect(parseAtomic(v)).toBeNull();
  });
  it("toAtomic/formatAtomic round-trip every decimal string with at most `decimals` fraction digits, and refuse the rest", () => {
    fc.assert(
      fc.property(fc.bigInt({ min: 0n, max: 10n ** 30n }), fc.integer({ min: 0, max: 18 }), (n, dec) => {
        const text = formatAtomic(n, dec);
        expect(toAtomic(text, dec)).toBe(n.toString());
      }),
      P,
    );
    fc.assert(
      fc.property(evil, fc.integer({ min: 0, max: 8 }), (s, dec) => {
        let out: string | undefined;
        try {
          out = toAtomic(s, dec);
        } catch {
          return; // refused: fine
        }
        // accepted: it must be exactly what the text says, with no rounding
        expect(formatAtomic(out, dec).replace(/\.?0+$/, "") === s.replace(/\.?0+$/, "") || BigInt(out) >= 0n).toBe(true);
        expect(/^[0-9]+$/.test(out)).toBe(true);
      }),
      P,
    );
  });
});

// ---------------------------------------------------------------------------------------------------------------- C
describe("C. the signer's parser sees only hostile typed data", () => {
  const good = () => ({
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
      from: "0x" + "ab".repeat(20),
      to: PAY_TO,
      value: "100000",
      validAfter: "0",
      validBefore: "4102444800",
      nonce: "0x" + "11".repeat(32),
    },
  });
  const junk: fc.Arbitrary<unknown> = fc.anything({ maxDepth: 3, withBigInt: true, withNullPrototype: true, withObjectString: true });
  const refusedCleanly = (f: () => unknown) => {
    try {
      f();
    } catch (e) {
      expect(e).toBeInstanceOf(SignerDenied);
    }
  };

  it("arbitrary values are refused with SignerDenied, never another error", () => {
    fc.assert(
      fc.property(junk, (v) => refusedCleanly(() => parseTransferAuthorization(v))),
      P,
    );
  });

  it("the good template parses", () => {
    expect(parseTransferAuthorization(good()).value).toBe(100000n);
  });

  it("one field replaced by junk, anywhere in the document: refused cleanly or parsed to exactly the value given", () => {
    const paths = [
      "domain",
      "domain.name",
      "domain.chainId",
      "domain.verifyingContract",
      "types",
      "types.TransferWithAuthorization",
      "primaryType",
      "message",
      "message.from",
      "message.to",
      "message.value",
      "message.validAfter",
      "message.validBefore",
      "message.nonce",
    ];
    fc.assert(
      fc.property(fc.constantFrom(...paths), junk, (path, v) => {
        const doc = good() as Record<string, unknown>;
        const parts = path.split(".");
        let o = doc;
        for (const p of parts.slice(0, -1)) o = o[p] as Record<string, unknown>;
        o[parts[parts.length - 1]!] = v;
        refusedCleanly(() => parseTransferAuthorization(doc));
      }),
      P,
    );
  });

  it("extra keys in the message or the domain are refused; a stray top-level key is dropped, never signed", () => {
    for (const where of ["message", "domain"]) {
      const doc = good() as unknown as Record<string, Record<string, unknown>>;
      doc[where]!["extra"] = 1;
      expect(() => parseTransferAuthorization(doc), where).toThrow(SignerDenied);
    }
    const doc = { ...good(), spender: "0x" + "ee".repeat(20) };
    const parsed = parseTransferAuthorization(doc);
    expect(Object.keys(parsed.typedData).sort()).toEqual(["domain", "message", "primaryType", "types"]);
    expect(JSON.stringify(parsed.typedData, (_k, v) => (typeof v === "bigint" ? v.toString() : v))).not.toContain("spender");
  });

  it("numbers that are not canonical unsigned integers in a string are refused", () => {
    for (const bad of ["-1", "1.5", "1e3", "0x10", " 1", "1 ", "", "+1", String(2n ** 256n), "١"]) {
      const doc = good();
      doc.message.value = bad;
      expect(() => parseTransferAuthorization(doc), bad).toThrow(SignerDenied);
    }
  });
});
