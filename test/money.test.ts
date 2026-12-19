import { describe, expect, it } from "vitest";
import { formatAtomic, parseAtomic, toAtomic, usdc } from "../src/money.js";

describe("money", () => {
  it("converts decimals exactly", () => {
    expect(usdc("0.5")).toBe("500000");
    expect(usdc("1")).toBe("1000000");
    expect(usdc("0.000001")).toBe("1");
    expect(toAtomic("123.456789", 6)).toBe("123456789");
  });
  it("refuses excess precision instead of rounding", () => {
    expect(() => usdc("0.0000001")).toThrow();
  });
  it("formats back", () => {
    expect(formatAtomic("500000", 6)).toBe("0.5");
    expect(formatAtomic(1n, 6)).toBe("0.000001");
    expect(formatAtomic("2000000", 6)).toBe("2");
  });
  it.each(["-1", "1e6", "0x10", "01", "1.5", " 1", "1 ", "", "NaN", "Infinity", "１２３", "9".repeat(79)])(
    "rejects malformed atomic amount %j",
    (s) => {
      expect(parseAtomic(s)).toBeNull();
    },
  );
  it("accepts plain integers", () => {
    expect(parseAtomic("0")).toBe(0n);
    expect(parseAtomic("1000000")).toBe(1000000n);
  });
  it("rejects non-strings", () => {
    expect(parseAtomic(5)).toBeNull();
    expect(parseAtomic(undefined)).toBeNull();
    expect(parseAtomic({})).toBeNull();
  });

  // Mutation round: every survivor in src/money.ts that was not an equivalent mutant is pinned here.
  describe("toAtomic is strict about its text", () => {
    it.each(["01", "00.5", "1.", ".5", "1.5.2", "1,5", "+1", "-1", "1e3", "0x1", "1 2", "１", "", " ", "abc", "1.5x", "x1.5", "1.\n5"])(
      "refuses %j",
      (s) => {
        expect(() => toAtomic(s, 6)).toThrow(/Invalid decimal amount/);
      },
    );
    it("trims surrounding white space (and only that)", () => {
      expect(toAtomic("  1.5 \n", 6)).toBe("1500000");
      expect(() => toAtomic("1 .5", 6)).toThrow();
    });
    it("the error says what was refused, as a quoted string", () => {
      expect(() => toAtomic("1.5x", 6)).toThrow('Invalid decimal amount: "1.5x"');
      expect(() => toAtomic("1.2345678", 6)).toThrow("Amount 1.2345678 has more than 6 decimal places");
    });
    it("zero is fine, with and without a fraction; decimals 0 allows whole numbers only", () => {
      expect(toAtomic("0", 6)).toBe("0");
      expect(toAtomic("0.0", 6)).toBe("0");
      expect(toAtomic("0.000000", 6)).toBe("0");
      expect(toAtomic("5", 0)).toBe("5");
      expect(() => toAtomic("5.0", 0)).toThrow(/more than 0 decimal places/);
    });
    it("is exact for very large amounts (no floating point anywhere)", () => {
      expect(toAtomic("123456789012345678901234567890.123456", 6)).toBe("123456789012345678901234567890123456");
    });
  });
  describe("formatAtomic", () => {
    it("is the inverse of toAtomic and trims only trailing fraction zeros", () => {
      for (const [a, d, t] of [
        ["1", 6, "0.000001"],
        ["10", 1, "1"],
        ["100", 2, "1"],
        ["101", 2, "1.01"],
        ["0", 6, "0"],
        ["5", 0, "5"],
        ["1000000000000000000", 18, "1"],
      ] as const)
        expect(formatAtomic(a, d)).toBe(t);
      expect(formatAtomic(10n, 6)).toBe("0.00001");
    });
  });
});
