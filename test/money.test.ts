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
});
