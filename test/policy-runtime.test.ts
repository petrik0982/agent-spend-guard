/** P0: JSON config is untyped at runtime; a malformed boolean must not disable a control.
 * A policy snapshot must not share mutable descendants with the caller.
 */
import { describe, expect, it } from "vitest";
import { resolvePolicy } from "../src/policy.js";
import { policy } from "./helpers.js";
import { PAY_TO } from "../examples/mock-x402-server.js";

describe("runtime policy configuration", () => {
  it.each(["requireHttps", "allowInsecureLocalhost", "requireResourceHostMatch", "approveNewPayees"])(
    "rejects non-boolean %s rather than applying JavaScript truthiness",
    (key) => {
      for (const value of ["false", 0, null, {}]) {
        expect(() => resolvePolicy({ ...policy(), [key]: value })).toThrow(key);
      }
    },
  );
  it.each(["allowedHosts", "blockedHosts", "allowedPayTo", "blockedPayTo", "schemes"])("rejects non-list %s (including null)", (key) => {
    for (const value of ["exact", false, null, {}]) {
      expect(() => resolvePolicy({ ...policy(), [key]: value })).toThrow(key);
    }
    expect(() => resolvePolicy({ ...policy(), [key]: [42] })).toThrow(key);
  });
  it.each(["maxTimeoutSeconds", "maxPaymentsPerMinute", "duplicateWindowSeconds"])(
    "rejects a null %s rather than silently using the default",
    (key) => {
      expect(() => resolvePolicy({ ...policy(), [key]: null })).toThrow(key);
    },
  );

  it("does not alias the caller's arrays or asset objects and freezes the complete snapshot", () => {
    const source = policy({
      schemes: ["exact"],
      allowedHosts: ["api.example.com"],
      allowedPayTo: [PAY_TO],
      blockedHosts: [],
      blockedPayTo: [],
    });
    const resolved = resolvePolicy(source);
    expect(() => source.schemes!.push("upto")).not.toThrow();
    source.assets[0]!.dailyBudget = "99999999";
    source.allowedHosts!.push("anything.example.com");
    expect(resolved.schemes).toEqual(["exact"]);
    expect(resolved.assets[0]!.dailyBudget).not.toBe(source.assets[0]!.dailyBudget);
    expect(resolved.allowedHosts).toEqual(["api.example.com"]);
    for (const obj of [
      resolved,
      resolved.assets,
      resolved.assets[0],
      resolved.schemes,
      resolved.allowedHosts,
      resolved.allowedPayTo,
      resolved.blockedHosts,
      resolved.blockedPayTo,
    ]) {
      expect(Object.isFrozen(obj)).toBe(true);
    }
    expect(() => {
      resolved.assets[0]!.dailyBudget = "99999999";
    }).toThrow(TypeError);
    expect(() => resolved.schemes.push("upto")).toThrow(TypeError);
  });
});
