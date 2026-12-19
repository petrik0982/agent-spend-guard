import { describe, expect, it } from "vitest";
import { acceptsOrdinaryRequest, challenges, search } from "./assumptions.js";

describe("falsifying product assumptions (abstract environment, not implementation tests)", () => {
  for (const challenge of challenges) {
    it(challenge.name, () => {
      const baseline = search(challenge);
      const stronger = search(challenge, challenge.stronger);
      expect(baseline.witness, "a hypothesis without a counterexample is not evidence that the desired property follows").not.toBeNull();
      expect(stronger.witness, "alternative control must survive this bounded model").toBeNull();
      expect(acceptsOrdinaryRequest(challenge.stronger)).toBe(true);
      // Structured, reproducible evidence; keep risk witnesses visible even when the suite is green.
      console.info(JSON.stringify({ claim: challenge.name, baseline, stronger, explanation: challenge.explanation }));
    });
  }
  it("a deny-all rule must fail the independent usefulness/liveness contract", () => {
    expect(challenges.every((c) => search(c, { denyAll: true }).witness === null)).toBe(true);
    expect(acceptsOrdinaryRequest({ denyAll: true })).toBe(false);
    expect(acceptsOrdinaryRequest({})).toBe(true);
  });
});
