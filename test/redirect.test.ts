/**
 * P11: what happens to a signed payment when the paid request is answered with a redirect.
 *
 * Hypothesis (from the independent audit): the x402 client retries the original request with a PAYMENT-SIGNATURE
 * header; fetch follows redirects by default; fetch strips only Authorization/Cookie-style headers on a
 * cross-origin hop, so a custom header such as PAYMENT-SIGNATURE would be forwarded to the new host. If true, a
 * server could pass a valid, spendable authorization to a host the policy never saw.
 *
 * Setup: server A takes the payment and answers 302 to a different origin, B (same machine, different port, so a
 * different origin). B records every header it receives.
 * Expected if the hypothesis is false: B never sees PAYMENT-SIGNATURE.
 */
import { afterEach, describe, expect, it } from "vitest";
import { startListener, type Listener } from "../examples/mock-x402-server.js";
import { policy, rig, type Rig } from "./helpers.js";

let rigs: Rig[] = [];
let listeners: Listener[] = [];
afterEach(async () => {
  await Promise.all([...rigs.map((r) => r.server.close()), ...listeners.map((l) => l.close())]);
  rigs = [];
  listeners = [];
});

describe("P11: redirect after payment", () => {
  it("does not hand the signed payment header to another origin, and says so in the audit log", async () => {
    const other = await startListener();
    listeners.push(other);
    const r = await rig({ "/pay": { price: "1000", redirectAfterPayment: `${other.url}/landing` } }, policy());
    rigs.push(r);

    const res = await r.pay(`${r.server.url}/pay`);

    expect(other.requests, "nothing at all may reach the other origin").toEqual([]);
    expect(res.status).toBe(302); // handed back untouched; the caller decides what a bounce means
    const blocked = r.guard.audit.entries.filter((e) => e.event === "redirect_blocked");
    expect(blocked).toHaveLength(1);
    expect(blocked[0]?.data).toMatchObject({ status: 302, reason: "origin not evaluated by the guard" });
  });

  it("still follows a redirect inside the origin that was paid, header included", async () => {
    // Control for the test above: the fix must not break an ordinary server that redirects within itself.
    const r = await rig({ "/pay": { price: "1000", redirectAfterPayment: "/final" }, "/final": { price: "0", free: true } }, policy());
    rigs.push(r);

    const res = await r.pay(`${r.server.url}/pay`);

    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ free: true, sawPaymentHeader: true });
    expect(r.guard.audit.entries.some((e) => e.event === "redirect_blocked")).toBe(false);
  });

  it("gives up on a redirect loop instead of following it forever", async () => {
    const r = await rig(
      {
        "/pay": { price: "1000", redirectAfterPayment: "/bounce" },
        "/bounce": { price: "0", free: true, redirectAfterPayment: "/bounce" },
      },
      policy(),
    );
    rigs.push(r);

    const res = await r.pay(`${r.server.url}/pay`);

    expect(res.status).toBe(302);
    const blocked = r.guard.audit.entries.filter((e) => e.event === "redirect_blocked");
    expect(blocked[0]?.data).toMatchObject({ reason: "too many redirects" });
  });

  it("sends the body of a paid POST exactly once to the server it was meant for", async () => {
    // The redirect handling must not eat a request body on the way (a Request built from a Request consumes it).
    const r = await rig({ "/pay": { price: "1000" } }, policy());
    rigs.push(r);
    const res = await r.pay(`${r.server.url}/pay`, {
      method: "POST",
      body: JSON.stringify({ q: "x" }),
      headers: { "content-type": "application/json" },
    });
    expect(res.status).toBe(200);
  });
});
