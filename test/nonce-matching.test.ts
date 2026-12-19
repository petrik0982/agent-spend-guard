import { DefinitelyNotSignedError } from "../src/outcome.js";
/**
 * Responses are matched to reservations by the authorization nonce, not by arrival order (audit W4), and a validity that
 * would make a reservation expire at birth is refused (audit W3).
 *
 * Hypothesis for W4: two identical payments in flight (same URL, payee, amount, duplicate window off) get their responses in
 * the opposite order. Matching by order of arrival settles the wrong record: the one whose receipt says "failed" ends up
 * "settled" and the other "disputed". Matching by nonce keeps each receipt with its own signature.
 * The test drives the SDK hooks by hand because a real HTTP server cannot be told to answer in a chosen order.
 */
import { describe, expect, it, vi } from "vitest";
import { MemoryStore, SpendGuard, usdc } from "../src/index.js";
import type { SpendRecord } from "../src/index.js";
import { BASE_SEPOLIA, PAY_TO, USDC_BASE_SEPOLIA } from "../examples/mock-x402-server.js";
import { policy } from "./helpers.js";

type Hook = (ctx: never) => Promise<unknown>;
function fakeClient() {
  const h: Record<string, Hook> = {};
  const reg = (name: string) => (fn: Hook) => {
    h[name] = fn;
    return client;
  };
  const client = {
    registerPolicy: () => client,
    onBeforePaymentCreation: reg("before"),
    onAfterPaymentCreation: reg("after"),
    onPaymentCreationFailure: reg("failure"),
    onPaymentResponse: reg("response"),
  };
  return { client, h };
}

const URL_ = "https://api.example.com/x";
const reqs = (over: Record<string, unknown> = {}) => ({
  scheme: "exact",
  network: BASE_SEPOLIA,
  asset: USDC_BASE_SEPOLIA,
  amount: usdc("0.10"),
  payTo: PAY_TO,
  maxTimeoutSeconds: 60,
  extra: {},
  ...over,
});
const payload = (nonce: string) => ({ x402Version: 2, accepted: reqs(), payload: { authorization: { nonce } }, resource: { url: URL_ } });

function setup() {
  const store = new MemoryStore();
  const guard = new SpendGuard({
    policy: policy({ duplicateWindowSeconds: 0, requireResourceHostMatch: false, maxPaymentsPerMinute: 100 }),
    allowAnyHost: true,
    allowAnyPayee: true,
    store,
  });
  const { client, h } = fakeClient();
  guard.attach(client as never);
  const before = () => h.before!({ paymentRequired: { resource: { url: URL_ }, accepts: [] }, selectedRequirements: reqs() } as never);
  const signed = (nonce: string) =>
    h.after!({ paymentRequired: { resource: { url: URL_ } }, selectedRequirements: reqs(), paymentPayload: payload(nonce) } as never);
  const response = (nonce: string, settle: unknown) =>
    h.response!({ paymentPayload: payload(nonce), requirements: reqs(), settleResponse: settle } as never);
  const fail = () =>
    h.failure!({
      paymentRequired: { resource: { url: URL_ } },
      selectedRequirements: reqs(),
      error: new DefinitelyNotSignedError("sign failed"),
    } as never);
  const rows = (): SpendRecord[] =>
    store.atomically((tx) => tx.since(0)).sort((a, b) => a.createdAt - b.createdAt || (a.id < b.id ? -1 : 1));
  return { guard, before, signed, response, rows, fail };
}
const N1 = "0x" + "11".repeat(32);
const N2 = "0x" + "22".repeat(32);
const ok = (tx: string) => ({ success: true, transaction: tx });

describe("responses are matched by nonce", () => {
  it("answers in the opposite order still land on the right records", async () => {
    const s = setup();
    await s.before();
    await s.before();
    await s.signed(N1);
    await s.signed(N2);
    await s.response(N2, ok("0xtx-two")); // the second signature answers first
    await s.response(N1, { success: false, transaction: "", errorReason: "nope" });
    const byTx = s.rows();
    const settled = byTx.filter((r) => r.state === "settled");
    const disputed = byTx.filter((r) => r.state === "disputed");
    expect(settled).toHaveLength(1);
    expect(disputed).toHaveLength(1);
    expect(settled[0]!.txHash).toBe("0xtx-two");
    // the audit log ties each outcome to the id that was signed with that nonce
    const log = s.guard.audit.entries;
    const signedIds = log.filter((e) => e.event === "payment_signed").map((e) => String(e.data.id));
    expect(log.find((e) => e.event === "payment_settled")!.data.id).toBe(signedIds[1]);
    expect(log.find((e) => e.event === "payment_settlement_failed")!.data.id).toBe(signedIds[0]);
  });

  it("a response whose nonce is unknown cannot touch another authorization", async () => {
    const s = setup();
    await s.before();
    await s.signed(N1);
    await s.response("0x" + "99".repeat(32), ok("0xtx"));
    expect(s.rows().map((r) => r.state)).toEqual(["signed"]);
  });

  it("a nonce is used once: a replayed response does not settle a second record", async () => {
    const s = setup();
    await s.before();
    await s.before();
    await s.signed(N1);
    await s.signed(N2);
    await s.response(N1, ok("0xa"));
    await s.response(N1, ok("0xb")); // replay of the same nonce
    const states = s.rows().map((r) => r.state);
    expect(states.filter((x) => x === "settled")).toHaveLength(1);
    expect(s.rows().find((r) => r.nonce === N2)?.state).toBe("signed");
    expect(s.rows().find((r) => r.nonce === N1)?.txHash).toBe("0xa");
    await s.response(N2, ok("0xc"));
    expect(s.rows().find((r) => r.nonce === N2)?.txHash).toBe("0xc");
  });

  it("a missing nonce cannot settle a nonce-bearing signature or an unsigned reservation", async () => {
    const s = setup();
    await s.before();
    await s.signed(N1);
    await s.before();
    await s.response("", ok("0xbad"));
    expect(
      s
        .rows()
        .map((r) => r.state)
        .sort(),
    ).toEqual(["signed", "signing"]);
    await s.response(N1, ok("0xgood"));
    expect(s.rows().find((r) => r.nonce === N1)?.txHash).toBe("0xgood");
  });

  it("a repeated after-sign callback does not claim a second reservation", async () => {
    const s = setup();
    await s.before();
    await s.signed(N1);
    await s.before();
    await s.signed(N1);
    expect(
      s
        .rows()
        .map((r) => r.state)
        .sort(),
    ).toEqual(["signed", "signing"]);
  });

  it("a write-ahead failure removes only its own reservation from the queue", async () => {
    const s = setup();
    await s.before();
    const first = s.rows()[0]!.id;
    const append = s.guard.audit.append.bind(s.guard.audit);
    const spy = vi.spyOn(s.guard.audit, "append").mockImplementation((event, data) => {
      if (event === "payment_reserved") throw new Error("disk failure");
      return append(event, data);
    });
    try {
      expect(await s.before()).toMatchObject({ abort: true });
    } finally {
      spy.mockRestore();
    }
    await s.signed(N1);
    expect(s.rows().find((r) => r.id === first)?.state).toBe("signed");
    expect(s.rows().filter((r) => r.state === "failed")).toHaveLength(1);
  });

  it("with no nonce in the payload the old order-of-arrival behaviour is kept", async () => {
    const s = setup();
    await s.before();
    await s.signed("");
    await s.response("", ok("0xtx"));
    expect(s.rows().map((r) => r.state)).toEqual(["settled"]);
  });
});

describe("a failure before signing frees the unsigned reservation, never a signed one (found by the property tests)", () => {
  it("identical payments: A signed and waiting for its receipt, B fails to sign -> A keeps counting, B is released", async () => {
    const s = setup();
    await s.before(); // A
    await s.signed(N1); // A has a signature now, receipt pending
    await s.before(); // B, same key
    // B's signing fails: the guard is told through the failure hook
    const store = (s as unknown as { rows: () => SpendRecord[] }).rows;
    expect(
      store()
        .map((r) => r.state)
        .sort(),
    ).toEqual(["signed", "signing"]); // same millisecond: order is not defined
    await s.fail();
    expect(
      store()
        .map((r) => r.state)
        .sort(),
    ).toEqual(["failed", "signed"]);
    // and A can still be settled by its own receipt
    await s.response(N1, ok("0xa"));
    expect(
      store()
        .map((r) => r.state)
        .sort(),
    ).toEqual(["failed", "settled"]);
  });
});
