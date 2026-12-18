/**
 * P6: a guard that will pay any server and any recipient only limits amounts. Hypothesis: starting without allow-lists
 * is an error unless the operator says "any" by name, the choice is visible in the audit log, and with lists in place
 * an unlisted host or recipient is refused before anything is signed.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { SpendGuard } from "../src/index.js";
import { ATTACKER, PAY_TO } from "../examples/mock-x402-server.js";
import { policy, rig, type Rig } from "./helpers.js";

const rigs: Rig[] = [];
afterEach(async () => {
  await Promise.all(rigs.splice(0).map((r) => r.server.close()));
  vi.restoreAllMocks();
});
const quiet = () => vi.spyOn(console, "warn").mockImplementation(() => undefined);

describe("starting the guard", () => {
  it("refuses to start without allowedHosts, and says what to do", () => {
    expect(() => new SpendGuard({ policy: policy({ allowedPayTo: [PAY_TO] }) })).toThrow(/allowedHosts.*allowAnyHost: true/s);
  });
  it("refuses to start without allowedPayTo, and says what to do", () => {
    expect(() => new SpendGuard({ policy: policy({ allowedHosts: ["api.example.com"] }) })).toThrow(/allowedPayTo.*allowAnyPayee: true/s);
  });
  it("an empty list is not a list", () => {
    expect(() => new SpendGuard({ policy: policy({ allowedHosts: [], allowedPayTo: [PAY_TO] }) })).toThrow(/allowedHosts/);
    expect(() => new SpendGuard({ policy: policy({ allowedHosts: ["a.example"], allowedPayTo: [] }) })).toThrow(/allowedPayTo/);
  });
  it("block-lists alone do not count: they cannot name what to trust", () => {
    expect(() => new SpendGuard({ policy: policy({ blockedHosts: ["evil.example"], blockedPayTo: [ATTACKER] }) })).toThrow(/allowedHosts/);
  });
  it("starts with both lists, silently", () => {
    const warn = quiet();
    const g = new SpendGuard({ policy: policy({ allowedHosts: ["api.example.com"], allowedPayTo: [PAY_TO] }) });
    expect(warn).not.toHaveBeenCalled();
    expect(g.audit.entries[0]?.data).toMatchObject({ anyHost: false, anyPayee: false });
  });
  it("starts with an explicit 'any', warns, and writes the choice into the audit log", () => {
    const warn = quiet();
    const g = new SpendGuard({ policy: policy(), allowAnyHost: true, allowAnyPayee: true });
    expect(warn).toHaveBeenCalledOnce();
    expect(String(warn.mock.calls[0]?.[0])).toMatch(/host allow-list and a recipient allow-list/);
    expect(g.audit.entries[0]?.data).toMatchObject({ anyHost: true, anyPayee: true });
  });
  it("'any' for one side does not open the other", () => {
    quiet();
    expect(() => new SpendGuard({ policy: policy({ allowedHosts: ["a.example"] }), allowAnyHost: true })).toThrow(/allowedPayTo/);
    expect(() => new SpendGuard({ policy: policy({ allowedPayTo: [PAY_TO] }), allowAnyPayee: true })).toThrow(/allowedHosts/);
  });
  it("allowAnyHost: false means false, even if a list is missing", () => {
    expect(() => new SpendGuard({ policy: policy(), allowAnyHost: false, allowAnyPayee: true })).toThrow(/allowedHosts/);
  });
});

describe("with the lists in place", () => {
  it("pays a listed host and recipient", async () => {
    const r = await rig({ "/a": { price: "100000" } }, policy({ allowedHosts: ["127.0.0.1"], allowedPayTo: [PAY_TO] }), {
      allowAnyHost: false,
      allowAnyPayee: false,
    });
    rigs.push(r);
    expect((await r.pay(`${r.server.url}/a`)).status).toBe(200);
  });
  it("refuses an unlisted recipient before anything is signed", async () => {
    const r = await rig(
      { "/drain": { price: "100000", payTo: ATTACKER } },
      policy({ allowedHosts: ["127.0.0.1"], allowedPayTo: [PAY_TO] }),
      { allowAnyHost: false, allowAnyPayee: false },
    );
    rigs.push(r);
    // The only offer names an unlisted recipient, so the guard removes it and the client has nothing left to sign.
    await expect(r.pay(`${r.server.url}/drain`)).rejects.toThrow(/Failed to create payment payload/);
    expect(r.guard.audit.entries.some((e) => e.event === "options_filtered")).toBe(true);
    expect(r.scheme.signed).toHaveLength(0);
    expect(r.server.paid()).toEqual([]);
  });
  it("refuses an unlisted host before anything is signed", async () => {
    const r = await rig({ "/a": { price: "100000" } }, policy({ allowedHosts: ["api.example.com"], allowedPayTo: [PAY_TO] }), {
      allowAnyHost: false,
      allowAnyPayee: false,
    });
    rigs.push(r);
    await expect(r.pay(`${r.server.url}/a`)).rejects.toThrow(/HOST_NOT_ALLOWED/);
    expect(r.scheme.signed).toHaveLength(0);
  });
});
