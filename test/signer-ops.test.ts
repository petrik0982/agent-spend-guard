/** Operational probes and configuration bounds are exercised without exposing a key or using a chain. */
import { describe, expect, it } from "vitest";
import { privateKeyToAccount, generatePrivateKey } from "viem/accounts";
import { MemoryStore } from "../src/index.js";
import { SignerService, createSignerServer, sha256Hex } from "../src/signer/index.js";
import { AuthFailureTracker } from "../src/signer/server.js";
import { PAY_TO } from "../examples/mock-x402-server.js";
import { rule } from "./helpers.js";

function service(store = new MemoryStore()) {
  return new SignerService({
    account: privateKeyToAccount(generatePrivateKey()),
    agents: { a: { tokenSha256: sha256Hex("local-test-agent"), policy: { assets: [rule()], allowedPayTo: [PAY_TO] } } },
    adminTokenSha256: sha256Hex("local-test-admin"),
    store,
  });
}
describe("signer operational boundaries", () => {
  it("liveness stays up during maintenance but readiness is unavailable until resume", async () => {
    const svc = service();
    const srv = createSignerServer(svc);
    const { url } = await srv.listen();
    try {
      expect(await (await fetch(url + "/readyz")).json()).toEqual({ ready: true });
      svc.halt("private incident details");
      expect((await fetch(url + "/healthz")).status).toBe(200);
      const paused = await fetch(url + "/readyz");
      expect(paused.status).toBe(503);
      expect(await paused.json()).toEqual({ ready: false });
      svc.resume();
      expect((await fetch(url + "/readyz")).status).toBe(200);
    } finally {
      await srv.close();
    }
  });
  it("readiness fails closed when store access fails without leaking an internal error", async () => {
    class BrokenStore extends MemoryStore {
      broken = false;
      override getFlag(k: string): string | undefined {
        if (!this.broken) return super.getFlag(k);
        throw new Error("private datastore information");
      }
    }
    const store = new BrokenStore();
    const srv = createSignerServer(service(store));
    store.broken = true;
    const { url } = await srv.listen();
    try {
      const r = await fetch(url + "/readyz");
      expect(r.status).toBe(503);
      expect(await r.json()).toEqual({ ready: false });
    } finally {
      await srv.close();
    }
  });
  it.each([0, -1, 0.5, Number.NaN, Number.POSITIVE_INFINITY])("rejects invalid failure-tracker bounds %s", (n) => {
    expect(() => new AuthFailureTracker({ maxFailures: n, maxAddresses: 5, now: Date.now })).toThrow("maxFailures");
    expect(() => new AuthFailureTracker({ maxFailures: 2, maxAddresses: n, now: Date.now })).toThrow("maxAddresses");
    expect(() => new AuthFailureTracker({ maxFailures: 2, maxAddresses: 5, windowMs: n, now: Date.now })).toThrow("windowMs");
  });
  it("rejects invalid body limits at startup", () => {
    expect(() => createSignerServer(service(), { maxBodyBytes: 0 })).toThrow("maxBodyBytes");
  });
  it("a listener conflict rejects listen() instead of producing an unhandled server error", async () => {
    const first = createSignerServer(service());
    const { url } = await first.listen();
    const second = createSignerServer(service(), { port: Number(new URL(url).port) });
    try {
      // With the old code, the EventEmitter would throw an unhandled error; observe it without crashing the test runner.
      second.server.on("error", () => {});
      const observed = await Promise.race([
        second.listen().then(
          () => "listened",
          (e: NodeJS.ErrnoException) => e.code,
        ),
        new Promise<string>((resolve) => setTimeout(() => resolve("unresolved"), 100)),
      ]);
      expect(observed).toBe("EADDRINUSE");
    } finally {
      await first.close();
      await second.close();
    }
  });
});
