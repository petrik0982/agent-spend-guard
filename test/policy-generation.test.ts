import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";
import { SignerService, sha256Hex } from "../src/signer/index.js";
import { SqliteStore } from "../src/store-sqlite.js";
import { assets, payer, payee, request, typed, signature } from "./specification/fixtures.js";
import { START } from "./specification/signer-model.js";

it("fences stale agent and admin credentials and pending responses after a halted generation rotation", async () => {
  const dir = mkdtempSync(join(tmpdir(), "asg-generation-"));
  const first = new SqliteStore(join(dir, "db"));
  const second = new SqliteStore(join(dir, "db"));
  const policy = {
    assets: [{ network: "eip155:84532", asset: assets[0], symbol: "UNIT", decimals: 0, maxPerPayment: "2", dailyBudget: "10" }],
    allowedPayTo: [payee],
  };
  let finish!: (v: typeof signature) => void;
  const pending = new Promise<typeof signature>((resolve) => (finish = resolve));
  const opts = {
    store: first,
    now: () => START,
    account: { address: payer, signTypedData: () => pending },
    agents: { a: { policy, tokenSha256: sha256Hex("old") } },
    adminTokenSha256: sha256Hex("admin-old"),
    policyGeneration: 1,
  };
  const replacement = {
    ...opts,
    store: second,
    policyGeneration: 2,
    account: { address: payer, signTypedData: () => Promise.resolve(signature) },
    agents: { a: { policy, tokenSha256: sha256Hex("new") } },
    adminTokenSha256: sha256Hex("admin-new"),
  };
  try {
    const old = new SignerService(opts);
    expect(() => new SignerService({ ...replacement, policyGeneration: 1 })).toThrow("cannot regress");
    expect(() => new SignerService(replacement)).toThrow("halt before");
    const operation = old.signTypedData("a", typed(request(1, { amount: 1 }), START));
    const denied = expect(operation).rejects.toMatchObject({ code: "HALTED" });
    old.halt();
    const current = new SignerService(replacement);
    expect(old.authenticateAgent("old")).toBeUndefined();
    expect(old.adminRole("admin-old")).toBeUndefined();
    expect(() => old.resume()).toThrow("stale");
    expect(() => new SignerService(opts)).toThrow("cannot regress");
    current.resume();
    finish(signature);
    await denied;
    expect(first.atomically((tx) => tx.get(typed(request(1), START).message.nonce))?.state).toBe("signed");
    expect(current.authenticateAgent("new")).toBe("a");
    await expect(current.signTypedData("a", typed(request(2, { amount: 1 }), START))).resolves.toBe(signature);
  } finally {
    first.close();
    second.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

it("rejects unsupported generation configurations and cannot unset a registered generation", () => {
  const dir = mkdtempSync(join(tmpdir(), "asg-generation-invalid-"));
  const store = new SqliteStore(join(dir, "db"));
  const policy = {
    assets: [{ network: "eip155:84532", asset: assets[0], symbol: "UNIT", decimals: 0, maxPerPayment: "2", dailyBudget: "10" }],
    allowedPayTo: [payee],
  };
  const opts = {
    now: () => START,
    account: { address: payer, signTypedData: () => Promise.resolve(signature) },
    agents: { a: { policy, tokenSha256: sha256Hex("agent") } },
    adminTokenSha256: sha256Hex("admin"),
    policyGeneration: 1,
  };
  try {
    expect(() => new SignerService(opts)).toThrow("policyGeneration requires a durable store");
    for (const policyGeneration of [0, -1, 1.5, Number.NaN, Number.MAX_SAFE_INTEGER + 1]) {
      expect(() => new SignerService({ ...opts, store, policyGeneration })).toThrow("positive safe integer");
    }
    new SignerService({ ...opts, store });
    expect(JSON.parse(store.getFlag("signerPolicyGeneration") ?? "null")).toMatchObject({ generation: 1 });
    expect(() => new SignerService({ ...opts, store, policyGeneration: undefined })).toThrow("downgrade refused");
  } finally {
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
