/** Operator controls remain fail-closed even during an audit failure or an asynchronous key operation. */
import { randomBytes } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { MemoryStore, SpendGuard, usdc } from "../src/index.js";
import { SignerService, sha256Hex } from "../src/signer/index.js";
import { BASE_SEPOLIA, PAY_TO, USDC_BASE_SEPOLIA } from "../examples/mock-x402-server.js";
import { policy, rule } from "./helpers.js";

const account = privateKeyToAccount(generatePrivateKey());
const NOW = 1_800_000_000_000;
function typed() {
  return {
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
      from: account.address,
      to: PAY_TO,
      value: usdc("1"),
      nonce: "0x" + randomBytes(32).toString("hex"),
      validAfter: String(NOW / 1000 - 10),
      validBefore: String(NOW / 1000 + 60),
    },
  };
}
function signer(over: Partial<ConstructorParameters<typeof SignerService>[0]> = {}) {
  return new SignerService({
    account,
    now: () => NOW,
    agents: { a: { tokenSha256: sha256Hex("test-agent-local"), policy: { assets: [rule()], allowedPayTo: [PAY_TO] } } },
    adminTokenSha256: sha256Hex("test-admin-local"),
    ...over,
  });
}
function guardRig() {
  const store = new MemoryStore();
  const guard = new SpendGuard({
    policy: policy({ requireResourceHostMatch: false }),
    allowAnyHost: true,
    allowAnyPayee: true,
    store,
  });
  const hook: { before?: (c: never) => Promise<unknown> } = {};
  const client = {
    registerPolicy: () => client,
    onBeforePaymentCreation: (cb: (c: never) => Promise<unknown>) => {
      hook.before = cb;
      return client;
    },
    onAfterPaymentCreation: () => client,
    onPaymentCreationFailure: () => client,
    onPaymentResponse: () => client,
  };
  guard.attach(client as never);
  const pay = () =>
    hook.before!({
      paymentRequired: { resource: { url: "https://api.example.com" } },
      selectedRequirements: {
        scheme: "exact",
        network: BASE_SEPOLIA,
        asset: USDC_BASE_SEPOLIA,
        amount: usdc("1"),
        payTo: PAY_TO,
        maxTimeoutSeconds: 60,
      },
    } as never);
  return { guard, pay };
}
describe("halt and resume", () => {
  it("an empty halt reason is still a halt on both barriers", async () => {
    const s = signer();
    const g = guardRig();
    s.halt("");
    g.guard.halt("");
    await expect(s.signTypedData("a", typed())).rejects.toMatchObject({ code: "HALTED" });
    expect(s.audit.entries.some((e) => e.event === "sign_authorized")).toBe(false);
    expect(await g.pay()).toMatchObject({ abort: true, reason: expect.stringContaining("HALTED") });
  });

  it.each(["signer", "guard"] as const)("failed resume audit leaves %s halted", (barrier) => {
    const s = barrier === "signer" ? signer() : guardRig().guard;
    s.halt("incident");
    const spy = vi.spyOn(s.audit, "append").mockImplementation(() => {
      throw new Error("disk failure");
    });
    try {
      expect(() => s.resume()).toThrow("disk failure");
      expect(s.haltedReason()).toBe("incident");
    } finally {
      spy.mockRestore();
    }
    s.resume();
    expect(s.haltedReason()).toBeUndefined();
  });

  it("a halt during write-ahead prevents the provider from being called", async () => {
    const provider: typeof account.signTypedData = async () => {
      throw new Error("provider must not be called");
    };
    const spy = vi.fn();
    const observed: typeof account.signTypedData = (data) => {
      spy();
      return provider(data);
    };
    const svc = signer({
      account: { address: account.address, signTypedData: observed },
      onAuditEvent: (e) => {
        if (e.event === "sign_authorized") svc.halt("incident");
      },
    });
    await expect(svc.signTypedData("a", typed())).rejects.toMatchObject({ code: "HALTED" });
    expect(spy).not.toHaveBeenCalled();
    expect(svc.stats("a").agents[0]?.assets[0]?.signed24h).toBe("0");
  });

  it("a halt during asynchronous signing withholds the result but keeps the budget charged", async () => {
    let start!: () => void;
    let finish!: () => void;
    const started = new Promise<void>((resolve) => {
      start = resolve;
    });
    const gate = new Promise<void>((resolve) => {
      finish = resolve;
    });
    const provider: typeof account.signTypedData = async (data) => {
      start();
      await gate;
      return account.signTypedData(data);
    };
    const svc = signer({ account: { address: account.address, signTypedData: provider } });
    const pending = svc.signTypedData("a", typed());
    // Install rejection handler before unblocking the provider.
    const result = expect(pending).rejects.toMatchObject({ code: "HALTED" });
    await started;
    svc.halt("incident");
    finish();
    await result;
    expect(svc.stats("a").agents[0]?.assets[0]?.signed24h).toBe("1");
    expect(svc.audit.entries.filter((e) => e.event === "signed")).toHaveLength(1);
  });
});
