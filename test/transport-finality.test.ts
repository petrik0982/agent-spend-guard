import { describe, expect, it } from "vitest";
import { createRemoteSigner, finalizedChainVerifier, type FinalizedContractClient } from "../src/index.js";

const address = `0x${"1".repeat(40)}`;
const token = "not-a-real-token";
const options = { url: "https://signer.example", token };

describe("remote signer transport bounds", () => {
  it("refuses redirects without forwarding the bearer to a new origin", async () => {
    const seen: RequestInit[] = [];
    const fetcher: typeof fetch = (_url, init) => {
      seen.push(init!);
      return Promise.resolve(new Response(null, { status: 302, headers: { location: "https://other.example" } }));
    };
    await expect(createRemoteSigner({ ...options, fetch: fetcher })).rejects.toThrow("redirect");
    expect(seen).toHaveLength(1);
    expect(seen[0]?.redirect).toBe("error");
  });
  it("bounds a streaming response and rejects a malformed object", async () => {
    const fetcher: typeof fetch = () => Promise.resolve(new Response("x".repeat(100)));
    await expect(createRemoteSigner({ ...options, fetch: fetcher, maxResponseBytes: 64 })).rejects.toThrow("too large");
    await expect(createRemoteSigner({ ...options, fetch: () => Promise.resolve(new Response("null")) })).rejects.toThrow(
      "malformed address",
    );
  });
  it("has a deadline even with an injected transport that ignores the signal", async () => {
    await expect(createRemoteSigner({ ...options, timeoutMs: 10, fetch: () => new Promise(() => {}) })).rejects.toThrow("deadline");
  });
  it("snapshots the bearer instead of using mutable caller configuration", async () => {
    const seen: unknown[] = [];
    const opts = {
      ...options,
      fetch: ((_url, init) => {
        seen.push(new Headers(init?.headers).get("authorization"));
        return Promise.resolve(Response.json({ address, signature: `0x${"ab".repeat(65)}` }));
      }) as typeof fetch,
    };
    const signer = await createRemoteSigner(opts);
    opts.token = "changed";
    await signer.signTypedData({ domain: {}, types: {}, primaryType: "x", message: {} });
    expect(seen).toEqual([`Bearer ${token}`, `Bearer ${token}`]);
  });
});

describe("finalized chain evidence", () => {
  const query = { network: "eip155:84532", asset: address, payer: address, nonce: `0x${"a".repeat(64)}`, notBefore: 10_000 };
  it("requires the right chain, a block strictly after expiry and stable block identity", async () => {
    let chainId = 84532;
    let timestamp = 10n;
    let changed = false;
    const client: FinalizedContractClient = {
      getChainId: () => Promise.resolve(chainId),
      getBlock: (args) => Promise.resolve({ number: 3n, timestamp, hash: changed && "blockNumber" in args ? "different" : "same" }),
      readContract: (args) => {
        expect(args.blockNumber).toBe(3n);
        return Promise.resolve(false);
      },
    };
    const verifier = finalizedChainVerifier(() => client);
    expect(await verifier.authorizationState(query)).toBe("unused");
    timestamp = 11n;
    expect(await verifier.authorizationState(query)).toBe("finalized-unused");
    changed = true;
    expect(await verifier.authorizationState(query)).toBe("unknown");
    changed = false;
    chainId = 1;
    expect(await verifier.authorizationState(query)).toBe("unknown");
  });
});
