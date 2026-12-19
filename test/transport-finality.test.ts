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

it("rejects individual invalid transport options before sending any credentials", async () => {
  let calls = 0;
  const fetcher: typeof fetch = async () => {
    calls++;
    return Response.json({ address });
  };
  for (const timeoutMs of [0, -1, 1.5, NaN, Infinity, 2_147_483_648])
    await expect(createRemoteSigner({ ...options, fetch: fetcher, timeoutMs })).rejects.toThrow("timeoutMs");
  for (const maxResponseBytes of [0, -1, 1.5, NaN, Infinity])
    await expect(createRemoteSigner({ ...options, fetch: fetcher, maxResponseBytes })).rejects.toThrow("maxResponseBytes");
  for (const url of [
    "ftp://signer.example",
    "https://u@signer.example",
    "https://:p@signer.example",
    "https://signer.example?x=1",
    "https://signer.example#x",
  ])
    await expect(createRemoteSigner({ ...options, fetch: fetcher, url })).rejects.toThrow("invalid signer URL");
  await expect(createRemoteSigner({ ...options, fetch: fetcher, url: "http://localhost:4030", tls: {} })).rejects.toThrow("HTTPS");
  expect(calls).toBe(0);
});

it("uses the exact response byte limit and distinguishes redirects from HTTP errors", async () => {
  const payload = JSON.stringify({ address });
  await expect(
    createRemoteSigner({ ...options, maxResponseBytes: Buffer.byteLength(payload), fetch: async () => new Response(payload) }),
  ).resolves.toMatchObject({ address });
  await expect(
    createRemoteSigner({ ...options, maxResponseBytes: Buffer.byteLength(payload) - 1, fetch: async () => new Response(payload) }),
  ).rejects.toThrow("too large");
  for (const status of [300, 399])
    await expect(createRemoteSigner({ ...options, fetch: async () => new Response(null, { status }) })).rejects.toThrow("redirect");
  await expect(
    createRemoteSigner({
      ...options,
      fetch: async () => new Response(JSON.stringify({ error: { code: "DENIED", message: "refused" } }), { status: 400 }),
    }),
  ).rejects.toMatchObject({ code: "DENIED" });
});

it("rejects malformed successful address and signature responses, including leading or trailing data", async () => {
  for (const bad of ["x" + address, address + "x", "0x123"])
    await expect(createRemoteSigner({ ...options, fetch: async () => Response.json({ address: bad }) })).rejects.toThrow(
      "malformed address",
    );
  const signature = "0x" + "ab".repeat(65);
  for (const bad of ["x" + signature, signature + "x", "0x123", undefined]) {
    const signer = await createRemoteSigner({ ...options, fetch: async () => Response.json({ address, signature: bad }) });
    await expect(signer.signTypedData({ domain: {}, types: {}, primaryType: "x", message: {} })).rejects.toThrow("malformed signature");
  }
});
