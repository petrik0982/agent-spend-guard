import { expect, it } from "vitest";
import fc from "fast-check";
import { independentFinalizedChainVerifier, type FinalizedContractClient, type AuthorizationQuery } from "../src/index.js";
const hash = (c: string) => "0x" + c.repeat(64);
const query: AuthorizationQuery = {
  network: "eip155:84532",
  asset: "0x" + "a".repeat(40),
  payer: "0x" + "b".repeat(40),
  nonce: hash("c"),
  notBefore: 9_999,
};
function rpc(head: bigint, state: unknown, opts: { fork?: boolean; reorg?: boolean; chain?: number; retreat?: boolean } = {}) {
  let reads = 0,
    heads = 0;
  const at: bigint[] = [];
  const client: FinalizedContractClient = {
    async getChainId() {
      return opts.chain ?? 84532;
    },
    async getBlock(args) {
      const n = "blockNumber" in args ? args.blockNumber : ++heads > 1 && opts.retreat ? 0n : head;
      const fork = opts.fork || (opts.reorg && reads > 0);
      return { number: n, timestamp: n, hash: hash(fork ? "b" : "a") };
    },
    async readContract(args) {
      reads++;
      at.push(args.blockNumber!);
      return state;
    },
  };
  return { client, at };
}
it("agrees at the common finalized height, not the faster endpoint's head", async () => {
  const a = rpc(12n, false),
    b = rpc(10n, false);
  const verifier = independentFinalizedChainVerifier(() => [a.client, b.client]);
  expect(await verifier.authorizationState(query)).toBe("finalized-unused");
  expect(a.at).toEqual([10n]);
  expect(b.at).toEqual([10n]);
  expect(await verifier.authorizationState({ ...query, notBefore: 10_000 })).toBe("unused");
});
it("explores independent provider observations: any fork, disagreement, malformed state or changed finality is unknown", async () => {
  await fc.assert(
    fc.asyncProperty(
      fc.constantFrom(true, false, "false", null),
      fc.constantFrom(true, false, "false", null),
      fc.boolean(),
      fc.boolean(),
      fc.boolean(),
      fc.boolean(),
      async (s1, s2, fork, reorg, retreat, wrongChain) => {
        const a = rpc(13n, s1),
          b = rpc(10n, s2, { fork, reorg, retreat, chain: wrongChain ? 1 : 84532 });
        const result = await independentFinalizedChainVerifier(() => [a.client, b.client]).authorizationState(query);
        const expected =
          !fork && !reorg && !retreat && !wrongChain && s1 === s2
            ? s1 === true
              ? "used"
              : s1 === false
                ? "finalized-unused"
                : "unknown"
            : "unknown";
        expect(result).toBe(expected);
      },
    ),
    { numRuns: 200, seed: 20261219 },
  );
});
it("fails closed on same-client alias, thrown lookup and hung endpoint", async () => {
  const a = rpc(10n, false).client;
  expect(await independentFinalizedChainVerifier(() => [a, a]).authorizationState(query)).toBe("unknown");
  expect(
    await independentFinalizedChainVerifier(() => {
      throw new Error("offline");
    }).authorizationState(query),
  ).toBe("unknown");
  const b = { ...a, getChainId: () => new Promise<number>(() => {}) };
  expect(await independentFinalizedChainVerifier(() => [a, b], 5).authorizationState(query)).toBe("unknown");
});

it.each([
  [false, true],
  [true, false],
])("refuses disagreement at same canonical block (%s, %s)", async (left, right) => {
  const a = rpc(10n, left).client,
    b = rpc(10n, right).client;
  expect(await independentFinalizedChainVerifier(() => [a, b]).authorizationState(query)).toBe("unknown");
});

it("optionally refuses a common finalized block too stale or in the future even when both RPCs agree", async () => {
  const a = rpc(10n, false).client,
    b = rpc(12n, false).client;
  let now = 12_000;
  const v = independentFinalizedChainVerifier(() => [a, b], 1000, { maxFinalizedAgeMs: 2000, now: () => now });
  expect(await v.authorizationState(query)).toBe("finalized-unused");
  now++;
  expect(await v.authorizationState(query)).toBe("unknown");
  now = 9999;
  expect(await v.authorizationState(query)).toBe("unknown");
  expect(() => independentFinalizedChainVerifier(() => [a, b], 1000, { maxFinalizedAgeMs: 0 })).toThrow("age limit");
});

it("refuses a retreat of the faster finalized head even above the common height", async () => {
  const a = rpc(10n, false).client,
    b = rpc(13n, false).client;
  const read = b.getBlock;
  let finalReads = 0;
  b.getBlock = async (args) => {
    if ("blockTag" in args && ++finalReads > 1) return { number: 12n, timestamp: 12n, hash: hash("a") };
    return read(args);
  };
  expect(await independentFinalizedChainVerifier(() => [a, b]).authorizationState(query)).toBe("unknown");
});
