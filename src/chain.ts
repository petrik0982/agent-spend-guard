/**
 * Chain check for EIP-3009 authorizations: the only honest answer to "was this signature spent?".
 *
 * Why it exists. A signed `transferWithAuthorization` can be submitted by whoever holds it (the resource server, a
 * facilitator, anyone it leaks to) until `validBefore`, and nobody has to tell us. A receipt is the server's word; the
 * token contract's `authorizationState(authorizer, nonce)` is the chain's. Without this check an unconfirmed signature must
 * count for the whole 24 h window. With it, a signature can be proven unused after it expired (budget given back) or
 * proven used (counted as settled).
 *
 * The verifier is an interface, so the package does not depend on a particular RPC client: `viemChainVerifier` adapts
 * anything that has viem's `readContract`. Answers are three-valued on purpose; "I could not find out" is `unknown`, never
 * `unused`: an unreachable or lagging RPC must not give money back.
 */
export type AuthorizationStatus = "used" | "unused" | "finalized-unused" | "unknown";

export interface AuthorizationQuery {
  network: string;
  asset: string;
  /** The `from` address of the authorization (the payer). */
  payer: string;
  /** The 32-byte authorization nonce, 0x-prefixed. */
  nonce: string;
  /** A finalized block must be strictly newer than this Unix time in milliseconds before unused is actionable. */
  notBefore?: number;
}

export interface ChainVerifier {
  authorizationState(q: AuthorizationQuery): Promise<AuthorizationStatus>;
}

/** The part of a viem public client that is needed. Structural, so no runtime import of viem. */
export interface ReadContractClient {
  readContract(args: {
    address: `0x${string}`;
    abi: readonly unknown[];
    functionName: "authorizationState";
    args: readonly [`0x${string}`, `0x${string}`];
    blockNumber?: bigint;
  }): Promise<unknown>;
}

const AUTHORIZATION_STATE_ABI = [
  {
    type: "function",
    name: "authorizationState",
    stateMutability: "view",
    inputs: [
      { name: "authorizer", type: "address" },
      { name: "nonce", type: "bytes32" },
    ],
    outputs: [{ name: "", type: "bool" }],
  },
] as const;

const ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const BYTES32 = /^0x[0-9a-fA-F]{64}$/;

/**
 * Build a verifier from a function that gives a client per network (`undefined` for a network you do not run a node for).
 * Malformed input, a missing client, a thrown error or a non-boolean answer are all `unknown`.
 */
export function viemChainVerifier(clientFor: (network: string) => ReadContractClient | undefined): ChainVerifier {
  return {
    async authorizationState(q) {
      if (!ADDRESS.test(q.asset) || !ADDRESS.test(q.payer) || !BYTES32.test(q.nonce)) return "unknown";
      const client = clientFor(q.network);
      if (!client) return "unknown";
      try {
        const used = await client.readContract({
          address: q.asset as `0x${string}`,
          abi: AUTHORIZATION_STATE_ABI,
          functionName: "authorizationState",
          args: [q.payer as `0x${string}`, q.nonce as `0x${string}`],
        });
        return used === true ? "used" : used === false ? "unused" : "unknown";
      } catch {
        return "unknown";
      }
    },
  };
}

/** A chain-specific client must support real finalized blocks; unsupported chains fail closed. */
export interface FinalizedContractClient extends ReadContractClient {
  getChainId(): Promise<number>;
  getBlock(
    args: { blockTag: "finalized" } | { blockNumber: bigint },
  ): Promise<{ number: bigint | null; timestamp: bigint; hash: string | null }>;
}
export function finalizedChainVerifier(clientFor: (network: string) => FinalizedContractClient | undefined): ChainVerifier {
  return {
    async authorizationState(q) {
      if (!ADDRESS.test(q.asset) || !ADDRESS.test(q.payer) || !BYTES32.test(q.nonce)) return "unknown";
      try {
        const client = clientFor(q.network);
        if (!client || `eip155:${await client.getChainId()}` !== q.network) return "unknown";
        const block = await client.getBlock({ blockTag: "finalized" });
        if (block.number === null || !block.hash) return "unknown";
        const used = await client.readContract({
          address: q.asset as `0x${string}`,
          abi: AUTHORIZATION_STATE_ABI,
          functionName: "authorizationState",
          args: [q.payer as `0x${string}`, q.nonce as `0x${string}`],
          blockNumber: block.number,
        });
        const same = await client.getBlock({ blockNumber: block.number });
        if (same.hash !== block.hash || same.timestamp !== block.timestamp) return "unknown";
        if (used === true) return "used";
        if (
          used === false &&
          q.notBefore !== undefined &&
          Number.isSafeInteger(q.notBefore) &&
          block.timestamp * 1000n > BigInt(q.notBefore)
        )
          return "finalized-unused";
        return used === false ? "unused" : "unknown";
      } catch {
        return "unknown";
      }
    },
  };
}

/**
 * Require two independently operated RPCs to agree on an identical finalized block and nonce state.
 * Unlike majority vote, one unavailable or disagreeing provider never permits a refund.
 * Client identity is checked, but administrative independence is an operator responsibility.
 */
export function independentFinalizedChainVerifier(
  clientsFor: (network: string) => readonly [FinalizedContractClient, FinalizedContractClient] | undefined,
  timeoutMs = 10_000,
  freshness?: { maxFinalizedAgeMs: number; now?: () => number },
): ChainVerifier {
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 60_000) throw new Error("RPC timeout must be 1..60000 ms");
  const maxAge = freshness?.maxFinalizedAgeMs;
  const now = freshness?.now ?? Date.now;
  if (freshness !== undefined && (!Number.isSafeInteger(maxAge) || maxAge! <= 0))
    throw new Error("finalized age limit must be a positive safe integer");
  type Block = Awaited<ReturnType<FinalizedContractClient["getBlock"]>>;
  const valid = (b: Block): b is Block & { number: bigint; hash: string } =>
    typeof b.number === "bigint" &&
    b.number >= 0n &&
    typeof b.timestamp === "bigint" &&
    b.timestamp >= 0n &&
    typeof b.hash === "string" &&
    BYTES32.test(b.hash);
  const same = (a: Block, b: Block) =>
    valid(a) && valid(b) && a.number === b.number && a.timestamp === b.timestamp && a.hash.toLowerCase() === b.hash.toLowerCase();

  async function check(q: AuthorizationQuery): Promise<AuthorizationStatus> {
    if (!ADDRESS.test(q.asset) || !ADDRESS.test(q.payer) || !BYTES32.test(q.nonce)) return "unknown";
    const pair = clientsFor(q.network);
    if (!pair || pair.length !== 2 || pair[0] === pair[1]) return "unknown";
    const [a, b] = pair;
    const ids = await Promise.all([a.getChainId(), b.getChainId()]);
    if (ids.some((id) => `eip155:${id}` !== q.network)) return "unknown";
    const [headA, headB] = await Promise.all([a.getBlock({ blockTag: "finalized" }), b.getBlock({ blockTag: "finalized" })]);
    if (!valid(headA) || !valid(headB)) return "unknown";
    const number = headA.number < headB.number ? headA.number : headB.number;
    const [blockA, blockB] = await Promise.all([a.getBlock({ blockNumber: number }), b.getBlock({ blockNumber: number })]);
    if (
      blockA.number !== number ||
      !same(blockA, blockB) ||
      (headA.number === number && !same(headA, blockA)) ||
      (headB.number === number && !same(headB, blockB))
    )
      return "unknown";
    const args = {
      address: q.asset as `0x${string}`,
      abi: AUTHORIZATION_STATE_ABI,
      functionName: "authorizationState" as const,
      args: [q.payer as `0x${string}`, q.nonce as `0x${string}`] as const,
      blockNumber: number,
    };
    const [usedA, usedB] = await Promise.all([a.readContract(args), b.readContract(args)]);
    const [againA, againB, finalA, finalB] = await Promise.all([
      a.getBlock({ blockNumber: number }),
      b.getBlock({ blockNumber: number }),
      a.getBlock({ blockTag: "finalized" }),
      b.getBlock({ blockTag: "finalized" }),
    ]);
    if (
      !same(blockA, againA) ||
      !same(blockA, againB) ||
      !valid(finalA) ||
      !valid(finalB) ||
      finalA.number < headA.number ||
      finalB.number < headB.number ||
      (finalA.number === headA.number && !same(finalA, headA)) ||
      (finalB.number === headB.number && !same(finalB, headB)) ||
      (finalA.number === number && !same(finalA, blockA)) ||
      (finalB.number === number && !same(finalB, blockA)) ||
      usedA !== usedB
    )
      return "unknown";
    if (maxAge !== undefined) {
      const wall = now();
      if (!Number.isSafeInteger(wall) || wall < 0) return "unknown";
      const age = BigInt(wall) - blockA.timestamp * 1000n;
      if (age < 0n || age > BigInt(maxAge)) return "unknown";
    }
    if (usedA === true) return "used";
    if (usedA !== false) return "unknown";
    return q.notBefore !== undefined && Number.isSafeInteger(q.notBefore) && blockA.timestamp * 1000n > BigInt(q.notBefore)
      ? "finalized-unused"
      : "unused";
  }

  return {
    async authorizationState(q) {
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        return await Promise.race([
          check({ ...q }),
          new Promise<AuthorizationStatus>((resolve) => {
            timer = setTimeout(() => resolve("unknown"), timeoutMs);
          }),
        ]);
      } catch {
        return "unknown";
      } finally {
        clearTimeout(timer);
      }
    },
  };
}
