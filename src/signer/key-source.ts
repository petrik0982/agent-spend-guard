/**
 * Where the signing key lives, and what we refuse to do with a key that is only protected by file permissions.
 *
 * Audit item P8. The signer used to take a key from an environment variable or a file and use it for any chain the
 * agents' policies named. A key in a file is readable by anyone who owns the host or the container, so it is acceptable
 * for a testnet and not for money. This module makes that difference a rule instead of a habit:
 *
 *  - an account is anything that can report its address and sign EIP-712 data (`SignerAccount`); a viem private-key
 *    account is one, and so is an adapter that forwards the request to a KMS or an HSM (none is shipped yet: see
 *    docs/LIMITS.md; the seam exists so that writing one does not mean changing the signer);
 *  - every account is declared `plaintext` (the secret is in this process's memory and was read from a file or the
 *    environment) or `external` (the secret never enters this process);
 *  - a `plaintext` account may only serve testnet chains. A chain that is not on the list below is treated as a main
 *    network, because a list of "known mainnets" would fail open on the day someone adds a new one.
 */
import type { PrivateKeyAccount } from "viem/accounts";

/** The only two things the signer needs from an account. A KMS adapter implements exactly this. */
export type SignerAccount = Pick<PrivateKeyAccount, "address" | "signTypedData">;

export type KeyProtection = "plaintext" | "external";

/** Chain ids that are test networks or local development chains. Everything else counts as a main network. */
const TESTNET_IDS = new Set([
  84532, // Base Sepolia
  11155111, // Ethereum Sepolia
  17000, // Ethereum Holesky
  80002, // Polygon Amoy
  421614, // Arbitrum Sepolia
  11155420, // OP Sepolia
  43113, // Avalanche Fuji
  97, // BNB Smart Chain testnet
  1337, // local development chains
  31337,
]);

export const TESTNET_CHAIN_IDS: ReadonlySet<number> = new Set(TESTNET_IDS);

const chainIdOf = (network: string): number | undefined => {
  const m = /^eip155:([0-9]{1,12})$/.exec(network);
  return m ? Number(m[1]) : undefined;
};

/** True when the CAIP-2 network is not a known test network. Unparseable names count as main networks. */
export function isMainnetLike(network: string): boolean {
  const id = chainIdOf(network);
  return id === undefined || !TESTNET_IDS.has(id);
}

/**
 * Throws when a plaintext key is about to serve a main network. `networks` are the CAIP-2 ids of every asset that any
 * agent may pay in. Returns the offending networks when `acknowledged` overrides the refusal, so the caller can audit them.
 */
export function assertKeyMayServe(protection: KeyProtection, networks: readonly string[], acknowledged = false): string[] {
  if (protection === "external") return [];
  const main = [...new Set(networks.filter(isMainnetLike))];
  if (main.length === 0) return [];
  if (acknowledged) return main;
  throw new Error(
    `refusing to start: a key kept in a file or an environment variable (plaintext) may only serve test networks, but the agents' ` +
      `policies allow ${main.join(", ")}. Anyone who can read the host or the container can take the whole balance. ` +
      `Use a KMS/HSM-backed account (keyProtection "external"), or, if you accept that risk for a small hot wallet, ` +
      `set acknowledgePlaintextKeyOnMainnet (config) / --i-accept-plaintext-key-on-mainnet (command line); the choice is audited.`,
  );
}
