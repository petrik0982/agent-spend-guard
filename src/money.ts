/** Strict atomic-unit amount: non-negative integer string, no sign, no exponent, no leading zeros, max 78 digits. */
const ATOMIC_RE = /^(0|[1-9][0-9]{0,77})$/;

/** Parse an atomic amount. Returns null for anything that is not a plain unsigned integer string. */
export function parseAtomic(value: unknown): bigint | null {
  if (typeof value !== "string" || !ATOMIC_RE.test(value)) return null;
  return BigInt(value);
}

/** Convert a decimal string such as "0.25" into atomic units. Throws on malformed input or excess precision. */
export function toAtomic(decimal: string, decimals: number): string {
  const m = /^(0|[1-9][0-9]*)(?:\.([0-9]+))?$/.exec(decimal.trim());
  if (!m) throw new Error(`Invalid decimal amount: ${JSON.stringify(decimal)}`);
  const whole = m[1] as string;
  const frac = m[2] ?? "";
  if (frac.length > decimals) {
    throw new Error(`Amount ${decimal} has more than ${decimals} decimal places`);
  }
  const atomic = BigInt(whole + frac.padEnd(decimals, "0"));
  return atomic.toString();
}

/** Format atomic units as a decimal string (trailing zeros trimmed). */
export function formatAtomic(atomic: string | bigint, decimals: number): string {
  const v = typeof atomic === "bigint" ? atomic : BigInt(atomic);
  const s = v.toString().padStart(decimals + 1, "0");
  const whole = s.slice(0, s.length - decimals);
  const frac = s.slice(s.length - decimals).replace(/0+$/, "");
  return frac ? `${whole}.${frac}` : whole;
}

/** USDC has 6 decimals on every chain x402 currently supports. `usdc("0.50")` -> "500000". */
export const usdc = (decimal: string): string => toAtomic(decimal, 6);
