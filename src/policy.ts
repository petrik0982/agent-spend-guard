import { formatAtomic, parseAtomic } from "./money.js";
import type { AssetRule, Decision, GuardPolicy, PaymentInput, SpendRecord } from "./types.js";

export const DAY_MS = 86_400_000;

/** The lower edge of a rolling day is excluded; store.since is inclusive by contract. */
export const inRollingDay = (createdAt: number, now: number): boolean => createdAt > now - DAY_MS;

/** Read enough retained history for both budgets and configured duplicate protection. */
export const decisionHistoryStart = (now: number, duplicateSeconds: number): number => now - Math.max(DAY_MS, duplicateSeconds * 1000);

export interface ResolvedPolicy extends Required<
  Omit<GuardPolicy, "allowedHosts" | "blockedHosts" | "allowedPayTo" | "blockedPayTo" | "globalDailyBudgetUsd">
> {
  globalDailyBudgetUsd?: string;
  allowedHosts?: string[];
  blockedHosts?: string[];
  allowedPayTo?: string[];
  blockedPayTo?: string[];
}

/**
 * The one spelling of a host that every comparison uses. Audit item P1.
 *
 * A fully qualified domain name may end in a dot ("evil.com."): DNS, browsers and fetch treat it as the same host,
 * but the URL parser keeps the dot in `hostname`, so comparing raw strings lets one extra character walk past a
 * block list. We lower-case, drop any number of trailing dots and drop the brackets around IPv6 literals. Always
 * start from `new URL(...).hostname` (which already resolves percent-escapes, IDNA and full-width dots); never from
 * a regex over the raw URL string.
 */
export function normalizeHost(h: string): string {
  let x = h.trim().toLowerCase();
  if (x.startsWith("[") && x.endsWith("]")) x = x.slice(1, -1);
  return x.replace(/\.+$/, "");
}

/** Normalise a config pattern: "*.Example.com." keeps its "*." prefix and loses the case and the dot. */
const normalizePattern = (s: string) => (s.startsWith("*.") ? "*." + normalizeHost(s.slice(2)) : normalizeHost(s));

// Audit item P4. The accepted keys are listed once, here, and the compile-time checks below make the list fail to
// build if someone adds a field to the type and forgets it. Unknown keys are errors because a misspelled
// restriction ("allowedPayto") used to disable the rule silently.
const POLICY_KEYS = [
  "assets",
  "schemes",
  "allowedHosts",
  "blockedHosts",
  "allowedPayTo",
  "blockedPayTo",
  "requireHttps",
  "allowInsecureLocalhost",
  "requireResourceHostMatch",
  "maxTimeoutSeconds",
  "maxPaymentsPerMinute",
  "duplicateWindowSeconds",
  "approveNewPayees",
  "globalDailyBudgetUsd",
] as const satisfies readonly (keyof GuardPolicy)[];
const ASSET_KEYS = [
  "network",
  "asset",
  "symbol",
  "decimals",
  "domainName",
  "domainVersion",
  "maxPerPayment",
  "dailyBudget",
  "totalBudget",
  "approvalAbove",
  "usdPegged",
] as const satisfies readonly (keyof AssetRule)[];
const _policyKeysComplete: Exclude<keyof GuardPolicy, (typeof POLICY_KEYS)[number]> extends never ? true : never = true;
const _assetKeysComplete: Exclude<keyof AssetRule, (typeof ASSET_KEYS)[number]> extends never ? true : never = true;
void _policyKeysComplete;
void _assetKeysComplete;

/** Edit distance, small inputs only: used to say "did you mean ...?". */
function editDistance(a: string, b: string): number {
  const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array<number>(b.length).fill(0)]);
  for (let j = 1; j <= b.length; j++) (d[0] as number[])[j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const row = d[i] as number[],
        prev = d[i - 1] as number[];
      row[j] = Math.min((prev[j] as number) + 1, (row[j - 1] as number) + 1, (prev[j - 1] as number) + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
  }
  return (d[a.length] as number[])[b.length] as number;
}

/**
 * Throw if `obj` has a key outside `allowed`. The comparison for the suggestion ignores case, so "requireHTTPS" finds
 * "requireHttps"; the threshold of 3 edits is generous on purpose, a wrong hint costs nothing and a missing one costs time.
 */
export function assertKnownKeys(obj: object, allowed: readonly string[], where: string): void {
  for (const k of Object.keys(obj)) {
    if (allowed.includes(k)) continue;
    const best = allowed.map((a) => ({ a, d: editDistance(k.toLowerCase(), a.toLowerCase()) })).sort((x, y) => x.d - y.d)[0];
    const hint = best && best.d <= 3 ? ` (did you mean "${best.a}"?)` : "";
    throw new Error(
      `${where}: unknown key "${k}"${hint}. A misspelled restriction would be ignored silently, so unknown keys are refused.`,
    );
  }
}

/** Validate a policy and fill defaults. Throws on anything ambiguous: a guard that misreads its config must not start. */
const EVM_ADDRESS = /^0[xX][0-9a-fA-F]{40}$/;

export function resolvePolicy(p: GuardPolicy): ResolvedPolicy {
  if (!p || !Array.isArray(p.assets) || p.assets.length === 0) {
    throw new Error("policy.assets must list at least one allowed asset");
  }
  assertKnownKeys(p, POLICY_KEYS, "policy");
  // JSON has no TypeScript types. In particular the string "false" is truthy, so do not coerce controls.
  for (const key of ["requireHttps", "allowInsecureLocalhost", "requireResourceHostMatch", "approveNewPayees"] as const) {
    if (p[key] !== undefined && typeof p[key] !== "boolean") throw new Error(`policy.${key} must be true or false`);
  }
  for (const key of ["allowedHosts", "blockedHosts", "allowedPayTo", "blockedPayTo", "schemes"] as const) {
    const list = p[key];
    if (list !== undefined && !Array.isArray(list)) throw new Error(`policy.${key} must be a list`);
    if (list && !list.every((item) => typeof item === "string")) throw new Error(`policy.${key} must contain strings`);
  }
  const assetIds = new Set<string>();
  for (const a of p.assets) {
    assertKnownKeys(a, ASSET_KEYS, `policy asset ${a.symbol ?? "?"}`);
    for (const k of ["maxPerPayment", "dailyBudget"] as const) {
      if (parseAtomic(a[k]) === null) throw new Error(`policy asset ${a.symbol}: ${k} must be an atomic-unit integer string`);
    }
    for (const k of ["totalBudget", "approvalAbove"] as const) {
      if (a[k] !== undefined && parseAtomic(a[k]) === null)
        throw new Error(`policy asset ${a.symbol}: ${k} must be an atomic-unit integer string`);
    }
    // Addresses are compared after lower-casing, which is right for EVM (hex) and wrong for chains whose addresses are
    // case-sensitive (Solana's base58: two different accounts could collapse into one). Until a namespace has its own
    // normalization it is refused instead of being handled wrongly. A typo is caught here too, not at the first payment.
    if (typeof a.network !== "string" || !/^eip155:[1-9][0-9]{0,17}$/.test(a.network))
      throw new Error(
        `policy asset ${a.symbol}: network must be an EVM chain id like "eip155:8453"; other chain families are not supported yet`,
      );
    if (typeof a.asset !== "string" || !EVM_ADDRESS.test(a.asset))
      throw new Error(`policy asset ${a.symbol}: asset must be a 0x address of 40 hex digits`);
    const assetId = `${a.network}|${a.asset.toLowerCase()}`;
    if (assetIds.has(assetId)) throw new Error(`duplicate policy asset ${assetId}`);
    assetIds.add(assetId);
    if (!Number.isInteger(a.decimals) || a.decimals < 0 || a.decimals > 36) throw new Error(`policy asset ${a.symbol}: bad decimals`);
    if (a.domainName !== undefined || a.domainVersion !== undefined) {
      if (
        typeof a.domainName !== "string" ||
        a.domainName.length < 1 ||
        a.domainName.length > 64 ||
        typeof a.domainVersion !== "string" ||
        a.domainVersion.length < 1 ||
        a.domainVersion.length > 16
      )
        throw new Error("invalid asset EIP-712 domain");
    }
    if (a.usdPegged !== undefined && typeof a.usdPegged !== "boolean")
      throw new Error(`policy asset ${a.symbol}: usdPegged must be true or false`);
  }
  if (p.globalDailyBudgetUsd !== undefined) {
    if (parseAtomic(p.globalDailyBudgetUsd) === null)
      throw new Error('policy.globalDailyBudgetUsd must be an integer string in millionths of a dollar (usdc("20") for 20 dollars)');
    const unpegged = p.assets.filter((a) => a.usdPegged !== true).map((a) => a.symbol);
    if (unpegged.length > 0) {
      throw new Error(
        `policy.globalDailyBudgetUsd needs every asset to be marked usdPegged: true (not marked: ${unpegged.join(", ")}). A price the guard cannot know cannot be added up.`,
      );
    }
  }
  const num = (v: number | undefined, d: number, name: string, min = 0) => {
    const x = v === undefined ? d : v;
    if (!Number.isFinite(x) || x < min) throw new Error(`policy.${name} must be a number >= ${min}`);
    return x;
  };
  const lower = (l: string[] | undefined, name: string) => {
    if (!l) return undefined;
    for (const x of l) {
      if (typeof x !== "string" || !EVM_ADDRESS.test(x))
        throw new Error(`policy.${name}: "${String(x).slice(0, 60)}" is not a 0x address of 40 hex digits`);
    }
    return l.map((x) => x.toLowerCase());
  };
  const hosts = (l?: string[]) => (l ? l.map(normalizePattern) : undefined);
  const out: ResolvedPolicy = {
    assets: p.assets.map((a) => ({ ...a, asset: a.asset.toLowerCase() })),
    schemes: p.schemes === undefined ? ["exact"] : [...p.schemes],
    requireHttps: p.requireHttps ?? true,
    allowInsecureLocalhost: p.allowInsecureLocalhost ?? false,
    requireResourceHostMatch: p.requireResourceHostMatch ?? true,
    maxTimeoutSeconds: num(p.maxTimeoutSeconds, 300, "maxTimeoutSeconds", 1),
    maxPaymentsPerMinute: num(p.maxPaymentsPerMinute, 30, "maxPaymentsPerMinute", 1),
    duplicateWindowSeconds: num(p.duplicateWindowSeconds, 3, "duplicateWindowSeconds", 0),
    approveNewPayees: p.approveNewPayees ?? false,
  };
  const ah = hosts(p.allowedHosts),
    bh = hosts(p.blockedHosts),
    ap = lower(p.allowedPayTo, "allowedPayTo"),
    bp = lower(p.blockedPayTo, "blockedPayTo");
  if (ah) out.allowedHosts = ah;
  if (bh) out.blockedHosts = bh;
  if (ap) out.allowedPayTo = ap;
  if (bp) out.blockedPayTo = bp;
  if (p.globalDailyBudgetUsd !== undefined) out.globalDailyBudgetUsd = p.globalDailyBudgetUsd;
  // The snapshot is public for inspection, not a hot-reload API. Freeze every descendant we use for decisions.
  for (const asset of out.assets) Object.freeze(asset);
  for (const list of [out.assets, out.schemes, out.allowedHosts, out.blockedHosts, out.allowedPayTo, out.blockedPayTo]) {
    if (list) Object.freeze(list);
  }
  Object.freeze(out);
  return out;
}

/**
 * "api.example.com" matches itself; "*.example.com" matches subdomains but not example.com itself.
 * A pattern without "*." never covers subdomains: block "evil.com" and "*.evil.com" together to cover both.
 * Both sides are normalised, so a trailing dot or different case on either one makes no difference.
 */
export function hostMatches(host: string, pattern: string): boolean {
  const h = normalizeHost(host);
  const pat = normalizePattern(pattern);
  if (pat.startsWith("*.")) {
    const suffix = pat.slice(1); // ".example.com"
    return h.length > suffix.length && h.endsWith(suffix);
  }
  return h === pat;
}

export function findAssetRule(policy: ResolvedPolicy, network: string, asset: string): AssetRule | undefined {
  const a = asset.toLowerCase();
  return policy.assets.find((r) => r.network === network && r.asset === a);
}

export function parseHttpUrl(raw: string): URL | null {
  try {
    const u = new URL(raw);
    return u.protocol === "https:" || u.protocol === "http:" ? u : null;
  } catch {
    return null;
  }
}

const isLocalHost = (raw: string) => {
  const h = normalizeHost(raw);
  return h === "localhost" || h === "127.0.0.1" || h === "::1";
};

export const isOutstanding = (r: SpendRecord): boolean => r.state === "signing" || r.state === "ambiguous";
export function recordCounts(r: SpendRecord, now: number): boolean {
  if (r.state === "settled" || isOutstanding(r)) return true;
  if (r.state === "reserved" || r.state === "signed" || r.state === "disputed") return now < r.expiresAt;
  return false;
}

/** Shortest authorization validity the guard accepts (seconds); capped by the policy maximum when that is smaller. */
export const MIN_TIMEOUT_SECONDS = 10;

/**
 * Checks that need no history. Used both as a pre-filter on the 402's `accepts` list
 * (so the client can fall back to a compliant option) and as the first stage of the full check.
 */
export function evaluateStateless(policy: ResolvedPolicy, input: PaymentInput): Decision {
  if (!policy.schemes.includes(input.scheme)) {
    return deny("SCHEME_NOT_ALLOWED", `scheme "${input.scheme}" is not allowed`);
  }
  const rule = findAssetRule(policy, input.network, input.asset);
  if (!rule) return deny("ASSET_NOT_ALLOWED", `asset ${input.asset} on ${input.network} is not allowed`);
  const amount = parseAtomic(input.amount);
  if (amount === null || amount === 0n) return deny("INVALID_AMOUNT", "payment amount is not a positive integer");
  // Both ends matter. A validity of 0, below 0 or a fraction gives a reservation that is born already expired and so counts
  // for nothing, while a signature with a validity the server chose may still exist: the books would lose track of it.
  const minTimeout = Math.min(MIN_TIMEOUT_SECONDS, policy.maxTimeoutSeconds);
  if (!Number.isInteger(input.maxTimeoutSeconds) || input.maxTimeoutSeconds < minTimeout) {
    return deny(
      "TIMEOUT_INVALID",
      `authorization validity ${String(input.maxTimeoutSeconds)}s is not a whole number of at least ${minTimeout}s`,
    );
  }
  if (input.maxTimeoutSeconds > policy.maxTimeoutSeconds) {
    return deny("TIMEOUT_TOO_LONG", `authorization validity ${input.maxTimeoutSeconds}s exceeds ${policy.maxTimeoutSeconds}s`);
  }
  const payTo = input.payTo.toLowerCase();
  if (policy.blockedPayTo?.includes(payTo)) return deny("PAYEE_BLOCKED", "recipient is blocked");
  if (policy.allowedPayTo && !policy.allowedPayTo.includes(payTo)) return deny("PAYEE_NOT_ALLOWED", "recipient is not on the allow-list");
  if (amount > (parseAtomic(rule.maxPerPayment) as bigint)) {
    return deny(
      "OVER_PER_PAYMENT",
      `amount exceeds per-payment limit of ${formatAtomic(rule.maxPerPayment, rule.decimals)} ${rule.symbol}`,
    );
  }
  return { action: "allow" };
}

/** Exact, transaction-scoped aggregates may replace row materialization. The policy still owns every decision. */
export interface HistoryMetrics {
  daily(): bigint;
  globalDailyUsd(): bigint;
  total(): bigint;
  lastMinute(): number;
  duplicate(): boolean;
  knownPayee(): boolean;
}

export interface HistoryView {
  metrics?: HistoryMetrics;
  /** At least the last 24 hours of records. Without `lifetime` these must be ALL records (lifetime rules read them). */
  records: SpendRecord[];
  now: number;
  /** Running totals from the store. With it the lifetime budget and the new-recipient rule need no old records. */
  lifetime?: {
    settledTotal(network: string, asset: string): bigint;
    isKnownPayee(payTo: string): boolean;
  };
}

/** The same URL policy is used for admission and for protecting paid HTTP retries. */
export function evaluateDestination(policy: ResolvedPolicy, url: string, requestUrl?: string): Decision {
  // --- URL and host rules -------------------------------------------------
  const needsHost = !!(policy.allowedHosts || policy.blockedHosts || policy.requireResourceHostMatch);
  const claimed = parseHttpUrl(url);
  const requested = requestUrl ? parseHttpUrl(requestUrl) : null;
  if (needsHost && !requested) {
    return deny("REQUEST_CONTEXT_MISSING", "the requested URL is unknown; call the API through guard.fetch()");
  }
  const subject = requested ?? claimed;
  if (!subject) return deny("INSECURE_URL", "payment resource URL is not a valid http(s) URL");
  if (policy.requireHttps && subject.protocol !== "https:") {
    const local = policy.allowInsecureLocalhost && isLocalHost(subject.hostname);
    if (!local) return deny("INSECURE_URL", "payments over plain http are not allowed");
  }
  const host = normalizeHost(subject.hostname);
  if (policy.blockedHosts?.some((p) => hostMatches(host, p))) return deny("HOST_BLOCKED", `host ${host} is blocked`);
  if (policy.allowedHosts && !policy.allowedHosts.some((p) => hostMatches(host, p))) {
    return deny("HOST_NOT_ALLOWED", `host ${host} is not on the allow-list`);
  }
  if (policy.requireResourceHostMatch && claimed && requested && normalizeHost(claimed.hostname) !== host) {
    return deny("RESOURCE_HOST_MISMATCH", `server asked for payment on behalf of ${claimed.hostname}, but ${host} was requested`);
  }

  return { action: "allow" };
}

/** Full decision: stateless checks, then URL/host rules, budgets, rate, duplicates, then approval need. */
export function evaluate(policy: ResolvedPolicy, input: PaymentInput, hist: HistoryView): Decision {
  const stateless = evaluateStateless(policy, input);
  if (stateless.action !== "allow") return stateless;
  const rule = findAssetRule(policy, input.network, input.asset) as AssetRule;
  const amount = BigInt(input.amount);
  const now = hist.now;

  const destination = evaluateDestination(policy, input.url, input.requestUrl);
  if (destination.action !== "allow") return destination;

  // --- budgets --------------------------------------------------------------
  const sameAsset = hist.records.filter((r) => r.network === input.network && r.asset.toLowerCase() === rule.asset && recordCounts(r, now));
  const amt = (r: SpendRecord) => BigInt(r.amount);
  const daily =
    hist.metrics?.daily() ?? sameAsset.filter((r) => inRollingDay(r.createdAt, now) || isOutstanding(r)).reduce((s, r) => s + amt(r), 0n);
  const dailyBudget = parseAtomic(rule.dailyBudget) as bigint;
  if (daily + amount > dailyBudget) {
    return deny(
      "OVER_DAILY_BUDGET",
      `would exceed daily budget of ${formatAtomic(dailyBudget, rule.decimals)} ${rule.symbol} (spent or reserved: ${formatAtomic(daily, rule.decimals)})`,
    );
  }
  if (policy.globalDailyBudgetUsd !== undefined) {
    // One ceiling over every asset. Records of an asset that is no longer in the policy cannot be priced and are left out.
    const spentUsd =
      hist.metrics?.globalDailyUsd() ??
      hist.records
        .filter((r) => (inRollingDay(r.createdAt, now) || isOutstanding(r)) && recordCounts(r, now))
        .reduce((s, r) => {
          const rr = findAssetRule(policy, r.network, r.asset);
          return rr ? s + toUsdMicro(amt(r), rr.decimals) : s;
        }, 0n);
    const budgetUsd = parseAtomic(policy.globalDailyBudgetUsd) as bigint;
    if (spentUsd + toUsdMicro(amount, rule.decimals) > budgetUsd) {
      return deny(
        "OVER_GLOBAL_BUDGET",
        `would exceed the combined daily budget of ${formatAtomic(budgetUsd, 6)} USD across all assets (spent or reserved: ${formatAtomic(spentUsd, 6)})`,
      );
    }
  }
  if (rule.totalBudget !== undefined) {
    // With running totals: everything settled so far plus what is still in flight (not yet settled, so not in the totals).
    const total =
      hist.metrics?.total() ??
      (hist.lifetime
        ? hist.lifetime.settledTotal(input.network, rule.asset) +
          sameAsset.filter((r) => r.state !== "settled").reduce((s, r) => s + amt(r), 0n)
        : sameAsset.reduce((s, r) => s + amt(r), 0n));
    if (total + amount > (parseAtomic(rule.totalBudget) as bigint)) {
      return deny("OVER_TOTAL_BUDGET", `would exceed total budget of ${formatAtomic(rule.totalBudget, rule.decimals)} ${rule.symbol}`);
    }
  }

  // --- velocity and duplicates ----------------------------------------------
  const lastMinute = hist.metrics?.lastMinute() ?? hist.records.filter((r) => r.state !== "failed" && r.createdAt > now - 60_000).length;
  if (lastMinute >= policy.maxPaymentsPerMinute) {
    return deny("RATE_LIMIT", `more than ${policy.maxPaymentsPerMinute} payments in the last minute`);
  }
  if (policy.duplicateWindowSeconds > 0) {
    const w = policy.duplicateWindowSeconds * 1000;
    const dup =
      hist.metrics?.duplicate() ??
      hist.records.some(
        (r) =>
          r.state !== "failed" &&
          r.createdAt > now - w &&
          r.url === (input.requestUrl ? (parseHttpUrl(input.requestUrl)?.href ?? input.url) : input.url) &&
          r.payTo.toLowerCase() === input.payTo.toLowerCase() &&
          r.amount === input.amount &&
          r.asset.toLowerCase() === rule.asset &&
          r.network === input.network,
      );
    if (dup) return deny("DUPLICATE", `identical payment was made within ${policy.duplicateWindowSeconds}s; looks like a loop`);
  }

  // --- approval ---------------------------------------------------------------
  if (rule.approvalAbove !== undefined && amount > (parseAtomic(rule.approvalAbove) as bigint)) {
    return {
      action: "approve",
      reason: `amount above approval threshold of ${formatAtomic(rule.approvalAbove, rule.decimals)} ${rule.symbol}`,
    };
  }
  if (policy.approveNewPayees) {
    const known =
      hist.metrics?.knownPayee() ??
      (hist.lifetime
        ? hist.lifetime.isKnownPayee(input.payTo)
        : hist.records.some((r) => r.state === "settled" && r.payTo.toLowerCase() === input.payTo.toLowerCase()));
    if (!known) return { action: "approve", reason: "first payment to this recipient" };
  }
  return { action: "allow" };
}

/** Token units to millionths of a dollar, rounded UP: the sum may be too strict by a hair, never too generous. */
export function toUsdMicro(amount: bigint, decimals: number): bigint {
  if (decimals <= 6) return amount * 10n ** BigInt(6 - decimals);
  const d = 10n ** BigInt(decimals - 6);
  return (amount + d - 1n) / d;
}

function deny(code: Extract<Decision, { action: "deny" }>["code"], message: string): Decision {
  return { action: "deny", code, message };
}
