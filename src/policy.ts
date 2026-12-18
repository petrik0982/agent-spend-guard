import { formatAtomic, parseAtomic } from "./money.js";
import type { AssetRule, Decision, GuardPolicy, PaymentInput, SpendRecord } from "./types.js";

const DAY_MS = 24 * 60 * 60 * 1000;

export interface ResolvedPolicy extends Required<Omit<GuardPolicy, "allowedHosts" | "blockedHosts" | "allowedPayTo" | "blockedPayTo">> {
  allowedHosts?: string[];
  blockedHosts?: string[];
  allowedPayTo?: string[];
  blockedPayTo?: string[];
}

/** Validate a policy and fill defaults. Throws on anything ambiguous: a guard that misreads its config must not start. */
export function resolvePolicy(p: GuardPolicy): ResolvedPolicy {
  if (!p || !Array.isArray(p.assets) || p.assets.length === 0) {
    throw new Error("policy.assets must list at least one allowed asset");
  }
  for (const a of p.assets) {
    for (const k of ["maxPerPayment", "dailyBudget"] as const) {
      if (parseAtomic(a[k]) === null) throw new Error(`policy asset ${a.symbol}: ${k} must be an atomic-unit integer string`);
    }
    for (const k of ["totalBudget", "approvalAbove"] as const) {
      if (a[k] !== undefined && parseAtomic(a[k]) === null) throw new Error(`policy asset ${a.symbol}: ${k} must be an atomic-unit integer string`);
    }
    if (!Number.isInteger(a.decimals) || a.decimals < 0 || a.decimals > 36) throw new Error(`policy asset ${a.symbol}: bad decimals`);
  }
  const num = (v: number | undefined, d: number, name: string, min = 0) => {
    const x = v ?? d;
    if (!Number.isFinite(x) || x < min) throw new Error(`policy.${name} must be a number >= ${min}`);
    return x;
  };
  const lower = (l?: string[]) => (l ? l.map((s) => s.toLowerCase()) : undefined);
  const out: ResolvedPolicy = {
    assets: p.assets.map((a) => ({ ...a, asset: a.asset.toLowerCase() })),
    schemes: p.schemes ?? ["exact"],
    requireHttps: p.requireHttps ?? true,
    allowInsecureLocalhost: p.allowInsecureLocalhost ?? false,
    requireResourceHostMatch: p.requireResourceHostMatch ?? true,
    maxTimeoutSeconds: num(p.maxTimeoutSeconds, 300, "maxTimeoutSeconds", 1),
    maxPaymentsPerMinute: num(p.maxPaymentsPerMinute, 30, "maxPaymentsPerMinute", 1),
    duplicateWindowSeconds: num(p.duplicateWindowSeconds, 3, "duplicateWindowSeconds", 0),
    approveNewPayees: p.approveNewPayees ?? false,
  } as ResolvedPolicy;
  const ah = lower(p.allowedHosts), bh = lower(p.blockedHosts), ap = lower(p.allowedPayTo), bp = lower(p.blockedPayTo);
  if (ah) out.allowedHosts = ah;
  if (bh) out.blockedHosts = bh;
  if (ap) out.allowedPayTo = ap;
  if (bp) out.blockedPayTo = bp;
  Object.freeze(out);
  return out;
}

/** "api.example.com" matches itself; "*.example.com" matches subdomains but not example.com itself. */
export function hostMatches(host: string, pattern: string): boolean {
  host = host.toLowerCase();
  if (pattern.startsWith("*.")) {
    const suffix = pattern.slice(1); // ".example.com"
    return host.length > suffix.length && host.endsWith(suffix);
  }
  return host === pattern;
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

const isLocalHost = (h: string) => h === "localhost" || h === "127.0.0.1" || h === "[::1]" || h === "::1";

export function recordCounts(r: SpendRecord, now: number): boolean {
  if (r.state === "settled") return true;
  if (r.state === "reserved" || r.state === "signed") return now < r.expiresAt;
  return false;
}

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
  if (!Number.isFinite(input.maxTimeoutSeconds) || input.maxTimeoutSeconds > policy.maxTimeoutSeconds) {
    return deny("TIMEOUT_TOO_LONG", `authorization validity ${input.maxTimeoutSeconds}s exceeds ${policy.maxTimeoutSeconds}s`);
  }
  const payTo = input.payTo.toLowerCase();
  if (policy.blockedPayTo?.includes(payTo)) return deny("PAYEE_BLOCKED", "recipient is blocked");
  if (policy.allowedPayTo && !policy.allowedPayTo.includes(payTo)) return deny("PAYEE_NOT_ALLOWED", "recipient is not on the allow-list");
  if (amount > (parseAtomic(rule.maxPerPayment) as bigint)) {
    return deny("OVER_PER_PAYMENT", `amount exceeds per-payment limit of ${formatAtomic(rule.maxPerPayment, rule.decimals)} ${rule.symbol}`);
  }
  return { action: "allow" };
}

export interface HistoryView {
  records: SpendRecord[];
  now: number;
}

/** Full decision: stateless checks, then URL/host rules, budgets, rate, duplicates, then approval need. */
export function evaluate(policy: ResolvedPolicy, input: PaymentInput, hist: HistoryView): Decision {
  const stateless = evaluateStateless(policy, input);
  if (stateless.action !== "allow") return stateless;
  const rule = findAssetRule(policy, input.network, input.asset) as AssetRule;
  const amount = BigInt(input.amount);
  const now = hist.now;

  // --- URL and host rules -------------------------------------------------
  const needsHost = !!(policy.allowedHosts || policy.blockedHosts || policy.requireResourceHostMatch);
  const claimed = parseHttpUrl(input.url);
  const requested = input.requestUrl ? parseHttpUrl(input.requestUrl) : null;
  if (needsHost && !requested) {
    return deny("REQUEST_CONTEXT_MISSING", "the requested URL is unknown; call the API through guard.wrapFetch()");
  }
  const subject = requested ?? claimed;
  if (!subject) return deny("INSECURE_URL", "payment resource URL is not a valid http(s) URL");
  if (policy.requireHttps && subject.protocol !== "https:") {
    const local = policy.allowInsecureLocalhost && isLocalHost(subject.hostname);
    if (!local) return deny("INSECURE_URL", "payments over plain http are not allowed");
  }
  const host = subject.hostname.toLowerCase();
  if (policy.blockedHosts?.some((p) => hostMatches(host, p))) return deny("HOST_BLOCKED", `host ${host} is blocked`);
  if (policy.allowedHosts && !policy.allowedHosts.some((p) => hostMatches(host, p))) {
    return deny("HOST_NOT_ALLOWED", `host ${host} is not on the allow-list`);
  }
  if (policy.requireResourceHostMatch && claimed && requested && claimed.hostname.toLowerCase() !== host) {
    return deny("RESOURCE_HOST_MISMATCH", `server asked for payment on behalf of ${claimed.hostname}, but ${host} was requested`);
  }

  // --- budgets --------------------------------------------------------------
  const sameAsset = hist.records.filter((r) => r.network === input.network && r.asset.toLowerCase() === rule.asset && recordCounts(r, now));
  const amt = (r: SpendRecord) => BigInt(r.amount);
  const daily = sameAsset.filter((r) => r.createdAt > now - DAY_MS).reduce((s, r) => s + amt(r), 0n);
  const dailyBudget = parseAtomic(rule.dailyBudget) as bigint;
  if (daily + amount > dailyBudget) {
    return deny("OVER_DAILY_BUDGET", `would exceed daily budget of ${formatAtomic(dailyBudget, rule.decimals)} ${rule.symbol} (spent or reserved: ${formatAtomic(daily, rule.decimals)})`);
  }
  if (rule.totalBudget !== undefined) {
    const total = sameAsset.reduce((s, r) => s + amt(r), 0n);
    if (total + amount > (parseAtomic(rule.totalBudget) as bigint)) {
      return deny("OVER_TOTAL_BUDGET", `would exceed total budget of ${formatAtomic(rule.totalBudget, rule.decimals)} ${rule.symbol}`);
    }
  }

  // --- velocity and duplicates ----------------------------------------------
  const lastMinute = hist.records.filter((r) => r.state !== "failed" && r.createdAt > now - 60_000).length;
  if (lastMinute >= policy.maxPaymentsPerMinute) {
    return deny("RATE_LIMIT", `more than ${policy.maxPaymentsPerMinute} payments in the last minute`);
  }
  if (policy.duplicateWindowSeconds > 0) {
    const w = policy.duplicateWindowSeconds * 1000;
    const dup = hist.records.some(
      (r) => r.state !== "failed" && r.createdAt > now - w && r.url === (requested?.href ?? input.url) && r.payTo.toLowerCase() === input.payTo.toLowerCase() && r.amount === input.amount && r.asset.toLowerCase() === rule.asset && r.network === input.network,
    );
    if (dup) return deny("DUPLICATE", `identical payment was made within ${policy.duplicateWindowSeconds}s; looks like a loop`);
  }

  // --- approval ---------------------------------------------------------------
  if (rule.approvalAbove !== undefined && amount > (parseAtomic(rule.approvalAbove) as bigint)) {
    return { action: "approve", reason: `amount above approval threshold of ${formatAtomic(rule.approvalAbove, rule.decimals)} ${rule.symbol}` };
  }
  if (policy.approveNewPayees) {
    const known = hist.records.some((r) => r.state === "settled" && r.payTo.toLowerCase() === input.payTo.toLowerCase());
    if (!known) return { action: "approve", reason: "first payment to this recipient" };
  }
  return { action: "allow" };
}

function deny(code: Extract<Decision, { action: "deny" }>["code"], message: string): Decision {
  return { action: "deny", code, message };
}
