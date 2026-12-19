export type SpendState = "reserved" | "signing" | "ambiguous" | "signed" | "settled" | "disputed" | "failed" | "expired";

export interface SpendRecord {
  id: string;
  /** Epoch milliseconds when the reservation was made. */
  createdAt: number;
  /** After this moment an unsettled authorization can no longer be used on-chain, so it stops counting. */
  expiresAt: number;
  state: SpendState;
  network: string;
  asset: string;
  /** Atomic units, as a decimal string. */
  amount: string;
  payTo: string;
  scheme: string;
  /** Host that was actually requested (not the one the server claims). */
  host: string;
  url: string;
  txHash?: string;
  /** EIP-3009 authorization nonce of the signature, once one exists. Lets a chain check find out whether it was spent. */
  nonce?: string;
  /** Address the authorization pays from (lower case), once a signature exists. */
  payer?: string;
  /** Epoch milliseconds after which the authorization can no longer be submitted to the chain (its `validBefore`). */
  validUntil?: number;
}

export interface AssetRule {
  /** CAIP-2 network id, e.g. "eip155:84532". */
  network: string;
  /** Token contract address (compared case-insensitively). */
  asset: string;
  symbol: string;
  decimals: number;
  /** Expected EIP-712 token domain (both fields required together when set). */
  domainName?: string;
  domainVersion?: string;
  /** Hard cap for one payment, atomic units. */
  maxPerPayment: string;
  /** Rolling 24h budget, atomic units. */
  dailyBudget: string;
  /** Optional lifetime budget for this process/store, atomic units. */
  totalBudget?: string;
  /** Payments above this amount need human approval. Omit to never ask. */
  approvalAbove?: string;
  /**
   * Say that one whole unit of this token is worth one US dollar (a stablecoin you trust to hold its peg). Needed for
   * `globalDailyBudgetUsd`; the guard cannot know prices, so it takes your word, and a de-pegged token breaks the sum.
   */
  usdPegged?: boolean;
}

export interface GuardPolicy {
  /** Anything not listed here is denied. */
  assets: AssetRule[];
  /** Allowed x402 schemes. Default ["exact"]. */
  schemes?: string[];
  /** If set, only these request hosts may be paid. "*.example.com" matches subdomains only. */
  allowedHosts?: string[];
  blockedHosts?: string[];
  /** If set, only these recipient addresses may be paid. */
  allowedPayTo?: string[];
  blockedPayTo?: string[];
  /** Require https (localhost and 127.0.0.1 are exempt only if allowInsecureLocalhost is true). Default true. */
  requireHttps?: boolean;
  allowInsecureLocalhost?: boolean;
  /** Deny when the host the server names in its 402 differs from the host that was requested. Default true. */
  requireResourceHostMatch?: boolean;
  /** Longest authorization validity the server may ask for. Default 300 seconds. */
  maxTimeoutSeconds?: number;
  /** Maximum payments in any 60 seconds across all hosts. Default 30. */
  maxPaymentsPerMinute?: number;
  /** Deny an identical payment (same url, payee, amount, asset) inside this window. Default 3 seconds, 0 disables. */
  duplicateWindowSeconds?: number;
  /** Ask a human the first time a recipient is paid. Default false. */
  approveNewPayees?: boolean;
  /**
   * One rolling 24h ceiling across ALL assets, in USD with 6 decimals (usdc("20") = 20 dollars). Each asset has its own
   * `dailyBudget`; without this ceiling an agent could spend every one of them in the same day. Every asset must then
   * be marked `usdPegged: true`. Amounts are rounded up when converted, so the sum can only err on the strict side.
   */
  globalDailyBudgetUsd?: string;
}

export type DenyCode =
  | "HALTED"
  | "SCHEME_NOT_ALLOWED"
  | "ASSET_NOT_ALLOWED"
  | "INVALID_AMOUNT"
  | "TIMEOUT_TOO_LONG"
  | "TIMEOUT_INVALID"
  | "REQUEST_CONTEXT_MISSING"
  | "INSECURE_URL"
  | "HOST_NOT_ALLOWED"
  | "HOST_BLOCKED"
  | "RESOURCE_HOST_MISMATCH"
  | "PAYEE_NOT_ALLOWED"
  | "PAYEE_BLOCKED"
  | "OVER_PER_PAYMENT"
  | "OVER_DAILY_BUDGET"
  | "OVER_TOTAL_BUDGET"
  | "OVER_GLOBAL_BUDGET"
  | "RATE_LIMIT"
  | "DUPLICATE"
  | "NEEDS_APPROVAL_NO_APPROVER"
  | "APPROVAL_DENIED"
  | "APPROVAL_TIMEOUT";

export type Decision = { action: "allow" } | { action: "deny"; code: DenyCode; message: string } | { action: "approve"; reason: string };

export interface PaymentInput {
  url: string;
  /** Host that was really requested, or undefined if the caller did not use guard.fetch. */
  requestHost?: string;
  requestUrl?: string;
  network: string;
  asset: string;
  amount: string;
  payTo: string;
  scheme: string;
  maxTimeoutSeconds: number;
}

export interface ApprovalRequest {
  id: string;
  reason: string;
  url: string;
  host: string;
  payTo: string;
  network: string;
  asset: string;
  symbol: string;
  amount: string;
  /** Human-readable amount, e.g. "0.50 USDC". */
  display: string;
}

export interface AuditEntry {
  seq: number;
  ts: string;
  event: string;
  data: Record<string, unknown>;
  prevHash: string;
  hash: string;
}
