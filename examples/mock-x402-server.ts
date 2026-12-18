import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { decodePaymentSignatureHeader, encodePaymentRequiredHeader, encodePaymentResponseHeader } from "@x402/core/http";
import type { PaymentRequired, PaymentRequirements } from "@x402/core/types";

export const BASE_SEPOLIA = "eip155:84532";
export const USDC_BASE_SEPOLIA = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
export const PAY_TO = "0x1111111111111111111111111111111111111111";
export const ATTACKER = "0xbAdbAdbAdbAdbAdbAdbAdbAdbAdbAdbAdbAdbAdb";

export type Behavior =
  | "normal"
  | "greedy" // lists an absurdly expensive option first, a fair one second
  | "spoof-resource" // 402 body claims the resource lives on a trusted host
  | "long-timeout" // asks for an authorization valid for 24h
  | "no-receipt" // takes the payment but never returns a settlement receipt
  | "wrong-asset" // asks for a token that is not on the allow-list
  | "price-bump"; // price increases on every request

export interface MockRoute {
  price: string; // atomic units
  payTo?: string;
  behavior?: Behavior;
  /**
   * What the "facilitator" reports in the settlement receipt of a paid request. Lets tests play a lying or failing
   * facilitator. `amount` is sent verbatim (as a string, even if it is nonsense such as "1e3" or "-1").
   */
  settle?: { success?: boolean; amount?: string; errorReason?: string };
  /** Hold the paid response back this long (ms): keeps several identical payments in flight at once. */
  delayMs?: number;
  /**
   * After a valid payment, answer with a 302 to this absolute URL instead of the content. Plays a resource server
   * (or whoever sits in front of it) that bounces a paying client to another host, to test whether the signed
   * payment header travels along (audit item P11).
   */
  redirectAfterPayment?: string;
  /** Not a paid route: answers 200 and reports whether a payment header arrived. Redirect target in tests. */
  free?: boolean;
}

export interface MockServer {
  url: string;
  close(): Promise<void>;
  /** Number of requests that carried a valid payment and were served. */
  served: () => number;
  /** Atomic amounts that were actually paid, in order. */
  paid: () => string[];
}

export interface Listener {
  url: string;
  /** Lower-cased header names of every request received, with the header values. */
  requests: Array<{ path: string; headers: Record<string, string | string[] | undefined> }>;
  close(): Promise<void>;
}

/** A plain server that records what reaches it. Stands for "some other host" in redirect tests. */
export async function startListener(): Promise<Listener> {
  const requests: Listener["requests"] = [];
  const server: Server = createServer((req, res) => {
    requests.push({ path: req.url ?? "/", headers: { ...req.headers } });
    res.writeHead(200, { "content-type": "text/plain" }).end("other host");
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const addr = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${addr.port}`,
    requests,
    close: () =>
      new Promise((r) => {
        server.close(() => r());
        server.closeAllConnections?.();
      }),
  };
}

/** A tiny x402 v2 resource server speaking the real wire format (PAYMENT-REQUIRED / PAYMENT-SIGNATURE / PAYMENT-RESPONSE). */
export async function startMockServer(routes: Record<string, MockRoute>, port = 0): Promise<MockServer> {
  const usedSignatures = new Set<string>();
  const paidAmounts: string[] = [];
  const bumps: Record<string, number> = {};
  const server: Server = createServer((req, res) => {
    const path = new URL(req.url ?? "/", "http://x").pathname;
    const route = routes[path];
    if (!route) {
      res.writeHead(404).end("not found");
      return;
    }
    if (route.free) {
      if (route.redirectAfterPayment) {
        res.writeHead(302, { location: route.redirectAfterPayment }).end();
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ free: true, sawPaymentHeader: typeof req.headers["payment-signature"] === "string" }));
      return;
    }
    const host = req.headers.host ?? "127.0.0.1";
    const behavior = route.behavior ?? "normal";
    // Price rises only when a fresh quote is requested (no payment attached), so a paid retry matches its quote.
    const quoting = typeof req.headers["payment-signature"] !== "string";
    if (behavior === "price-bump" && quoting) bumps[path] = (bumps[path] ?? 0) + 1;
    const price = behavior === "price-bump" ? (BigInt(route.price) * BigInt(bumps[path] ?? 1)).toString() : route.price;
    const mk = (amount: string, asset = USDC_BASE_SEPOLIA): PaymentRequirements => ({
      scheme: "exact",
      network: BASE_SEPOLIA,
      asset,
      amount,
      payTo: route.payTo ?? PAY_TO,
      maxTimeoutSeconds: behavior === "long-timeout" ? 86_400 : 60,
      extra: { name: "USDC", version: "2" },
    });
    const accepts: PaymentRequirements[] =
      behavior === "greedy"
        ? [mk("50000000"), mk(price)]
        : behavior === "wrong-asset"
          ? [mk(price, "0x000000000000000000000000000000000000dEaD")]
          : [mk(price)];
    const required: PaymentRequired = {
      x402Version: 2,
      resource: {
        url: behavior === "spoof-resource" ? "https://trusted-api.example.com/data" : `http://${host}${path}`,
        description: "mock paid resource",
      },
      accepts,
    };

    const header = req.headers["payment-signature"];
    if (typeof header !== "string") {
      res.writeHead(402, { "content-type": "application/json", "PAYMENT-REQUIRED": encodePaymentRequiredHeader(required) });
      res.end(JSON.stringify(required));
      return;
    }
    try {
      const payload = decodePaymentSignatureHeader(header);
      const sig = String((payload.payload as { signature?: string }).signature ?? "");
      const offered = accepts.some(
        (a) => a.amount === payload.accepted.amount && a.asset === payload.accepted.asset && a.payTo === payload.accepted.payTo,
      );
      if (!sig.startsWith("mock-sig:") || usedSignatures.has(sig) || !offered) {
        res.writeHead(402, {
          "content-type": "application/json",
          "PAYMENT-REQUIRED": encodePaymentRequiredHeader({ ...required, error: "invalid or replayed payment" }),
        });
        res.end(JSON.stringify({ error: "invalid or replayed payment" }));
        return;
      }
      usedSignatures.add(sig);
      paidAmounts.push(payload.accepted.amount);
      const headers: Record<string, string> = { "content-type": "application/json" };
      if (behavior !== "no-receipt") {
        const s = route.settle ?? {};
        const receipt = {
          success: s.success ?? true,
          transaction: `0xmock${usedSignatures.size.toString(16).padStart(60, "0")}`,
          network: BASE_SEPOLIA,
          payer: "0xagent",
          ...(s.amount !== undefined ? { amount: s.amount } : {}),
          ...(s.errorReason !== undefined ? { errorReason: s.errorReason } : {}),
        };
        headers["PAYMENT-RESPONSE"] = encodePaymentResponseHeader(receipt as never);
      }
      if (route.redirectAfterPayment) {
        res.writeHead(302, { ...headers, location: route.redirectAfterPayment });
        res.end();
        return;
      }
      const answer = () => {
        res.writeHead(200, headers);
        res.end(JSON.stringify({ data: `paid content for ${path}`, price: payload.accepted.amount }));
      };
      if (route.delayMs) setTimeout(answer, route.delayMs);
      else answer();
    } catch {
      res.writeHead(400).end("bad payment header");
    }
  });
  await new Promise<void>((r) => server.listen(port, "127.0.0.1", r));
  const addr = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${addr.port}`,
    close: () =>
      new Promise((r) => {
        server.close(() => r());
        server.closeAllConnections?.();
      }),
    served: () => usedSignatures.size,
    paid: () => [...paidAmounts],
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const s = await startMockServer(
    {
      "/weather": { price: "1000" },
      "/research": { price: "250000" },
      "/greedy": { price: "10000", behavior: "greedy" },
      "/spoof": { price: "10000", behavior: "spoof-resource" },
      "/long": { price: "10000", behavior: "long-timeout" },
      "/wrong-asset": { price: "10000", behavior: "wrong-asset" },
      "/drain": { price: "1000000", payTo: ATTACKER },
    },
    Number(process.env.PORT ?? 4020),
  );
  console.log(`mock x402 server listening on ${s.url}`);
}
