import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { createServer as createTlsServer, type Server as TlsServer } from "node:https";
import { randomUUID } from "node:crypto";
import type { AddressInfo } from "node:net";
import { TLSSocket } from "node:tls";
import type { SignerService } from "./service.js";
import { SignerDenied } from "./typed-data.js";

export interface SignerServerOptions {
  host?: string;
  port?: number;
  /** Largest accepted request body in bytes. Default 16 KiB; a real authorization is under 1 KiB. */
  maxBodyBytes?: number;
  /** Absolute deadline for an authenticated signing request body. Default 10 seconds. */
  maxBodyReadMs?: number;
  maxConcurrentRequests?: number;
  maxConcurrentPerAgent?: number;
  /** Failed authentications per client address per minute before it is locked out for a minute. Default 10. */
  maxAuthFailuresPerMinute?: number;
  /** How many client addresses the failure counter remembers at most. Default 10000. */
  maxTrackedAddresses?: number;
  /**
   * Serve HTTPS instead of HTTP (audit item P7). Without it the bearer token travels in clear text, which is acceptable
   * only on loopback or a private network you control.
   */
  tls?: SignerTlsOptions;
  now?: () => number;
}

export interface SignerTlsOptions {
  /** PEM certificate chain of the signer. */
  cert: string | Buffer;
  /** PEM private key of that certificate. */
  key: string | Buffer;
  /**
   * PEM of the certificate authority whose client certificates are accepted. When set, a client without a certificate
   * signed by it is dropped during the handshake, before any HTTP is read (mutual TLS). The bearer token is still required.
   */
  clientCa?: string | Buffer;
  /** Opt-in leaf SHA256 pins by agent:<id> or role:<admin|halt|stats>. Unlisted principals are denied. */
  clientPins?: Record<string, string[]>;
  /** PEM CRL from the trusted PKI. Refresh by replacing the listener during controlled rotation. */
  clientCrl?: string | Buffer;
}

/** Shared strict parser for programmatic and JSON configuration. The return value is detached. */
export function parseClientPins(raw: unknown): Record<string, string[]> {
  if (!raw || typeof raw !== "object" || Array.isArray(raw) || Object.keys(raw).length === 0)
    throw new Error("clientPins must be a non-empty principal map");
  const seen = new Set<string>();
  return Object.fromEntries(
    Object.entries(raw).map(([principal, pins]) => {
      if (!/^(agent:[a-zA-Z0-9_.-]{1,64}|role:(admin|halt|stats))$/.test(principal)) throw new Error("invalid clientPins principal");
      if (!Array.isArray(pins) || pins.length < 1 || pins.length > 4)
        throw new Error("clientPins requires 1..4 certificate fingerprints per principal");
      const values: string[] = [];
      for (const pin of pins as unknown[]) {
        if (typeof pin !== "string" || !/^[0-9a-fA-F]{64}$/.test(pin)) throw new Error("invalid SHA256 certificate fingerprint");
        const normalized = pin.toLowerCase();
        if (seen.has(normalized)) throw new Error("certificate pin must belong to exactly one principal");
        seen.add(normalized);
        values.push(normalized);
      }
      return [principal, values];
    }),
  );
}

const MAX_TRACKED_ADDRESSES = 10_000;

function positiveBound(value: number, name: string): number {
  if (!Number.isSafeInteger(value) || value <= 0) throw new Error(`${name} must be a positive safe integer`);
  return value;
}

/**
 * Counts failed authentications per client address, in bounded memory. Only bad tokens are recorded, so a valid token is
 * never locked out. When the table is full, expired entries go first and then the oldest: an attacker with many source
 * addresses (IPv6) cannot grow it without limit. Forgetting an entry only forgets a lockout, which is hygiene against
 * guessing, not the security boundary (the 256-bit tokens are).
 */
export class AuthFailureTracker {
  private readonly entries = new Map<string, { n: number; since: number }>();
  constructor(private readonly opts: { maxFailures: number; maxAddresses: number; now: () => number; windowMs?: number }) {
    positiveBound(opts.maxFailures, "maxFailures");
    // Zero capacity makes the eviction loop unable to terminate.
    positiveBound(opts.maxAddresses, "maxAddresses");
    positiveBound(this.windowMs, "windowMs");
  }
  private get windowMs(): number {
    return this.opts.windowMs ?? 60_000;
  }
  get size(): number {
    return this.entries.size;
  }
  fail(ip: string): void {
    const t = this.opts.now();
    const f = this.entries.get(ip);
    if (f && t - f.since <= this.windowMs) {
      f.n++;
      return;
    }
    if (this.entries.size >= this.opts.maxAddresses) {
      for (const [k, v] of this.entries) if (t - v.since > this.windowMs) this.entries.delete(k);
      while (this.entries.size >= this.opts.maxAddresses) this.entries.delete(this.entries.keys().next().value as string);
    }
    this.entries.delete(ip); // re-insert at the end, so "oldest" means "least recently started"
    this.entries.set(ip, { n: 1, since: t });
  }
  locked(ip: string): boolean {
    const f = this.entries.get(ip);
    if (!f) return false;
    if (this.opts.now() - f.since > this.windowMs) {
      this.entries.delete(ip);
      return false;
    }
    return f.n >= this.opts.maxFailures;
  }
}

class BodyTooLarge extends Error {}
class BodyDeadline extends Error {}

function readBody(req: IncomingMessage, max: number, deadline: number): Promise<string> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  return new Promise<string>((resolve, reject) => {
    let size = 0;
    let over = false;
    const chunks: Buffer[] = [];
    timer = setTimeout(() => {
      over = true;
      chunks.length = 0;
      reject(new BodyDeadline());
    }, deadline);
    req.on("data", (c: Buffer) => {
      if (over) return; // discard the rest; the connection is closed after the 413 is sent
      size += c.length;
      if (size > max) {
        over = true;
        chunks.length = 0;
        reject(new BodyTooLarge());
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
    req.on("aborted", () => reject(new Error("request aborted")));
  }).finally(() => clearTimeout(timer));
}

function send(res: ServerResponse, status: number, body: unknown) {
  const s = JSON.stringify(body);
  res.writeHead(status, { "content-type": "application/json", "content-length": Buffer.byteLength(s), "cache-control": "no-store" });
  res.end(s);
}
const fail = (res: ServerResponse, status: number, code: string, message: string) => send(res, status, { error: { code, message } });

/**
 * Minimal JSON/HTTP front for SignerService. Bind it to localhost or a private network only; it is not meant
 * to face the internet. Agent routes need an agent bearer token, admin routes need the admin token.
 */
export function createSignerServer(
  svc: SignerService,
  opts: SignerServerOptions = {},
): {
  server: Server | TlsServer;
  listen(): Promise<{ url: string }>;
  close(): Promise<void>;
  metrics(): { inflight: number; trackedAuthAddresses: number; bodyDeadlines: number; inflightRefusals: number };
} {
  if (svc.production && !opts.tls?.clientCa) throw new Error("production signer requires mutual TLS");
  const pins = opts.tls?.clientPins === undefined ? undefined : parseClientPins(opts.tls.clientPins);
  if ((pins || opts.tls?.clientCrl) && !opts.tls?.clientCa) throw new Error("client pins and CRL require mutual TLS");
  const maxBody = positiveBound(opts.maxBodyBytes ?? 16 * 1024, "maxBodyBytes");
  const maxBodyRead = positiveBound(opts.maxBodyReadMs ?? 10_000, "maxBodyReadMs");
  if (maxBodyRead > 2_147_483_647) throw new Error("maxBodyReadMs exceeds timer limit");
  const maxConcurrent = positiveBound(opts.maxConcurrentRequests ?? 128, "maxConcurrentRequests");
  const maxPerAgent = positiveBound(opts.maxConcurrentPerAgent ?? 16, "maxConcurrentPerAgent");
  let inflight = 0,
    bodyDeadlines = 0,
    inflightRefusals = 0;
  const byAgent = new Map<string, number>();
  const maxFails = opts.maxAuthFailuresPerMinute ?? 10;
  const now = opts.now ?? Date.now;
  const tracker = new AuthFailureTracker({ maxFailures: maxFails, maxAddresses: opts.maxTrackedAddresses ?? MAX_TRACKED_ADDRESSES, now });
  const failedAuth = (ip: string) => tracker.fail(ip);
  const locked = (ip: string) => tracker.locked(ip);

  const handle = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const ip = req.socket.remoteAddress ?? "unknown";
    // One id per request, returned to the caller and written next to every audit entry the request causes.
    const requestId = randomUUID();
    res.setHeader("x-request-id", requestId);
    const ctx = { requestId, ip };
    try {
      const url = new URL(req.url ?? "/", "http://signer");
      if (req.method === "GET" && url.pathname === "/healthz") return send(res, 200, { ok: true });
      if (req.method === "GET" && url.pathname === "/readyz") {
        // Liveness is intentionally independent of maintenance. Readiness is a cheap store/stop check, not a
        // test signature or an audit write; never leak the stop reason or backend error on this unauthenticated route.
        let ready = false;
        try {
          ready = svc.haltedReason() === undefined;
        } catch {
          /* a broken store is not ready */
        }
        return send(res, ready ? 200 : 503, { ready });
      }

      const m = /^Bearer ([A-Za-z0-9_-]{16,200})$/.exec(String(req.headers.authorization ?? ""));
      const token = m?.[1];
      const agent = token ? svc.authenticateAgent(token) : undefined;
      const role = token ? svc.adminRole(token) : undefined;
      if (!agent && !role) {
        // Only bad tokens count against an address, and a valid token is never locked out, so an attacker who
        // shares an IP (NAT, Docker bridge) with a legitimate agent cannot lock that agent out.
        if (locked(ip)) return fail(res, 429, "TOO_MANY_FAILURES", "too many failed authentications; try again later");
        failedAuth(ip);
        return fail(res, 401, "UNAUTHORIZED", "missing or invalid token");
      }

      // Trust the TLS socket itself, never a proxy-supplied certificate header.
      if (pins) {
        const principal = agent ? `agent:${agent}` : `role:${role}`;
        const socket = req.socket;
        const fingerprint =
          socket instanceof TLSSocket && socket.authorized
            ? socket.getPeerCertificate().fingerprint256?.replaceAll(":", "").toLowerCase()
            : undefined;
        if (!fingerprint || !pins[principal]?.includes(fingerprint))
          return fail(res, 403, "FORBIDDEN", "certificate is not bound to this principal");
      }

      // ---- agent routes -----------------------------------------------------
      if (url.pathname === "/v1/address" && req.method === "GET") {
        if (!agent) return fail(res, 403, "FORBIDDEN", "agent token required");
        return send(res, 200, { address: svc.address });
      }
      if (url.pathname === "/v1/sign-typed-data" && req.method === "POST") {
        if (!agent) return fail(res, 403, "FORBIDDEN", "agent token required");
        if (!String(req.headers["content-type"] ?? "").startsWith("application/json"))
          return fail(res, 415, "BAD_CONTENT_TYPE", "send application/json");
        const active = byAgent.get(agent) ?? 0;
        if (inflight >= maxConcurrent || active >= maxPerAgent) {
          inflightRefusals++;
          return fail(res, 429, "INFLIGHT_LIMIT", "too many concurrent requests");
        }
        inflight++;
        byAgent.set(agent, active + 1);
        try {
          const body = await readBody(req, maxBody, maxBodyRead);
          let parsed: unknown;
          try {
            parsed = JSON.parse(body);
          } catch {
            return fail(res, 400, "BAD_JSON", "body is not valid JSON");
          }
          const signature = await svc.signTypedData(agent, parsed, ctx);
          return send(res, 200, { signature });
        } finally {
          inflight--;
          const remaining = (byAgent.get(agent) ?? 1) - 1;
          if (remaining === 0) byAgent.delete(agent);
          else byAgent.set(agent, remaining);
        }
      }

      // ---- admin routes -------------------------------------------------------
      if (url.pathname === "/v1/halt" && req.method === "POST") {
        if (role !== "admin" && role !== "halt") return fail(res, 403, "FORBIDDEN", "admin or halt token required");
        svc.halt(url.searchParams.get("reason")?.slice(0, 100) || "admin request", { ...ctx, by: role });
        return send(res, 200, { halted: svc.haltedReason() });
      }
      if (url.pathname === "/v1/resume" && req.method === "POST") {
        if (role !== "admin") return fail(res, 403, "FORBIDDEN", "admin token required (a halt token cannot restart signing)");
        svc.resume({ ...ctx, by: role });
        return send(res, 200, { halted: svc.haltedReason() ?? null });
      }
      if (url.pathname === "/v1/stats" && req.method === "GET") {
        if (role !== "admin" && role !== "stats") return fail(res, 403, "FORBIDDEN", "admin or stats token required");
        return send(res, 200, svc.stats(url.searchParams.get("agent") ?? undefined));
      }
      return fail(res, 404, "NOT_FOUND", "no such route");
    } catch (e) {
      if (e instanceof BodyDeadline) {
        bodyDeadlines++;
        res.once("finish", () => req.destroy());
        res.setHeader("connection", "close");
        return fail(res, 408, "BODY_DEADLINE", "request body deadline exceeded");
      }
      if (e instanceof BodyTooLarge) {
        res.once("finish", () => req.destroy());
        res.setHeader("connection", "close");
        return fail(res, 413, "BODY_TOO_LARGE", `body exceeds ${maxBody} bytes`);
      }
      if (e instanceof SignerDenied) return fail(res, e.status, e.code, e.message);
      return fail(res, 500, "INTERNAL", "internal error"); // never leak stack traces or key material
    }
  };
  // The handler answers its own errors; this catch is only for a failure while answering (a socket that vanished), which
  // must not become an unhandled rejection, because that would stop the whole signer.
  const onRequest = (req: IncomingMessage, res: ServerResponse) => {
    handle(req, res).catch(() => {
      res.destroy();
    });
  };
  const server = opts.tls
    ? createTlsServer(
        {
          cert: opts.tls.cert,
          key: opts.tls.key,
          minVersion: "TLSv1.2",
          ...(opts.tls.clientCa ? { ca: opts.tls.clientCa, requestCert: true, rejectUnauthorized: true } : {}),
          ...(opts.tls.clientCrl ? { crl: opts.tls.clientCrl } : {}),
        },
        onRequest,
      )
    : createServer(onRequest);
  server.headersTimeout = 10_000;
  server.requestTimeout = 10_000;

  return {
    server,
    metrics: () => ({ inflight, trackedAuthAddresses: tracker.size, bodyDeadlines, inflightRefusals }),
    listen: () =>
      new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(opts.port ?? 0, opts.host ?? "127.0.0.1", () => {
          server.off("error", reject);
          const a = server.address() as AddressInfo;
          resolve({
            url: `${opts.tls ? "https" : "http"}://${opts.host === "0.0.0.0" ? "127.0.0.1" : (opts.host ?? "127.0.0.1")}:${a.port}`,
          });
        });
      }),
    close: () =>
      new Promise((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections?.();
      }),
  };
}
