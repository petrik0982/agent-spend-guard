import { request as httpsRequest } from "node:https";

/**
 * A small fetch for HTTPS with a private CA or a client certificate. The built-in fetch cannot take those without an extra
 * dependency, and the signer protocol needs only: method, headers, a string body, a timeout signal, status and text.
 */
function tlsFetch(tls: NonNullable<RemoteSignerOptions["tls"]>): typeof globalThis.fetch {
  return ((input: string | URL, init: RequestInit = {}) =>
    new Promise<Response>((resolve, reject) => {
      const req = httpsRequest(
        input,
        {
          method: init.method ?? "GET",
          headers: init.headers as Record<string, string>,
          ...(tls.ca ? { ca: tls.ca } : {}),
          ...(tls.cert ? { cert: tls.cert } : {}),
          ...(tls.key ? { key: tls.key } : {}),
          minVersion: "TLSv1.2",
          rejectUnauthorized: true,
          ...(init.signal ? { signal: init.signal } : {}),
        },
        (res) => {
          const chunks: Buffer[] = [];
          res.on("data", (c: Buffer) => chunks.push(c));
          res.on("error", reject);
          res.on("end", () => resolve(new Response(Buffer.concat(chunks), { status: res.statusCode ?? 502 })));
        },
      );
      req.on("error", reject);
      req.end(typeof init.body === "string" ? init.body : undefined);
    })) as typeof globalThis.fetch;
}

/** What @x402/evm's ExactEvmScheme needs from a signer. Structurally identical to its ClientEvmSigner. */
export interface RemoteEvmSigner {
  readonly address: `0x${string}`;
  signTypedData(message: {
    domain: Record<string, unknown>;
    types: Record<string, unknown>;
    primaryType: string;
    message: Record<string, unknown>;
  }): Promise<`0x${string}`>;
}

export interface RemoteSignerOptions {
  /** e.g. http://signer:4030 */
  url: string;
  /** The agent's bearer token (the signer stores only its hash). */
  token: string;
  timeoutMs?: number;
  fetch?: typeof globalThis.fetch;
  /**
   * HTTPS settings for talking to a signer served with TLS (audit item P7). `ca` is the certificate authority that
   * issued the signer's certificate (needed for a private CA or a self-signed certificate); `cert` and `key` are this
   * agent's client certificate for mutual TLS. Verification is never switched off. Ignored when `fetch` is given.
   */
  tls?: { ca?: string | Buffer; cert?: string | Buffer; key?: string | Buffer };
}

export class RemoteSignerError extends Error {
  constructor(
    public readonly code: string,
    message: string,
    public readonly status: number,
  ) {
    super(`signer refused [${code}]: ${message}`);
    this.name = "RemoteSignerError";
  }
}

/**
 * A signer that never holds the key. Hand it to ExactEvmScheme:
 *   const signer = await createRemoteSigner({ url, token });
 *   client.register("eip155:84532", new ExactEvmScheme(signer));
 */
export async function createRemoteSigner(opts: RemoteSignerOptions): Promise<RemoteEvmSigner> {
  const f = opts.fetch ?? (opts.tls ? tlsFetch(opts.tls) : globalThis.fetch);
  const base = opts.url.replace(/\/+$/, "");
  const call = async (path: string, init: RequestInit): Promise<unknown> => {
    const res = await f(`${base}${path}`, {
      ...init,
      headers: { ...(init.headers as Record<string, string>), authorization: `Bearer ${opts.token}` },
      signal: AbortSignal.timeout(opts.timeoutMs ?? 5000),
    });
    const text = await res.text();
    let body: { error?: { code?: string; message?: string } } & Record<string, unknown> = {};
    try {
      body = JSON.parse(text) as typeof body;
    } catch {
      /* non-JSON error page */
    }
    if (!res.ok) throw new RemoteSignerError(body.error?.code ?? "HTTP_" + res.status, body.error?.message ?? "request failed", res.status);
    return body;
  };
  const { address } = (await call("/v1/address", { method: "GET" })) as { address: `0x${string}` };
  if (!/^0x[0-9a-fA-F]{40}$/.test(address)) throw new Error("signer returned a malformed address");
  return {
    address,
    async signTypedData(message) {
      // uint256 fields travel as decimal strings; JSON has no bigint.
      const body = JSON.stringify(message, (_k: string, v: unknown): unknown => (typeof v === "bigint" ? v.toString() : v));
      const out = (await call("/v1/sign-typed-data", { method: "POST", headers: { "content-type": "application/json" }, body })) as {
        signature: `0x${string}`;
      };
      if (!/^0x[0-9a-fA-F]{130}$/.test(out.signature)) throw new Error("signer returned a malformed signature");
      return out.signature;
    },
  };
}
