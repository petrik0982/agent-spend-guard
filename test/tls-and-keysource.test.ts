/**
 * P7 (TLS between agent and signer) and P8 (what a plaintext key may serve), audit items P7 and P8.
 *
 * Hypotheses
 *  1. With `tls` the signer speaks HTTPS and the agent's remote signer verifies its certificate against the CA it was
 *     given; a client that does not trust that CA refuses to talk, so a man in the middle cannot present his own certificate.
 *  2. With `clientCa` the signer drops, during the handshake, any client without a certificate from that CA. The bearer
 *     token is still checked after it: the certificate is a second lock, not a replacement.
 *  3. Plain HTTP keeps working when `tls` is absent (nothing changes for existing users).
 *  4. A key that sits in a file or the environment ("plaintext") is refused for any network that is not a known test
 *     network, including a network the code has never heard of, unless the operator acknowledges it by name, and then the
 *     choice is written to the audit log.
 *  5. An "external" account (a KMS/HSM adapter: it only reports an address and signs) is accepted for any network, and the
 *     signer asks nothing more of it than `address` and `signTypedData`.
 *  6. The config file accepts the TLS block and the acknowledgement and rejects misspellings and wrong types.
 *
 * The certificates in test/fixtures/tls are throw-away fixtures whose private keys are public on purpose.
 */
import { transferAuthorizationFields } from "./support/typed-data.js";
import { afterEach, describe, expect, it } from "vitest";
import { randomBytes, X509Certificate } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { createRemoteSigner, usdc } from "../src/index.js";
import {
  assertKeyMayServe,
  createSignerServer,
  isMainnetLike,
  sha256Hex,
  SignerService,
  type SignerAccount,
  type SignerTlsOptions,
} from "../src/signer/index.js";
import { parseSignerConfig } from "../src/signer/config.js";
import { BASE_SEPOLIA, USDC_BASE_SEPOLIA, PAY_TO } from "../examples/mock-x402-server.js";

const fx = (n: string) => readFileSync(new URL(`./fixtures/tls/${n}`, import.meta.url));
const account = privateKeyToAccount(generatePrivateKey());
const TOKEN = "agent-token-" + "x".repeat(24);
const ADMIN = "admin-token-" + "x".repeat(24);
const closers: Array<() => Promise<void>> = [];
const dirs: string[] = [];
const children: ChildProcess[] = [];
afterEach(async () => {
  await Promise.all(closers.splice(0).map((c) => c()));
  children.splice(0).forEach((c) => c.kill("SIGTERM"));
  dirs.splice(0).forEach((d) => rmSync(d, { recursive: true, force: true }));
});

const asset = (network: string) => ({
  network,
  asset: USDC_BASE_SEPOLIA,
  symbol: "USDC",
  decimals: 6,
  maxPerPayment: usdc("1"),
  dailyBudget: usdc("5"),
});
const agentFor = (network: string) => ({ tokenSha256: sha256Hex(TOKEN), policy: { assets: [asset(network)], allowedPayTo: [PAY_TO] } });
const service = (over: Partial<ConstructorParameters<typeof SignerService>[0]> = {}, network = BASE_SEPOLIA) =>
  new SignerService({ account, agents: { a: agentFor(network) }, adminTokenSha256: sha256Hex(ADMIN), ...over });

async function serve(tls?: SignerTlsOptions) {
  const srv = createSignerServer(service(), tls ? { tls } : {});
  const { url } = await srv.listen();
  closers.push(() => srv.close());
  return url;
}
const serverTls = () => ({ cert: fx("server.pem"), key: fx("server.key.pem") });

const nowSec = () => Math.floor(Date.now() / 1000);
const typed = () => ({
  domain: { name: "USDC", version: "2", chainId: 84532, verifyingContract: USDC_BASE_SEPOLIA },
  types: {
    TransferWithAuthorization: transferAuthorizationFields(),
  },
  primaryType: "TransferWithAuthorization",
  message: {
    from: account.address,
    to: PAY_TO,
    value: usdc("0.10"),
    validAfter: BigInt(nowSec() - 600),
    validBefore: BigInt(nowSec() + 60),
    nonce: ("0x" + randomBytes(32).toString("hex")) as `0x${string}`,
  },
});

describe("TLS", () => {
  it("serves https and a remote signer that trusts the CA signs through it", async () => {
    const url = await serve(serverTls());
    expect(url.startsWith("https://")).toBe(true);
    const signer = await createRemoteSigner({ url, token: TOKEN, tls: { ca: fx("ca.pem") } });
    expect(signer.address).toBe(account.address);
    const sig = await signer.signTypedData(typed());
    expect(sig).toMatch(/^0x[0-9a-f]{130}$/);
  });

  it("a client that does not trust the CA refuses the connection (no silent downgrade)", async () => {
    const url = await serve(serverTls());
    await expect(createRemoteSigner({ url, token: TOKEN })).rejects.toThrow(); // system roots do not know the test CA
    await expect(createRemoteSigner({ url, token: TOKEN, tls: { ca: fx("other-ca.pem") } })).rejects.toThrow(); // a different CA
  });

  it("a plain-http client cannot talk to the https port, and an https client cannot talk to a plain port", async () => {
    const url = await serve(serverTls());
    await expect(createRemoteSigner({ url: url.replace("https:", "http:"), token: TOKEN })).rejects.toThrow();
    const plain = await serve();
    expect(plain.startsWith("http://")).toBe(true);
    await expect(createRemoteSigner({ url: plain.replace("http:", "https:"), token: TOKEN, tls: { ca: fx("ca.pem") } })).rejects.toThrow();
  });

  it("without tls nothing changes: plain http works as before", async () => {
    const url = await serve();
    const signer = await createRemoteSigner({ url, token: TOKEN });
    expect((await signer.signTypedData(typed())).length).toBe(132);
  });

  it("the bearer token is still required over TLS", async () => {
    const url = await serve(serverTls());
    await expect(createRemoteSigner({ url, token: "wrong-token-" + "y".repeat(24), tls: { ca: fx("ca.pem") } })).rejects.toThrow(
      /UNAUTHORIZED/,
    );
  });

  it("refuses protocol versions below TLS 1.2 on the server", async () => {
    const url = await serve(serverTls());
    const { request } = await import("node:https");
    const err = await new Promise<Error | undefined>((resolve) => {
      const r = request(url + "/healthz", { ca: fx("ca.pem"), maxVersion: "TLSv1.1", minVersion: "TLSv1" }, () => resolve(undefined));
      r.on("error", (e) => resolve(e));
      r.end();
    });
    expect(err).toBeDefined();
  });
});

describe("mutual TLS", () => {
  const mtls = () => ({ ...serverTls(), clientCa: fx("ca.pem") });
  it("a client with a certificate from the trusted CA gets through", async () => {
    const url = await serve(mtls());
    const signer = await createRemoteSigner({
      url,
      token: TOKEN,
      tls: { ca: fx("ca.pem"), cert: fx("client.pem"), key: fx("client.key.pem") },
    });
    expect((await signer.signTypedData(typed())).length).toBe(132);
  });
  it("binds a trusted leaf to the bearer principal, supports overlap, and denies removed pins", async () => {
    const current = new X509Certificate(fx("client.pem")).fingerprint256.replaceAll(":", "");
    const replacement = new X509Certificate(fx("client-next.pem")).fingerprint256.replaceAll(":", "");
    const pins = { "agent:a": [current, replacement], "role:admin": ["e".repeat(64)] };
    const url = await serve({ ...mtls(), clientPins: pins });
    const tls = { ca: fx("ca.pem"), cert: fx("client.pem"), key: fx("client.key.pem") };
    pins["agent:a"] = [replacement]; // running listener has immutable identity snapshot
    expect((await createRemoteSigner({ url, token: TOKEN, tls })).address).toBe(account.address);
    const { request } = await import("node:https");
    const status = await new Promise<number | undefined>((resolve, reject) => {
      const r = request(url + "/v1/stats", { ...tls, headers: { authorization: "Bearer " + ADMIN } }, (res) => {
        res.resume();
        resolve(res.statusCode);
      });
      r.on("error", reject);
      r.end();
    });
    expect(status).toBe(403); // same trusted CA, wrong principal
    const nextTls = { ca: fx("ca.pem"), cert: fx("client-next.pem"), key: fx("client-next.key.pem") };
    expect((await createRemoteSigner({ url, token: TOKEN, tls: nextTls })).address).toBe(account.address);
    const rotated = await serve({ ...mtls(), clientPins: pins });
    await expect(createRemoteSigner({ url: rotated, token: TOKEN, tls })).rejects.toThrow(/FORBIDDEN/);
    expect((await createRemoteSigner({ url: rotated, token: TOKEN, tls: nextTls })).address).toBe(account.address);
    const revoked = await serve({ ...mtls(), clientCrl: fx("revoked-client.crl.pem"), clientPins: { "agent:a": [current, replacement] } });
    await expect(createRemoteSigner({ url: revoked, token: TOKEN, tls })).rejects.toThrow();
    expect((await createRemoteSigner({ url: revoked, token: TOKEN, tls: nextTls })).address).toBe(account.address);
  });

  it("rejects malformed, shared, empty and non-mTLS pin configurations", () => {
    const first = "a".repeat(64);
    for (const pins of [
      {},
      { "agent:a": [] },
      { wrong: [first] },
      { "agent:a": ["abc"] },
      { "agent:a": [first], "role:admin": [first.toUpperCase()] },
    ]) {
      expect(() => createSignerServer(service(), { tls: { ...mtls(), clientPins: pins } })).toThrow();
    }
    expect(() => createSignerServer(service(), { tls: { ...serverTls(), clientPins: { "agent:a": [first] } } })).toThrow(/mutual TLS/);
  });

  it("a client without a certificate is dropped in the handshake", async () => {
    const url = await serve(mtls());
    await expect(createRemoteSigner({ url, token: TOKEN, tls: { ca: fx("ca.pem") } })).rejects.toThrow();
  });
  it("a client whose certificate comes from another CA is dropped", async () => {
    const url = await serve(mtls());
    await expect(
      createRemoteSigner({ url, token: TOKEN, tls: { ca: fx("ca.pem"), cert: fx("intruder.pem"), key: fx("intruder.key.pem") } }),
    ).rejects.toThrow();
  });
  it("the certificate does not replace the token", async () => {
    const url = await serve(mtls());
    await expect(
      createRemoteSigner({
        url,
        token: "wrong-token-" + "y".repeat(24),
        tls: { ca: fx("ca.pem"), cert: fx("client.pem"), key: fx("client.key.pem") },
      }),
    ).rejects.toThrow(/UNAUTHORIZED/);
  });
});

describe("which networks count as main networks", () => {
  it("known test networks do not; Ethereum, Base, Polygon, an unknown chain and nonsense do", () => {
    for (const n of ["eip155:84532", "eip155:11155111", "eip155:80002", "eip155:421614", "eip155:11155420", "eip155:43113", "eip155:31337"])
      expect(isMainnetLike(n), n).toBe(false);
    for (const n of [
      "eip155:1",
      "eip155:8453",
      "eip155:137",
      "eip155:42161",
      "eip155:999999",
      "eip155:0",
      "solana:mainnet",
      "84532",
      "",
      "eip155:84532x",
    ])
      expect(isMainnetLike(n), n).toBe(true);
  });
});

describe("plaintext key and networks", () => {
  it("is fine on test networks only", () => {
    expect(assertKeyMayServe("plaintext", [BASE_SEPOLIA, "eip155:11155111"])).toEqual([]);
    expect(assertKeyMayServe("plaintext", [])).toEqual([]);
  });
  it("is refused as soon as one main network is among them, naming it once", () => {
    expect(() => assertKeyMayServe("plaintext", [BASE_SEPOLIA, "eip155:8453", "eip155:8453"])).toThrow(
      /may only serve test networks.*eip155:8453\b/s,
    );
    expect(() => assertKeyMayServe("plaintext", ["eip155:8453", "eip155:8453"])).toThrow(/eip155:8453\./);
  });
  it("an acknowledgement turns the refusal into a list for the audit log; an external key needs none", () => {
    expect(assertKeyMayServe("plaintext", ["eip155:8453"], true)).toEqual(["eip155:8453"]);
    expect(assertKeyMayServe("external", ["eip155:8453"])).toEqual([]);
  });
  it("SignerService refuses a plaintext key on Base mainnet by default, and also when no protection is declared", () => {
    expect(() => service({}, "eip155:8453")).toThrow(/refusing to start/);
    expect(() => service({ keyProtection: "plaintext" }, "eip155:8453")).toThrow(/refusing to start/);
    expect(() => service({}, "eip155:424242")).toThrow(/refusing to start/); // unknown chain: fail closed
  });
  it("with the acknowledgement it starts, warns, and writes the choice to the audit log", () => {
    const events: Array<{ event: string; data: Record<string, unknown> }> = [];
    service({ acknowledgePlaintextKeyOnMainnet: true, onAuditEvent: (e) => events.push(e) }, "eip155:8453");
    const started = events.find((e) => e.event === "signer_started")?.data;
    expect(started).toMatchObject({ keyProtection: "plaintext", plaintextOnMainnet: ["eip155:8453"] });
  });
  it("a test network start records that no plaintext key serves a main network", () => {
    const events: Array<{ event: string; data: Record<string, unknown> }> = [];
    service({ onAuditEvent: (e) => events.push(e) });
    expect(events.find((e) => e.event === "signer_started")?.data).toMatchObject({ keyProtection: "plaintext", plaintextOnMainnet: [] });
  });
});

describe("an external (KMS/HSM-style) account", () => {
  /** What an adapter looks like to the signer: an address and a way to sign. The secret never enters this process. */
  const makeHsm = () => {
    const inner = privateKeyToAccount(generatePrivateKey()); // stands in for the device; the signer never sees `inner`
    const calls: unknown[] = [];
    const hsm: SignerAccount = {
      address: inner.address,
      signTypedData: ((p: Parameters<SignerAccount["signTypedData"]>[0]) => {
        calls.push(p);
        return inner.signTypedData(p);
      }) as SignerAccount["signTypedData"],
    };
    return { hsm, calls };
  };
  it("is accepted for a main network and signs through the adapter", async () => {
    const { hsm, calls } = makeHsm();
    const svc = service({ account: hsm, keyProtection: "external" }, "eip155:8453");
    const srv = createSignerServer(svc);
    const { url } = await srv.listen();
    closers.push(() => srv.close());
    const signer = await createRemoteSigner({ url, token: TOKEN });
    const t = typed();
    t.domain.chainId = 8453;
    t.message.from = hsm.address;
    expect((await signer.signTypedData(t)).length).toBe(132);
    expect(calls).toHaveLength(1);
  });
  it("is still bound by the agent's policy: the adapter is never asked to sign what the policy refuses", async () => {
    const { hsm, calls } = makeHsm();
    const svc = service({ account: hsm, keyProtection: "external" }, "eip155:8453");
    const srv = createSignerServer(svc);
    const { url } = await srv.listen();
    closers.push(() => srv.close());
    const signer = await createRemoteSigner({ url, token: TOKEN });
    const t = typed();
    t.domain.chainId = 8453;
    t.message.from = hsm.address;
    t.message.value = usdc("2"); // above maxPerPayment
    await expect(signer.signTypedData(t)).rejects.toThrow(/signer refused/);
    expect(calls).toHaveLength(0);
  });
});

describe("config file", () => {
  const base = {
    dbPath: "/data/s.db",
    auditPath: "/data/a.jsonl",
    adminTokenSha256: sha256Hex(ADMIN),
    agents: { a: agentFor(BASE_SEPOLIA) },
  };
  const parse = (extra: Record<string, unknown>) => parseSignerConfig({ ...base, ...extra }, { ephemeral: false, stdoutAudit: false });
  it("validates client certificate pin and CRL configuration", () => {
    const pins = { "agent:a": ["A".repeat(64)] };
    const tls = { certFile: "cert", keyFile: "key", clientCaFile: "ca", clientCrlFile: "crl", clientPins: pins };
    expect(parse({ tls }).tls).toEqual({ ...tls, clientPins: { "agent:a": ["a".repeat(64)] } });
    expect(() => parse({ tls: { ...tls, clientCaFile: undefined } })).toThrow("require clientCaFile");
    expect(() => parse({ tls: { ...tls, clientCrlFile: 1 } })).toThrow("must be a path");
  });

  it("reads the tls block and the acknowledgement", () => {
    const c = parse({ tls: { certFile: "/c.pem", keyFile: "/k.pem", clientCaFile: "/ca.pem" }, acknowledgePlaintextKeyOnMainnet: true });
    expect(c.tls).toEqual({ certFile: "/c.pem", keyFile: "/k.pem", clientCaFile: "/ca.pem" });
    expect(c.acknowledgePlaintextKeyOnMainnet).toBe(true);
    expect(parse({}).tls).toBeUndefined();
    expect(parse({}).acknowledgePlaintextKeyOnMainnet).toBeUndefined();
    expect(parse({ tls: { certFile: "/c.pem", keyFile: "/k.pem" } }).tls).toEqual({ certFile: "/c.pem", keyFile: "/k.pem" });
  });
  it("rejects misspellings, missing files and wrong types", () => {
    expect(() => parse({ tls: { certfile: "/c.pem", keyFile: "/k.pem" } })).toThrow(/unknown key "certfile"/);
    expect(() => parse({ tls: { certFile: "/c.pem" } })).toThrow(/config.tls.keyFile is required/);
    expect(() => parse({ tls: { keyFile: "/k.pem" } })).toThrow(/config.tls.certFile is required/);
    expect(() => parse({ tls: "yes" })).toThrow(/config.tls must be an object/);
    expect(() => parse({ tls: [] })).toThrow(/config.tls must be an object/);
    expect(() => parse({ tls: { certFile: "/c.pem", keyFile: "/k.pem", clientCaFile: "" } })).toThrow(/clientCaFile must be a path/);
    expect(() => parse({ acknowledgePlaintextKeyOnMainnet: "yes" })).toThrow(/must be true or false/);
  });
});

describe("signer command line", () => {
  const setup = (network: string, extra: Record<string, unknown> = {}) => {
    const d = mkdtempSync(join(tmpdir(), "asg-cli-"));
    dirs.push(d);
    const file = join(d, "signer.config.json");
    writeFileSync(
      file,
      JSON.stringify({
        listen: { host: "127.0.0.1", port: 0 },
        adminTokenSha256: sha256Hex(ADMIN),
        agents: { a: agentFor(network) },
        dbPath: join(d, "s.db"),
        auditPath: join(d, "audit.jsonl"),
        ...extra,
      }),
    );
    return { args: ["--import", "tsx", join(process.cwd(), "src/signer/cli.ts"), "serve", "--config", file] };
  };
  const env = { ...process.env, SIGNER_PRIVATE_KEY: generatePrivateKey(), NODE_NO_WARNINGS: "1" };
  const start = async (args: string[]) => {
    const child = spawn(process.execPath, args, { env, stdio: ["ignore", "pipe", "pipe"] });
    children.push(child);
    let out = "";
    child.stdout.on("data", (b) => (out += b));
    child.stderr.on("data", (b) => (out += b));
    await new Promise<void>((res, rej) => {
      const t = setTimeout(() => rej(new Error("did not start: " + out)), 20_000);
      const poll = setInterval(() => {
        if (/listening on/.test(out)) {
          clearInterval(poll);
          clearTimeout(t);
          res();
        }
      }, 50);
    });
    return out;
  };

  it("exits 1 for a plaintext key on a main network, and says what to do", () => {
    const r = spawnSync(process.execPath, setup("eip155:8453").args, { env, encoding: "utf8", timeout: 20_000 });
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/refusing to start.*eip155:8453.*i-accept-plaintext-key-on-mainnet/s);
  });
  it("starts when the command-line flag or the config acknowledges it", async () => {
    expect(await start([...setup("eip155:8453").args, "--i-accept-plaintext-key-on-mainnet"])).toMatch(
      /warning: a plaintext key serves eip155:8453/,
    );
    expect(await start(setup("eip155:8453", { acknowledgePlaintextKeyOnMainnet: true }).args)).toMatch(/listening on http:/);
  });
  it("serves https when config.tls names the files, and fails with exit 1 when they are missing", async () => {
    const dir = new URL("./fixtures/tls/", import.meta.url).pathname;
    const out = await start(setup(BASE_SEPOLIA, { tls: { certFile: dir + "server.pem", keyFile: dir + "server.key.pem" } }).args);
    expect(out).toMatch(/listening on https:\/\/127\.0\.0\.1:/);
    const bad = spawnSync(process.execPath, setup(BASE_SEPOLIA, { tls: { certFile: "/nope.pem", keyFile: "/nope.key" } }).args, {
      env,
      encoding: "utf8",
      timeout: 20_000,
    });
    expect(bad.status).toBe(1);
    expect(bad.stderr).toMatch(/cannot read the TLS files/);
  });
  it("warns about a non-loopback listen address without TLS, and not with TLS", async () => {
    expect(await start(setup(BASE_SEPOLIA, { listen: { host: "0.0.0.0", port: 0 } }).args)).toMatch(
      /without TLS: bearer tokens travel in clear text/,
    );
    const dir = new URL("./fixtures/tls/", import.meta.url).pathname;
    const tlsOut = await start(
      setup(BASE_SEPOLIA, { listen: { host: "0.0.0.0", port: 0 }, tls: { certFile: dir + "server.pem", keyFile: dir + "server.key.pem" } })
        .args,
    );
    expect(tlsOut).not.toMatch(/without TLS/);
  });
});
