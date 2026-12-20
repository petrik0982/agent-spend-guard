import { randomUUID } from "node:crypto";
import { chmod, link, lstat, mkdir, open, readFile, unlink } from "node:fs/promises";
import { dirname, resolve } from "node:path";

const MAX_RESPONSE_BYTES = 16_384;
const TOKEN_PATTERN = /^[A-Za-z0-9_-]{40,128}$/;

export interface SpendGuardCloudOptions {
  /** Cloud origin, e.g. https://asg.example.com. HTTPS is required except on localhost. */
  url: string;
  /** One-time token created by an organization administrator. Used only by enroll(). */
  enrollmentToken?: string;
  /** Local file for the one-time gateway credential. Keep this on the agent host. */
  credentialPath: string;
  timeoutMs?: number;
  fetch?: typeof globalThis.fetch;
}

export interface CloudHeartbeatReport {
  version?: string;
  runtime_status?: "running" | "degraded";
}

interface StoredCredential {
  schema: 1;
  cloud_url: string;
  agent_id: string;
  token: string;
}

export interface EnrollmentResult {
  agentId: string;
  heartbeatIntervalSeconds: number;
}

export class SpendGuardCloudError extends Error {
  constructor(
    public readonly code: string,
    message: string,
    public readonly status: number,
  ) {
    super(`SpendGuard Cloud [${code}]: ${message}`);
    this.name = "SpendGuardCloudError";
  }
}

function validateUrl(value: string): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error("invalid SpendGuard Cloud URL");
  }
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if (!["https:", ...(local ? ["http:"] : [])].includes(url.protocol) || url.username || url.password || url.search || url.hash)
    throw new Error("SpendGuard Cloud URL must use HTTPS and must not contain credentials, query, or fragment");
  return url;
}

function validateToken(token: unknown, label: string): asserts token is string {
  if (typeof token !== "string" || !TOKEN_PATTERN.test(token)) throw new Error(`invalid ${label}`);
}

async function readBounded(response: Response): Promise<string> {
  const reader = response.body?.getReader();
  if (!reader) return "";
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_RESPONSE_BYTES) throw new Error("SpendGuard Cloud response too large");
      chunks.push(value);
    }
  } finally {
    void reader.cancel().catch(() => {});
  }
  return Buffer.concat(chunks).toString("utf8");
}

/** A minimal, host-local client for enrollment and presence reporting. It never handles payment or signer material. */
export class SpendGuardCloudClient {
  private readonly baseUrl: string;
  private readonly credentialPath: string;
  private readonly timeoutMs: number;
  private readonly transport: typeof globalThis.fetch;
  private readonly enrollmentToken?: string;

  constructor(options: SpendGuardCloudOptions) {
    const url = validateUrl(options.url);
    this.baseUrl = url.href.replace(/\/+$/, "");
    this.credentialPath = resolve(options.credentialPath);
    this.timeoutMs = options.timeoutMs ?? 5_000;
    if (!Number.isSafeInteger(this.timeoutMs) || this.timeoutMs <= 0 || this.timeoutMs > 2_147_483_647)
      throw new Error("invalid SpendGuard Cloud timeoutMs");
    if (options.enrollmentToken !== undefined) {
      validateToken(options.enrollmentToken, "enrollment token");
      this.enrollmentToken = options.enrollmentToken;
    }
    this.transport = options.fetch ?? globalThis.fetch;
  }

  /** Redeem the one-time administrator token and persist the returned credential with mode 0600. */
  async enroll(): Promise<EnrollmentResult> {
    if (!this.enrollmentToken) throw new Error("enrollmentToken is required for enroll()");
    const result = await this.request("/api/agents/enroll", {
      method: "POST",
      headers: { authorization: `Bearer ${this.enrollmentToken}` },
    }) as Record<string, unknown>;

    if (typeof result.agent_id !== "string" || !/^[0-9a-f-]{36}$/i.test(result.agent_id))
      throw new Error("SpendGuard Cloud returned an invalid agent id");
    validateToken(result.token, "gateway credential");
    if (typeof result.heartbeat_interval_seconds !== "number" ||
        !Number.isInteger(result.heartbeat_interval_seconds) ||
        result.heartbeat_interval_seconds < 15 || result.heartbeat_interval_seconds > 3600)
      throw new Error("SpendGuard Cloud returned an invalid heartbeat interval");

    const credential: StoredCredential = {
      schema: 1,
      cloud_url: this.baseUrl,
      agent_id: result.agent_id,
      token: result.token,
    };
    await this.saveCredential(credential);
    return { agentId: credential.agent_id, heartbeatIntervalSeconds: result.heartbeat_interval_seconds };
  }

  /** Report only the software version and process health; never send policy, keys, wallet or payment data. */
  async heartbeat(report: CloudHeartbeatReport = {}): Promise<void> {
    if (report.version !== undefined && (typeof report.version !== "string" || !report.version || report.version.length > 64))
      throw new Error("version must be a non-empty string of at most 64 characters");
    const runtime = report.runtime_status ?? "running";
    if (runtime !== "running" && runtime !== "degraded") throw new Error("runtime_status must be running or degraded");

    const credential = await this.loadCredential();
    await this.request("/api/agents/heartbeat", {
      method: "POST",
      headers: { authorization: `Bearer ${credential.token}`, "content-type": "application/json" },
      body: JSON.stringify({ ...(report.version !== undefined ? { version: report.version } : {}), runtime_status: runtime }),
    });
  }

  /** Start non-overlapping periodic heartbeats. Call the returned function to stop the timer. */
  startHeartbeat(report: CloudHeartbeatReport = {}, intervalSeconds = 60, onError: (error: Error) => void = () => {}): () => void {
    if (!Number.isSafeInteger(intervalSeconds) || intervalSeconds < 15 || intervalSeconds > 3600)
      throw new Error("heartbeat interval must be an integer from 15 to 3600 seconds");
    let stopped = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const tick = async () => {
      try {
        await this.heartbeat(report);
      } catch (error) {
        if (!stopped) onError(error instanceof Error ? error : new Error("heartbeat failed"));
      } finally {
        if (!stopped) timer = setTimeout(() => void tick(), intervalSeconds * 1000);
      }
    };
    timer = setTimeout(() => void tick(), intervalSeconds * 1000);
    return () => {
      stopped = true;
      if (timer) clearTimeout(timer);
    };
  }

  private async request(path: string, init: RequestInit): Promise<unknown> {
    let response: Response;
    try {
      response = await this.transport(`${this.baseUrl}${path}`, {
        ...init,
        signal: AbortSignal.timeout(this.timeoutMs),
        redirect: "error",
        headers: { accept: "application/json", ...init.headers },
      });
    } catch {
      throw new SpendGuardCloudError("NETWORK_ERROR", "request failed or timed out", 0);
    }
    const text = await readBounded(response);
    let payload: Record<string, unknown> = {};
    if (text) {
      try {
        const parsed: unknown = JSON.parse(text);
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) payload = parsed as Record<string, unknown>;
      } catch {
        // Do not surface arbitrary upstream response bodies.
      }
    }
    if (!response.ok) {
      const error = payload.error;
      const message = typeof error === "string" && error.length <= 160 ? error : "request rejected";
      throw new SpendGuardCloudError(`HTTP_${response.status}`, message, response.status);
    }
    return payload;
  }

  private async saveCredential(credential: StoredCredential): Promise<void> {
    const directory = dirname(this.credentialPath);
    await mkdir(directory, { recursive: true, mode: 0o700 });
    const temporary = `${this.credentialPath}.${randomUUID()}.tmp`;
    const handle = await open(temporary, "wx", 0o600);
    try {
      await handle.writeFile(JSON.stringify(credential) + "\n", "utf8");
      await handle.sync();
    } catch (error) {
      await handle.close();
      await unlink(temporary).catch(() => {});
      throw error;
    }
    await handle.close();
    try {
      // link() is atomic and fails rather than replacing an existing credential.
      await link(temporary, this.credentialPath);
      await chmod(this.credentialPath, 0o600);
    } catch (error) {
      await unlink(temporary).catch(() => {});
      if ((error as NodeJS.ErrnoException).code === "EEXIST")
        throw new Error("credential file already exists; refusing to overwrite it", { cause: error });
      throw error;
    }
    await unlink(temporary);
  }

  private async loadCredential(): Promise<StoredCredential> {
    let info;
    try {
      info = await lstat(this.credentialPath);
    } catch (error) {
      throw new Error("agent is not enrolled: credential file is missing", { cause: error });
    }
    if (!info.isFile() || info.isSymbolicLink()) throw new Error("credential path must be a regular file, not a symlink");
    if (process.platform !== "win32" && (info.mode & 0o077) !== 0)
      throw new Error("credential file permissions are too broad; run chmod 600");
    let raw: unknown;
    try {
      raw = JSON.parse(await readFile(this.credentialPath, "utf8"));
    } catch {
      throw new Error("credential file is unreadable or malformed");
    }
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error("credential file is malformed");
    const value = raw as Record<string, unknown>;
    if (value.schema !== 1 || value.cloud_url !== this.baseUrl ||
        typeof value.agent_id !== "string" || !/^[0-9a-f-]{36}$/i.test(value.agent_id))
      throw new Error("credential file does not match this Cloud instance");
    validateToken(value.token, "stored gateway credential");
    return value as unknown as StoredCredential;
  }
}
