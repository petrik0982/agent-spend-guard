import { afterEach, describe, expect, it, vi } from "vitest";
import { chmod, mkdir, mkdtemp, readFile, rm, stat, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { SpendGuardCloudClient, SpendGuardCloudError } from "../src/cloud.js";

const token = "a".repeat(43);
const gateway = "b".repeat(43);
const agentId = "123e4567-e89b-12d3-a456-426614174000";
let directory = "";
afterEach(async () => {
  if (directory) await rm(directory, { recursive: true, force: true });
  directory = "";
});

async function setup() {
  directory = await mkdtemp(join(tmpdir(), "sg-cloud-"));
  return { credentialPath: join(directory, "agent", "cloud-credential.json") };
}

describe("SpendGuardCloudClient", () => {
  it("enrolls once, stores the gateway token with mode 0600, and never returns the token", async () => {
    const files = await setup();
    const fetcher = vi.fn(async (_input: string | URL | Request, init?: RequestInit) => {
      expect(init?.method).toBe("POST");
      expect(new Headers(init?.headers).get("authorization")).toBe(`Bearer ${token}`);
      return Response.json({ agent_id: agentId, token: gateway, heartbeat_interval_seconds: 60 }, { status: 201 });
    });
    const client = new SpendGuardCloudClient({ url: "https://cloud.example.test", enrollmentToken: token, ...files, fetch: fetcher });
    await expect(client.enroll()).resolves.toEqual({ agentId, heartbeatIntervalSeconds: 60 });
    const saved = JSON.parse(await readFile(files.credentialPath, "utf8"));
    expect(saved).toEqual({ schema: 1, cloud_url: "https://cloud.example.test", agent_id: agentId, token: gateway });
    if (process.platform !== "win32") expect((await stat(files.credentialPath)).mode & 0o777).toBe(0o600);
    await expect(client.enroll()).rejects.toThrow("already exists");
  });

  it("sends only version and runtime status in an authenticated heartbeat", async () => {
    const files = await setup();
    const fetcher = vi.fn(async (_input: string | URL | Request, init?: RequestInit) => {
      const requestUrl = typeof _input === "string" ? _input : _input instanceof Request ? _input.url : _input.href;
      if (requestUrl.endsWith("/api/agents/enroll"))
        return Response.json({ agent_id: agentId, token: gateway, heartbeat_interval_seconds: 60 }, { status: 201 });
      expect(new Headers(init?.headers).get("authorization")).toBe(`Bearer ${gateway}`);
      expect(typeof init?.body).toBe("string");
      if (typeof init?.body === "string") expect(JSON.parse(init.body)).toEqual({ version: "0.1.0", runtime_status: "degraded" });
      return Response.json({ ok: true, agent_id: agentId, server_time: new Date().toISOString() });
    });
    const client = new SpendGuardCloudClient({ url: "https://cloud.example.test", enrollmentToken: token, ...files, fetch: fetcher });
    await client.enroll();
    await expect(client.heartbeat({ version: "0.1.0", runtime_status: "degraded" })).resolves.toBeUndefined();
    expect(fetcher).toHaveBeenCalledTimes(2);
  });

  it("rejects insecure remote URLs, malformed tokens, and mismatched credential origins", async () => {
    const files = await setup();
    expect(() => new SpendGuardCloudClient({ url: "http://cloud.example.test", credentialPath: files.credentialPath })).toThrow("HTTPS");
    expect(() => new SpendGuardCloudClient({ url: "https://cloud.example.test", enrollmentToken: "short", credentialPath: files.credentialPath })).toThrow("enrollment token");
    const fetcher = vi.fn(async () => Response.json({ agent_id: agentId, token: gateway, heartbeat_interval_seconds: 60 }, { status: 201 }));
    const client = new SpendGuardCloudClient({ url: "https://cloud.example.test", enrollmentToken: token, ...files, fetch: fetcher });
    await client.enroll();
    const other = new SpendGuardCloudClient({ url: "https://other.example.test", ...files, fetch: fetcher });
    await expect(other.heartbeat()).rejects.toThrow("does not match");
  });

  it("surfaces a bounded typed HTTP error without leaking arbitrary response bodies", async () => {
    const files = await setup();
    const fetcher = vi.fn(async () => Response.json({ error: "Enrollment token is invalid", secret: "do-not-leak" }, { status: 401 }));
    const client = new SpendGuardCloudClient({ url: "https://cloud.example.test", enrollmentToken: token, ...files, fetch: fetcher });
    let caught: unknown;
    try { await client.enroll(); } catch (error) { caught = error; }
    expect(caught).toBeInstanceOf(SpendGuardCloudError);
    expect((caught as Error).message).not.toContain("do-not-leak");
    expect((caught as SpendGuardCloudError).status).toBe(401);
  });

  it("refuses symlinked credential files", async () => {
    const files = await setup();
    await mkdir(join(directory, "agent"), { recursive: true });
    const target = join(directory, "target.json");
    await writeFile(target, JSON.stringify({ schema: 1, cloud_url: "https://cloud.example.test", agent_id: agentId, token: gateway }));
    await symlink(target, files.credentialPath);
    const client = new SpendGuardCloudClient({ url: "https://cloud.example.test", credentialPath: files.credentialPath });
    await expect(client.heartbeat()).rejects.toThrow("not a symlink");
  });

  it("refuses credential files with group or other permissions", async () => {
    if (process.platform === "win32") return;
    const files = await setup();
    await mkdir(join(directory, "agent"), { recursive: true });
    await writeFile(files.credentialPath, JSON.stringify({ schema: 1, cloud_url: "https://cloud.example.test", agent_id: agentId, token: gateway }), { mode: 0o644 });
    await chmod(files.credentialPath, 0o644);
    const client = new SpendGuardCloudClient({ url: "https://cloud.example.test", credentialPath: files.credentialPath });
    await expect(client.heartbeat()).rejects.toThrow("permissions are too broad");
  });
});
