/**
 * followPaidRedirects, in isolation (Stryker: 17 of the 191 surviving mutants of guard.ts sat in the redirect rules).
 *
 * A signed payment travels in a header that fetch would forward to ANY host on a redirect. The guard follows redirects by hand
 * and only inside origins it has judged. These tests drive it with a scripted fetch, so every status code and method can be
 * checked exactly, which a real server cannot do cheaply. Rules (RFC 9110 §15.4):
 *   301/302 + POST -> GET without a body; 303 -> GET for any method; 307/308 keep method and body; 300/304/305 are not redirects
 *   to follow; at most 5 hops; the payment header goes only to origins already evaluated.
 */
import { describe, expect, it } from "vitest";
import { MemoryStore, SpendGuard } from "../src/index.js";
import { policy } from "./helpers.js";

type Step = { status: number; location?: string; url?: string };
interface Seen {
  method: string;
  url: string;
  pay: string | null;
  custom: string | null;
  contentType: string | null;
  body: string;
  redirect: string;
}

function harness(script: Step[]) {
  const seen: Seen[] = [];
  const queue = [...script];
  const base = (async (input: Request | string | URL, init?: RequestInit) => {
    const req = input instanceof Request ? input : new Request(input, init);
    seen.push({
      method: req.method,
      url: req.url,
      pay: req.headers.get("payment-signature"),
      custom: req.headers.get("x-custom"),
      contentType: req.headers.get("content-type"),
      body: req.body ? await req.text() : "",
      redirect: req.redirect,
    });
    const step = queue.shift() ?? { status: 200 };
    const h = new Headers();
    if (step.location) h.set("location", step.location);
    const res = new Response(step.status === 204 || step.status === 304 ? null : "ok", { status: step.status, headers: h });
    if (step.url) Object.defineProperty(res, "url", { value: step.url });
    return res;
  }) as typeof fetch;
  const guard = new SpendGuard({ policy: policy(), allowAnyHost: true, allowAnyPayee: true, store: new MemoryStore() });
  const pay = guard.fetch(base, (f) => f);
  const send = (url: string, init: RequestInit) =>
    pay(url, { ...init, headers: { "payment-signature": "SIG", "x-custom": "c", ...(init.headers as Record<string, string>) } });
  const blocked = () => guard.audit.entries.filter((e) => e.event === "redirect_blocked");
  return { seen, send, blocked, guard };
}
const A = "https://api.example.com";

describe("which statuses are followed, and how the next request looks", () => {
  it.each([301, 302] as const)(
    "%i on a POST becomes a GET with no body and no body headers; payment and custom headers stay",
    async (status) => {
      const h = harness([{ status, location: "/next" }, { status: 200 }]);
      const res = await h.send(`${A}/a`, { method: "POST", body: "payload", headers: { "content-type": "text/plain" } });
      expect(res.status).toBe(200);
      expect(h.seen).toHaveLength(2);
      expect(h.seen[0]).toMatchObject({ method: "POST", body: "payload", redirect: "manual", pay: "SIG" });
      expect(h.seen[1]).toMatchObject({ method: "GET", url: `${A}/next`, body: "", pay: "SIG", custom: "c", contentType: null });
    },
  );

  it.each([301, 302] as const)("%i on a GET stays a GET", async (status) => {
    const h = harness([{ status, location: "/next" }, { status: 200 }]);
    await h.send(`${A}/a`, { method: "GET" });
    expect(h.seen[1]).toMatchObject({ method: "GET", url: `${A}/next`, pay: "SIG" });
  });

  it.each(["POST", "PUT", "PATCH", "DELETE"] as const)("303 on a %s becomes a GET without a body", async (method) => {
    const h = harness([{ status: 303, location: "/next" }, { status: 200 }]);
    await h.send(`${A}/a`, { method, body: "payload", headers: { "content-type": "text/plain" } });
    expect(h.seen[1]).toMatchObject({ method: "GET", body: "", contentType: null, pay: "SIG" });
  });

  it.each([307, 308] as const)("%i keeps the method, the body and the content type", async (status) => {
    const h = harness([{ status, location: "/next" }, { status: 200 }]);
    await h.send(`${A}/a`, { method: "POST", body: "payload", headers: { "content-type": "text/plain" } });
    expect(h.seen[1]).toMatchObject({ method: "POST", url: `${A}/next`, body: "payload", pay: "SIG", custom: "c" });
    expect(h.seen[1]!.contentType).toContain("text/plain");
  });

  it.each([300, 304, 305, 306, 200, 204, 400, 402, 500])("status %i is returned as it is and not followed", async (status) => {
    const h = harness([{ status, location: "/next" }]);
    const res = await h.send(`${A}/a`, { method: "GET" });
    expect(res.status).toBe(status);
    expect(h.seen).toHaveLength(1);
    expect(h.blocked()).toHaveLength(0);
  });

  it("a redirect without a Location header is returned, not followed", async () => {
    const h = harness([{ status: 302 }]);
    const res = await h.send(`${A}/a`, { method: "GET" });
    expect(res.status).toBe(302);
    expect(h.seen).toHaveLength(1);
  });

  it("a relative Location is resolved against the CURRENT url, not the first one", async () => {
    const h = harness([{ status: 302, location: "/dir/one" }, { status: 302, location: "two" }, { status: 200 }]);
    await h.send(`${A}/start`, { method: "GET" });
    expect(h.seen.map((s) => s.url)).toEqual([`${A}/start`, `${A}/dir/one`, `${A}/dir/two`]);
  });
});

describe("where it may go", () => {
  it("another origin is not followed: the 3xx is handed back, the header goes nowhere, and the audit says why", async () => {
    const h = harness([{ status: 302, location: "https://evil.example.net/steal" }]);
    const res = await h.send(`${A}/a`, { method: "GET" });
    expect(res.status).toBe(302);
    expect(h.seen).toHaveLength(1);
    expect(h.blocked()[0]!.data).toEqual({
      from: "api.example.com",
      to: "evil.example.net",
      status: 302,
      reason: "origin not evaluated by the guard",
    });
  });

  it("same host, different port or scheme, is a different origin and is not followed", async () => {
    for (const to of [`${A}:8443/x`, "http://api.example.com/x"]) {
      const h = harness([{ status: 302, location: to }]);
      await h.send(`${A}/a`, { method: "GET" });
      expect(h.seen, to).toHaveLength(1);
      expect(h.blocked(), to).toHaveLength(1);
    }
  });

  it("exactly 5 redirects are followed; the 6th is refused as 'too many redirects'", async () => {
    const hops = Array.from({ length: 6 }, (_, i) => ({ status: 302, location: `/h${i + 1}` }));
    const h = harness([...hops, { status: 200 }]);
    const res = await h.send(`${A}/h0`, { method: "GET" });
    expect(res.status).toBe(302);
    expect(h.seen).toHaveLength(6); // the first request + 5 followed redirects
    expect(h.blocked()[0]!.data).toMatchObject({ reason: "too many redirects", status: 302 });
  });

  it("5 redirects and then a final answer is fine", async () => {
    const hops = Array.from({ length: 5 }, (_, i) => ({ status: 302, location: `/h${i + 1}` }));
    const h = harness([...hops, { status: 200 }]);
    const res = await h.send(`${A}/h0`, { method: "GET" });
    expect(res.status).toBe(200);
    expect(h.seen).toHaveLength(6);
    expect(h.blocked()).toHaveLength(0);
  });

  it("the origin that answered the unpaid request with the 402 is trusted too (a server that sends you to its payment host)", async () => {
    const seen: Seen[] = [];
    let first = true;
    const base = (async (input: Request | string | URL, init?: RequestInit) => {
      const req = input instanceof Request ? input : new Request(input, init);
      seen.push({
        method: req.method,
        url: req.url,
        pay: req.headers.get("payment-signature"),
        custom: null,
        contentType: null,
        body: "",
        redirect: req.redirect,
      });
      if (!req.headers.has("payment-signature")) {
        const r = new Response("pay", { status: 402 });
        Object.defineProperty(r, "url", { value: "https://pay.example.com/x" });
        return r;
      }
      if (first) {
        first = false;
        return new Response(null, { status: 302, headers: { location: "https://pay.example.com/done" } });
      }
      return new Response("ok", { status: 200 });
    }) as typeof fetch;
    const guard = new SpendGuard({ policy: policy(), allowAnyHost: true, allowAnyPayee: true, store: new MemoryStore() });
    // a stand-in for the x402 wrapper: unpaid call first, then the paid retry
    const pay = guard.fetch(base, (f) => async (input, init) => {
      await f(input, init);
      return f(input, { ...init, headers: { "payment-signature": "SIG" } });
    });
    const res = await pay(`${A}/x`, { method: "GET" });
    expect(res.status).toBe(200);
    expect(seen.at(-1)).toMatchObject({ url: "https://pay.example.com/done", pay: "SIG" });
    expect(guard.audit.entries.some((e) => e.event === "redirect_blocked")).toBe(false);
  });

  it("a request without a payment header is not touched: fetch follows redirects as it always does", async () => {
    const seen: string[] = [];
    const base = (async (input: Request | string | URL, init?: RequestInit) => {
      seen.push(`${typeof input === "string" ? input : "req"}|${init?.redirect ?? "default"}`);
      return new Response("ok");
    }) as typeof fetch;
    const guard = new SpendGuard({ policy: policy(), allowAnyHost: true, allowAnyPayee: true, store: new MemoryStore() });
    await guard.fetch(base, (f) => f)(`${A}/free`, {});
    expect(seen).toEqual([`${A}/free|default`]);
  });

  it("x-payment (the older header name) is protected the same way", async () => {
    const h = harness([{ status: 302, location: "https://evil.example.net/" }]);
    const base2 = (async () => new Response(null, { status: 302, headers: { location: "https://evil.example.net/" } })) as typeof fetch;
    const calls: string[] = [];
    const counting = (async (i: Request | string | URL, init?: RequestInit) => (
      calls.push(String(i instanceof Request ? i.url : i)),
      base2(i, init)
    )) as typeof fetch;
    const res = await h.guard.fetch(counting, (f) => f)(`${A}/a`, { headers: { "x-payment": "SIG" } });
    expect(res.status).toBe(302);
    expect(calls).toEqual([`${A}/a`]);
  });
});
