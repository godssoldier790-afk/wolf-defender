import assert from "node:assert/strict";
import type { IncomingMessage, ServerResponse } from "node:http";
import { describe, it } from "node:test";
import healthHandler from "../api/health.ts";
import middleware, { config, guardApiRequest } from "../middleware.ts";
import { checkApiKey, clientIp, createRateLimiter, timingSafeEqualString } from "../server/security.ts";

const KEY = "test-key-0123456789";

function req(path: string, opts: { ip?: string; key?: string; method?: string } = {}): Request {
  const headers = new Headers();
  if (opts.ip) headers.set("x-forwarded-for", `${opts.ip}, 10.0.0.1`);
  if (opts.key !== undefined) headers.set("x-api-key", opts.key);
  return new Request(`https://wolf.example${path}`, { method: opts.method ?? "GET", headers });
}

describe("middleware config", () => {
  it("matches /api/* only", () => {
    assert.deepEqual(config, { matcher: "/api/:path*" });
  });
});

describe("edge rate limiting", () => {
  it("allows 10 requests per minute per IP and returns 429 + Retry-After on the 11th", async () => {
    const limiter = createRateLimiter();
    const now = 1_700_000_000_000;
    for (let i = 0; i < 10; i += 1) {
      assert.equal(guardApiRequest(req("/api/health", { ip: "203.0.113.7", key: KEY }), { limiter, apiKey: KEY, now }), null);
    }
    const blocked = guardApiRequest(req("/api/health", { ip: "203.0.113.7", key: KEY }), { limiter, apiKey: KEY, now: now + 15_000 });
    assert.ok(blocked);
    assert.equal(blocked.status, 429);
    assert.equal(blocked.headers.get("retry-after"), "45");
    assert.equal(blocked.headers.get("x-ratelimit-remaining"), "0");
    const body = (await blocked.json()) as { error: string };
    assert.match(body.error, /too many/i);
  });

  it("tracks separate IPs independently", () => {
    const limiter = createRateLimiter();
    const now = 1_700_000_000_000;
    for (let i = 0; i < 11; i += 1) guardApiRequest(req("/api/health", { ip: "198.51.100.1", key: KEY }), { limiter, apiKey: KEY, now });
    assert.equal(guardApiRequest(req("/api/health", { ip: "198.51.100.1", key: KEY }), { limiter, apiKey: KEY, now })?.status, 429);
    assert.equal(guardApiRequest(req("/api/health", { ip: "198.51.100.2", key: KEY }), { limiter, apiKey: KEY, now }), null);
  });

  it("resets after the window", () => {
    const limiter = createRateLimiter();
    const now = 1_700_000_000_000;
    for (let i = 0; i < 11; i += 1) limiter.check("a", now);
    assert.equal(limiter.check("a", now).allowed, false);
    assert.equal(limiter.check("a", now + 60_001).allowed, true);
  });

  it("rate limits even unauthenticated requests (throttles key guessing)", () => {
    const limiter = createRateLimiter();
    for (let i = 0; i < 10; i += 1) {
      assert.equal(guardApiRequest(req("/api/analyze", { ip: "192.0.2.9", key: "bad" }), { limiter, apiKey: KEY })?.status, 401);
    }
    assert.equal(guardApiRequest(req("/api/analyze", { ip: "192.0.2.9", key: "bad" }), { limiter, apiKey: KEY })?.status, 429);
  });

  it("derives the client IP from x-forwarded-for, then x-real-ip, then fallback", () => {
    assert.equal(clientIp(new Headers({ "x-forwarded-for": "1.2.3.4, 5.6.7.8" })), "1.2.3.4");
    assert.equal(clientIp(new Headers({ "x-real-ip": "9.9.9.9" })), "9.9.9.9");
    assert.equal(clientIp(new Headers(), "8.8.4.4"), "8.8.4.4");
    assert.equal(clientIp({ "x-forwarded-for": "4.4.4.4" }), "4.4.4.4");
  });
});

describe("API key auth", () => {
  for (const path of ["/api/analyze", "/api/health"]) {
    it(`${path}: missing key -> 401`, async () => {
      const res = guardApiRequest(req(path, { ip: "1.1.1.1" }), { limiter: createRateLimiter(), apiKey: KEY });
      assert.equal(res?.status, 401);
      assert.match(((await res!.json()) as { error: string }).error, /missing x-api-key/i);
    });
    it(`${path}: wrong key -> 401`, async () => {
      const res = guardApiRequest(req(path, { ip: "1.1.1.1", key: "nope" }), { limiter: createRateLimiter(), apiKey: KEY });
      assert.equal(res?.status, 401);
      assert.match(((await res!.json()) as { error: string }).error, /invalid api key/i);
    });
    it(`${path}: right key passes`, () => {
      assert.equal(guardApiRequest(req(path, { ip: "1.1.1.1", key: KEY }), { limiter: createRateLimiter(), apiKey: KEY }), null);
    });
  }

  it("fails closed with 500 when WOLF_DEFENDER_API_KEY is unset", () => {
    const res = guardApiRequest(req("/api/analyze", { ip: "1.1.1.1", key: "anything" }), { limiter: createRateLimiter(), apiKey: undefined });
    assert.equal(res?.status, 500);
    const direct = checkApiKey("anything", "");
    assert.equal(direct.ok, false);
    assert.equal(direct.ok ? 0 : direct.status, 500);
  });

  it("lets CORS preflight through without a key", () => {
    assert.equal(guardApiRequest(req("/api/analyze", { ip: "1.1.1.1", method: "OPTIONS" }), { limiter: createRateLimiter(), apiKey: KEY }), null);
  });

  it("compares keys in constant time semantics", () => {
    assert.equal(timingSafeEqualString("abc", "abc"), true);
    assert.equal(timingSafeEqualString("abc", "abd"), false);
    assert.equal(timingSafeEqualString("abc", "abcd"), false);
    assert.equal(timingSafeEqualString("", "a"), false);
  });

  it("default export continues the request with x-middleware-next when allowed", () => {
    const prev = process.env.WOLF_DEFENDER_API_KEY;
    process.env.WOLF_DEFENDER_API_KEY = KEY;
    try {
      const res = middleware(req("/api/health", { ip: "100.1.1.1", key: KEY }));
      assert.equal(res.headers.get("x-middleware-next"), "1");
      assert.equal(middleware(req("/api/health", { ip: "100.1.1.2" })).status, 401);
    } finally {
      if (prev === undefined) delete process.env.WOLF_DEFENDER_API_KEY;
      else process.env.WOLF_DEFENDER_API_KEY = prev;
    }
  });
});

describe("handler-level auth (defense in depth)", () => {
  function run(headers: Record<string, string>) {
    const out = { status: 0, body: "" };
    const res = {
      statusCode: 0,
      setHeader() {},
      end(chunk?: string) {
        out.status = this.statusCode;
        out.body = chunk ?? "";
      },
    };
    healthHandler({ headers } as unknown as IncomingMessage, res as unknown as ServerResponse);
    return out;
  }

  it("api/health rejects missing/wrong keys and accepts the right one", () => {
    const prev = process.env.WOLF_DEFENDER_API_KEY;
    process.env.WOLF_DEFENDER_API_KEY = KEY;
    try {
      assert.equal(run({}).status, 401);
      assert.equal(run({ "x-api-key": "wrong" }).status, 401);
      const ok = run({ "x-api-key": KEY });
      assert.equal(ok.status, 200);
      assert.equal((JSON.parse(ok.body) as { ok: boolean }).ok, true);
      delete process.env.WOLF_DEFENDER_API_KEY;
      assert.equal(run({ "x-api-key": KEY }).status, 500);
    } finally {
      if (prev === undefined) delete process.env.WOLF_DEFENDER_API_KEY;
      else process.env.WOLF_DEFENDER_API_KEY = prev;
    }
  });
});
