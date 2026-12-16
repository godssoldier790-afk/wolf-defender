/**
 * Runtime-agnostic security helpers shared by the Vercel middleware, the serverless
 * handlers in api/, and the local Express server. No Node-only imports so this module
 * runs in the Edge runtime.
 */

export const API_KEY_HEADER = "x-api-key";
export const API_KEY_ENV = "WOLF_DEFENDER_API_KEY";
export const RATE_LIMIT_MAX = 10;
export const RATE_LIMIT_WINDOW_MS = 60_000;

/* ----------------------------- rate limiting ----------------------------- */

export interface RateLimitResult {
  allowed: boolean;
  limit: number;
  remaining: number;
  /** Seconds until the current window resets (>= 1). */
  retryAfterSeconds: number;
  resetAt: number;
}

export interface RateLimiter {
  check(key: string, now?: number): RateLimitResult;
  reset(): void;
  size(): number;
}

/**
 * Fixed-window per-key limiter backed by an in-memory Map.
 *
 * NOTE: state lives in the memory of a single edge/serverless instance. Vercel runs many
 * instances across regions, so this is a best-effort per-instance limit, not a global one.
 * For a hard global limit, add a Vercel Firewall rate-limit rule (or a shared store such as
 * Upstash/KV) in front of this.
 */
export function createRateLimiter(opts: { max?: number; windowMs?: number; maxKeys?: number } = {}): RateLimiter {
  const max = opts.max ?? RATE_LIMIT_MAX;
  const windowMs = opts.windowMs ?? RATE_LIMIT_WINDOW_MS;
  const maxKeys = opts.maxKeys ?? 10_000;
  const buckets = new Map<string, { count: number; resetAt: number }>();

  function prune(now: number) {
    for (const [key, bucket] of buckets) {
      if (bucket.resetAt <= now) buckets.delete(key);
    }
    // Still too big (e.g. a flood of unique IPs): drop oldest entries (Map keeps insertion order).
    while (buckets.size >= maxKeys) {
      const oldest = buckets.keys().next().value;
      if (oldest === undefined) break;
      buckets.delete(oldest);
    }
  }

  return {
    check(key: string, now: number = Date.now()): RateLimitResult {
      let bucket = buckets.get(key);
      if (!bucket || bucket.resetAt <= now) {
        if (!bucket && buckets.size >= maxKeys) prune(now);
        bucket = { count: 0, resetAt: now + windowMs };
        buckets.set(key, bucket);
      }
      bucket.count += 1;
      const allowed = bucket.count <= max;
      return {
        allowed,
        limit: max,
        remaining: Math.max(0, max - bucket.count),
        retryAfterSeconds: Math.max(1, Math.ceil((bucket.resetAt - now) / 1000)),
        resetAt: bucket.resetAt,
      };
    },
    reset() {
      buckets.clear();
    },
    size() {
      return buckets.size;
    },
  };
}

type HeaderSource = { get(name: string): string | null } | Record<string, string | string[] | undefined>;

function readHeader(headers: HeaderSource, name: string): string | null {
  if (typeof (headers as { get?: unknown }).get === "function") {
    return (headers as { get(name: string): string | null }).get(name);
  }
  const value = (headers as Record<string, string | string[] | undefined>)[name.toLowerCase()];
  if (Array.isArray(value)) return value[0] ?? null;
  return value ?? null;
}

/** Client IP from x-forwarded-for (first entry), then x-real-ip, then a fallback (e.g. request.ip). */
export function clientIp(headers: HeaderSource, fallback?: string | null): string {
  const xff = readHeader(headers, "x-forwarded-for");
  const first = xff?.split(",")[0]?.trim();
  if (first) return first;
  const real = readHeader(headers, "x-real-ip")?.trim();
  if (real) return real;
  return fallback?.trim() || "unknown";
}

/* ------------------------------ API key auth ----------------------------- */

/** Constant-time string comparison (pure JS so it also runs on the Edge runtime). */
export function timingSafeEqualString(a: string, b: string): boolean {
  const enc = new TextEncoder();
  const x = enc.encode(a);
  const y = enc.encode(b);
  const len = Math.max(x.length, y.length);
  // Always walk the longer input so timing does not depend on where the first mismatch is.
  let diff = x.length ^ y.length;
  for (let i = 0; i < len; i += 1) {
    diff |= (x[i] ?? 0) ^ (y[i] ?? 0);
  }
  return diff === 0;
}

export type AuthResult = { ok: true } | { ok: false; status: 401 | 500; error: string };

/**
 * Validates an x-api-key value against WOLF_DEFENDER_API_KEY.
 * Fails closed: when the env var is unset or empty, every request is rejected with 500
 * (server misconfiguration) so a missing secret never silently opens the API.
 */
export function checkApiKey(provided: string | null | undefined, expected: string | null | undefined): AuthResult {
  if (!expected) {
    return { ok: false, status: 500, error: `Server misconfigured: ${API_KEY_ENV} is not set; API access is disabled.` };
  }
  if (!provided) return { ok: false, status: 401, error: `Missing ${API_KEY_HEADER} header` };
  if (!timingSafeEqualString(provided, expected)) return { ok: false, status: 401, error: "Invalid API key" };
  return { ok: true };
}

/** Paths under /api that require an API key. */
export const PROTECTED_API_PATHS = new Set(["/api/analyze", "/api/health"]);

export function isProtectedApiPath(pathname: string): boolean {
  const normalized = pathname.length > 1 ? pathname.replace(/\/+$/, "") : pathname;
  return PROTECTED_API_PATHS.has(normalized.toLowerCase());
}

export function readEnvApiKey(): string | undefined {
  const env = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env;
  return env?.[API_KEY_ENV];
}
