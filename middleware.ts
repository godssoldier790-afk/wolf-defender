/**
 * Vercel Routing Middleware for /api/*.
 *
 * 1. Rate limit: 10 requests per minute per client IP (fixed window). Over the limit -> 429
 *    with Retry-After (seconds). The limiter is in-memory, so the limit is enforced PER EDGE
 *    INSTANCE, not globally; see server/security.ts. Vercel's built-in @vercel/firewall
 *    checkRateLimit needs a rule created in the Vercel dashboard first, so it is not used here.
 * 2. API key: /api/analyze and /api/health require x-api-key === WOLF_DEFENDER_API_KEY
 *    (constant-time compare). Missing/wrong key -> 401. Env var unset -> 500 (fail closed).
 *    The handlers re-check the key as defense in depth.
 */
import { next } from "@vercel/functions";
import {
  checkApiKey,
  clientIp,
  createRateLimiter,
  isProtectedApiPath,
  readEnvApiKey,
  API_KEY_HEADER,
  type RateLimiter,
} from "./server/security.ts";

export const config = { matcher: "/api/:path*" };

const limiter = createRateLimiter();

function json(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store", ...headers },
  });
}

/**
 * Pure decision function (exported for tests). Returns a Response to short-circuit the
 * request, or null to let it continue to the API handler.
 */
export function guardApiRequest(
  request: Request,
  deps: { limiter: RateLimiter; apiKey: string | undefined; now?: number },
): Response | null {
  const { pathname } = new URL(request.url);
  if (!pathname.startsWith("/api/") && pathname !== "/api") return null;

  const ip = clientIp(request.headers, (request as Request & { ip?: string }).ip);
  const rate = deps.limiter.check(ip, deps.now);
  const rateHeaders = {
    "X-RateLimit-Limit": String(rate.limit),
    "X-RateLimit-Remaining": String(rate.remaining),
    "X-RateLimit-Reset": String(Math.ceil(rate.resetAt / 1000)),
  };
  if (!rate.allowed) {
    return json(
      429,
      { error: "Too many requests", retryAfterSeconds: rate.retryAfterSeconds },
      { ...rateHeaders, "Retry-After": String(rate.retryAfterSeconds) },
    );
  }

  // CORS preflights carry no custom headers; let them through (still rate limited above).
  if (request.method !== "OPTIONS" && isProtectedApiPath(pathname)) {
    const auth = checkApiKey(request.headers.get(API_KEY_HEADER), deps.apiKey);
    if (!auth.ok) return json(auth.status, { error: auth.error }, rateHeaders);
  }
  return null;
}

export default function middleware(request: Request): Response {
  return guardApiRequest(request, { limiter, apiKey: readEnvApiKey() }) ?? next();
}
