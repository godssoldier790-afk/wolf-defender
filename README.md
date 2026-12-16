# WOLF DEFENDER

Defensive malicious-link tracker. Paste a URL. Wolf Defender resolves the redirect chain without executing JavaScript, inspects the destination, and scores risk.

This is a protection tool. It does **not** generate phishing pages, tracking pixels, malware droppers, or covert victim telemetry.

## What it shows

- Original URL and final destination
- Redirect hop timeline
- Suspicious indicators (typosquat, homograph, login bait, multi-domain hops, shorteners, IP-literal hosts)
- Threat-intel matches from bundled lists
- Risk `0–100` with band `LOW` / `GUARDED` / `MEDIUM` / `HIGH` / `CRITICAL`
- Confidence `0–100` and a plain-language recommendation

## Risk bands

| Score | Band | Recommendation |
| --- | --- | --- |
| 0–19 | LOW | No strong indicators found. Insufficient evidence to determine whether this URL is safe. |
| 20–39 | GUARDED | Review indicators before continuing. |
| 40–59 | MEDIUM | Proceed with caution. Verify the final domain yourself. |
| 60–79 | HIGH | Do not enter credentials or personal information. |
| 80–100 | CRITICAL | Do not visit. |

## Safe resolution rules

- Hop cap: 8
- HEAD, then GET fallback. Headers plus a small body peek for form keywords
- No JavaScript execution and no headless browser
- SSRF guard: loopback, RFC1918, link-local, ULA, cloud metadata (`169.254.169.254`)
- Rejected schemes: `javascript:`, `data:`, `file:`, `blob:`
- DNS-rebinding guard with IP pinning on every hop
- 10 s per-hop timeout and a 1 MB response-size cap

## Security

Three layers protect the API. All of them are covered by `npm test`.

### 1. Edge rate limiting (`middleware.ts`)

Vercel Routing Middleware runs on every `/api/*` request (`config.matcher = "/api/:path*"`) and allows **10 requests per minute per client IP** (fixed window). The IP comes from `x-forwarded-for`, then `x-real-ip`. Over the limit you get `429 Too Many Requests` with a `Retry-After` header (seconds) plus `X-RateLimit-*` headers. Rate limiting runs before auth, so it also slows down key guessing.

The counters live **in memory per edge instance**, so the limit is best-effort, not global across regions or instances. For a hard global limit, add a Vercel Firewall rate-limit rule as well. `@vercel/firewall`'s `checkRateLimit` needs a rule ID created in the dashboard first, so it isn't wired in here. The local Express server (`npm run dev`) applies the same limiter.

### 2. API key (`WOLF_DEFENDER_API_KEY`)

`POST /api/analyze` and `GET /api/health` require an `x-api-key` header that matches the `WOLF_DEFENDER_API_KEY` environment variable. The comparison is constant-time.

| Situation | Response |
| --- | --- |
| Header missing | `401 {"error":"Missing x-api-key header"}` |
| Wrong key | `401 {"error":"Invalid API key"}` |
| `WOLF_DEFENDER_API_KEY` not set on the server | `500`, **fail closed**: the API stays disabled until the key is configured |

The middleware enforces the key, and each handler (`api/analyze.ts`, `api/health.ts`, `server/index.ts`) checks it again. CORS preflight (`OPTIONS`) requests pass without a key.

Set the key in **Vercel → Project → Settings → Environment Variables** (Production and Preview), or with `vercel env add WOLF_DEFENDER_API_KEY`. For local dev, export it before `npm run dev`. It is deliberately **not** in `vercel.json`: the `env` / `build.env` keys there are deprecated, and a secret committed to the repo would be public.

```bash
curl -H "x-api-key: $WOLF_DEFENDER_API_KEY" https://<your-app>.vercel.app/api/health
```

> The browser UI does not send a key, because a key shipped in the client bundle would be public. Without one, the hosted UI's live resolver gets a 401 and falls back to static heuristics. To get live results in the UI, put an authenticated server-side proxy (or user login) in front of the API.

### 3. Resolver hardening (`server/resolve.ts`)

- **Body cap**: response bodies are read through a stream reader with a byte counter. Once more than **1 MB (1,048,576 bytes)** arrives, the hop is aborted and rejected. A larger `Content-Length` is rejected before any reading starts.
- **Per-hop timeout**: each hop (DNS, connect, headers, and body) has a hard **10 s** budget from `AbortSignal.timeout(10000)`, combined with the size-cap abort via `AbortSignal.any`.
- **DNS rebinding protection**: before every request, including each redirect hop and the GET fallback, the hostname is resolved with `dns.promises.lookup(host, { all: true })`. The hop is rejected if **any** address is private (RFC1918), loopback, link-local, CGNAT (100.64/10), unique-local IPv6 (fc00::/7), IPv4-mapped/NAT64/6to4 private, multicast, unspecified, or a cloud metadata address (169.254.169.254, fd00:ec2::254). Metadata and private-use hostnames such as `metadata.google.internal`, `*.internal`, `*.local`, and `*.localhost` are blocked without a lookup.
- **IP pinning**: the connection uses node `http`/`https` with a custom `lookup` that only returns the addresses that were just validated, so a second DNS answer can't swap in a private IP. The URL keeps the original hostname, so the `Host` header, TLS SNI, and certificate validation all still use the original hostname.

The IP checks live in `src/lib/ssrf.ts` (`isBlockedIp`, `isBlockedHostname`) and are shared with the static analyzer.

## Stack

Vite, React 19, TypeScript, Tailwind v4.

Same visual quality bar as [Tinybar](https://github.com/godssoldier790-afk/tinybar): dark surface, mono tabular stats, semantic color rail. Palette is iron / signal crimson / frost.

## Run locally

```bash
npm install
npm test
npm run dev
```

Vite on `:5173`, Express analyzer on `:8787`. Paste a link or use one of the sample chips.

## Deploy on Vercel

Repo-side settings are in `vercel.json` (Vite build → `dist`, SPA rewrite, `/api/*` serverless).

1. Open https://vercel.com/new
2. Import **godssoldier790-afk/wolf-defender**
3. Framework Preset: **Vite**
4. Build Command: `npx vite build`
5. Output Directory: `dist`
6. Install Command: `npm install`
7. Environment Variables: add `WOLF_DEFENDER_API_KEY` (see [Security](#security))
8. Deploy

`POST /api/analyze` and `GET /api/health` are serverless wrappers around the same hop follower. If the API is down, the UI falls back to static heuristics.

## Tests

```bash
npm test
```

Locked fixtures live in `src/lib/fixtures.ts`.

## Logo

Header and Scanner try `/logo.jpg` and fall back to `public/wolf-mark.svg`.

## Limits

Not a full sandbox, not a commercial threat-intel subscription, and not legal proof. A LOW score means *no strong indicators were found*, not *this URL is safe*.
