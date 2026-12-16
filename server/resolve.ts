import { lookup as dnsLookup } from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import { isIP, type LookupFunction } from "node:net";
import { Readable } from "node:stream";
import { analyzeStatic } from "../src/lib/analyze.ts";
import { isBlockedHostname, isBlockedIp, ssrfReason } from "../src/lib/ssrf.ts";
import type { DestinationPeek, RedirectHop, ScanReport } from "../src/lib/types.ts";
import { executableHint, parseUrl, registrableDomain } from "../src/lib/url.ts";

const MAX_HOPS = 8;
/** Hard per-hop budget (DNS + connect + headers + body), enforced with AbortSignal.timeout. */
export const HOP_TIMEOUT_MS = 10_000;
/** Hard cap on bytes read from any response body; the hop is aborted and rejected beyond this. */
export const MAX_RESPONSE_BYTES = 1_048_576;
/** How much of the (capped) body is decoded for the destination peek. */
const PEEK_BYTES = 64_000;
const UA = "WolfDefender/1.0 (+defensive-url-scanner; no-js)";

export interface ResolvedAddress {
  address: string;
  family: number;
}
export type DnsLookupAll = (hostname: string) => Promise<ResolvedAddress[]>;
export interface HopRequest {
  method: "HEAD" | "GET";
  headers: Record<string, string>;
  signal: AbortSignal;
  /** Pre-validated addresses the connection must be pinned to. */
  addresses: ResolvedAddress[];
}
export type HopTransport = (url: URL, init: HopRequest) => Promise<Response>;
export interface ResolverDeps {
  lookup?: DnsLookupAll;
  transport?: HopTransport;
  hopTimeoutMs?: number;
  maxBodyBytes?: number;
}

export class BlockedHopError extends Error {
  name = "BlockedHopError";
}

export class BodyTooLargeError extends Error {
  name = "BodyTooLargeError";
  constructor(limit: number) {
    super(`Response body exceeded ${limit} bytes; hop aborted.`);
  }
}

const defaultLookup: DnsLookupAll = (hostname) => dnsLookup(hostname, { all: true, verbatim: true });

function bareHost(hostname: string): string {
  return hostname.replace(/^\[/, "").replace(/\]$/, "").replace(/\.$/, "").toLowerCase();
}

function raceAbort<T>(promise: Promise<T>, signal?: AbortSignal): Promise<T> {
  if (!signal) return promise;
  if (signal.aborted) return Promise.reject(signal.reason);
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(signal.reason);
    signal.addEventListener("abort", onAbort, { once: true });
    promise.then(
      (value) => {
        signal.removeEventListener("abort", onAbort);
        resolve(value);
      },
      (error: unknown) => {
        signal.removeEventListener("abort", onAbort);
        reject(error);
      },
    );
  });
}

/** AbortSignal.any when available, otherwise a manual fan-in. */
export function anySignal(signals: AbortSignal[]): AbortSignal {
  const native = (AbortSignal as unknown as { any?: (s: AbortSignal[]) => AbortSignal }).any;
  if (typeof native === "function") return native.call(AbortSignal, signals);
  const controller = new AbortController();
  for (const signal of signals) {
    if (signal.aborted) {
      controller.abort(signal.reason);
      break;
    }
    signal.addEventListener("abort", () => controller.abort(signal.reason), { once: true });
  }
  return controller.signal;
}

/**
 * DNS rebinding guard. Resolves every address for the hostname and rejects the hop if ANY of
 * them is private, loopback, link-local, CGNAT, ULA, mapped-private, multicast, unspecified,
 * or metadata. Returns the validated addresses so the connection can be pinned to them.
 */
export async function resolveHostSafely(
  hostname: string,
  lookup: DnsLookupAll = defaultLookup,
  signal?: AbortSignal,
): Promise<ResolvedAddress[]> {
  const host = bareHost(hostname);
  if (!host) throw new BlockedHopError("Blocked hop: empty hostname");
  if (isBlockedHostname(host)) throw new BlockedHopError(`Blocked hop: ${host} is a metadata or private-use hostname`);
  const family = isIP(host);
  if (family) {
    if (isBlockedIp(host)) throw new BlockedHopError(`Blocked hop: ${host} is a private or reserved address`);
    return [{ address: host, family }];
  }
  const addresses = await raceAbort(lookup(host), signal);
  if (!addresses.length) throw new Error(`DNS lookup for ${host} returned no addresses`);
  const bad = addresses.find((entry) => isBlockedIp(entry.address));
  if (bad) {
    throw new BlockedHopError(
      `DNS rebinding guard: ${host} resolved to blocked address ${bad.address}; hop rejected`,
    );
  }
  return addresses;
}

/** A dns.lookup replacement that only ever returns the pre-validated addresses (IP pinning). */
export function pinnedLookup(addresses: ResolvedAddress[]): LookupFunction {
  const lookup = (
    _hostname: string,
    options: { all?: boolean } | undefined,
    callback: (error: NodeJS.ErrnoException | null, address: string | ResolvedAddress[], family?: number) => void,
  ) => {
    if (options?.all) callback(null, addresses.map((entry) => ({ ...entry })));
    else callback(null, addresses[0].address, addresses[0].family);
  };
  return lookup as unknown as LookupFunction;
}

/**
 * Default transport: node http/https with the socket pinned to the validated IPs via
 * lookup. The URL keeps the original hostname, so the Host header, TLS SNI (servername),
 * and certificate validation all use the original hostname, never the raw IP.
 */
export const nodeTransport: HopTransport = (url, init) =>
  new Promise<Response>((resolve, reject) => {
    const isHttps = url.protocol === "https:";
    if (!isHttps && url.protocol !== "http:") {
      reject(new BlockedHopError(`Blocked hop: unsupported scheme ${url.protocol}`));
      return;
    }
    if (!init.addresses.length) {
      reject(new BlockedHopError("Blocked hop: no validated address to connect to"));
      return;
    }
    const hostname = url.hostname.replace(/^\[/, "").replace(/\]$/, "");
    const options: https.RequestOptions = {
      protocol: url.protocol,
      hostname,
      port: url.port || undefined,
      path: `${url.pathname}${url.search}`,
      method: init.method,
      headers: { ...init.headers, Host: url.host },
      lookup: pinnedLookup(init.addresses),
      signal: init.signal,
      agent: false,
    };
    if (isHttps && !isIP(hostname)) {
      options.servername = hostname;
      options.rejectUnauthorized = true;
    }
    const req = (isHttps ? https : http).request(options, (res) => {
      const status = res.statusCode ?? 0;
      if (status < 200 || status > 599) {
        res.destroy();
        reject(new Error(`Unsupported HTTP status ${status}`));
        return;
      }
      const headers = new Headers();
      for (const [key, value] of Object.entries(res.headers)) {
        if (value === undefined) continue;
        try {
          if (Array.isArray(value)) for (const v of value) headers.append(key, v);
          else headers.set(key, value);
        } catch {
          // Skip header values the Fetch API rejects.
        }
      }
      const nullBody = init.method === "HEAD" || status === 204 || status === 205 || status === 304;
      if (nullBody) {
        res.resume();
        resolve(new Response(null, { status, headers }));
        return;
      }
      const body = Readable.toWeb(res) as unknown as ReadableStream<Uint8Array>;
      resolve(new Response(body, { status, headers }));
    });
    req.on("error", reject);
    req.end();
  });

/**
 * Reads a body through a stream reader with a byte counter. Once more than maxBytes have
 * arrived it aborts the controller (tearing down the connection), cancels the reader, and
 * throws BodyTooLargeError.
 */
export async function readCappedBody(
  body: ReadableStream<Uint8Array> | null,
  maxBytes: number = MAX_RESPONSE_BYTES,
  controller?: AbortController,
): Promise<Uint8Array> {
  if (!body) return new Uint8Array(0);
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      const error = new BodyTooLargeError(maxBytes);
      controller?.abort(error);
      await reader.cancel(error).catch(() => undefined);
      throw error;
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

async function fetchHop(url: URL, method: "HEAD" | "GET", signal: AbortSignal, deps: ResolverDeps): Promise<Response> {
  const reason = ssrfReason(url);
  if (reason) throw new BlockedHopError(reason);
  // Re-resolve and re-validate on EVERY request (initial, fallback GET, and each redirect hop).
  const addresses = await resolveHostSafely(url.hostname, deps.lookup ?? defaultLookup, signal);
  const transport = deps.transport ?? nodeTransport;
  return transport(url, {
    method,
    signal,
    addresses,
    headers: {
      "User-Agent": UA,
      Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      "Accept-Language": "en-US,en;q=0.8",
      "Accept-Encoding": "identity",
    },
  });
}

function describeError(error: unknown, signal: AbortSignal, timeoutMs: number): string {
  const reason: unknown = signal.aborted ? signal.reason : null;
  if (reason instanceof BodyTooLargeError) return reason.message;
  if (reason instanceof Error && reason.name === "TimeoutError") {
    return `Hop timed out after ${timeoutMs} ms; aborted.`;
  }
  if (error instanceof Error && error.name === "TimeoutError") return `Hop timed out after ${timeoutMs} ms; aborted.`;
  return error instanceof Error ? error.message : "Fetch failed";
}

function peekBody(text: string, url: URL, contentType: string | null, status: number | null): DestinationPeek {
  const lower = text.toLowerCase();
  return {
    inspected: true,
    title: /<title[^>]*>([^<]{1,180})<\/title>/i.exec(text)?.[1]?.trim() ?? null,
    status,
    contentType,
    bytesRead: text.length,
    loginFormDetected:
      /type\s*=\s*["']password["']/.test(lower) ||
      /<form[^>]*(login|signin|sign-in)/.test(lower) ||
      /name\s*=\s*["'](password|passwd|pass)["']/.test(lower),
    executableHint: executableHint(url, contentType),
    obfuscatedJs: /eval\s*\(|fromcharcode|unescape\s*\(|atob\s*\(/.test(lower),
  };
}

export async function resolveAndAnalyze(raw: string, deps: ResolverDeps = {}): Promise<ScanReport> {
  const hopTimeoutMs = deps.hopTimeoutMs ?? HOP_TIMEOUT_MS;
  const maxBodyBytes = deps.maxBodyBytes ?? MAX_RESPONSE_BYTES;
  const start = parseUrl(raw);
  if (!start) return analyzeStatic(raw, { fetchAttempted: false, fetchSucceeded: false });

  const blocked = ssrfReason(start.href);
  if (blocked) {
    return analyzeStatic(raw, {
      fetchAttempted: false,
      fetchSucceeded: false,
      blockedReason: blocked,
      notes: [blocked],
    });
  }

  const hops: RedirectHop[] = [];
  const notes: string[] = [];
  let current = new URL(start.href);
  let destination: DestinationPeek | null = null;
  let fetchSucceeded = false;
  let blockedReason: string | undefined;

  const pushBlocked = (i: number, reason: string, timingMs: number) => {
    notes.push(reason);
    blockedReason = blockedReason ?? reason;
    hops.push({
      index: i,
      url: current.href,
      host: current.hostname,
      registrableDomain: registrableDomain(current.hostname),
      status: null,
      method: "SYNTHETIC",
      location: null,
      timingMs,
      blocked: true,
      reason,
    });
  };

  for (let i = 0; i < MAX_HOPS; i += 1) {
    const reason = ssrfReason(current);
    if (reason) {
      pushBlocked(i, reason, 0);
      break;
    }

    // One budget per hop: a hard timeout plus a controller the body-size cap can trip.
    const sizeController = new AbortController();
    const hopSignal = anySignal([AbortSignal.timeout(hopTimeoutMs), sizeController.signal]);

    const t0 = Date.now();
    let response: Response | null = null;
    let method: "HEAD" | "GET" = "HEAD";
    try {
      response = await fetchHop(current, "HEAD", hopSignal, deps);
      if (response.status === 405 || response.status === 501 || response.status === 403) {
        method = "GET";
        response = await fetchHop(current, "GET", hopSignal, deps);
      }
    } catch (first) {
      let failure: unknown = first;
      response = null;
      if (!(first instanceof BlockedHopError) && !hopSignal.aborted) {
        try {
          method = "GET";
          response = await fetchHop(current, "GET", hopSignal, deps);
          failure = null;
        } catch (inner) {
          failure = inner;
        }
      }
      if (failure) {
        if (failure instanceof BlockedHopError) {
          pushBlocked(i, failure.message, Date.now() - t0);
          break;
        }
        notes.push(describeError(failure, hopSignal, hopTimeoutMs));
        hops.push({
          index: i,
          url: current.href,
          host: current.hostname,
          registrableDomain: registrableDomain(current.hostname),
          status: null,
          method,
          location: null,
          timingMs: Date.now() - t0,
          blocked: false,
          reason: hopSignal.aborted ? "timeout" : "fetch-failed",
        });
        break;
      }
    }

    if (!response) break;
    fetchSucceeded = true;
    const location = response.headers.get("location");
    const hop: RedirectHop = {
      index: i,
      url: current.href,
      host: current.hostname,
      registrableDomain: registrableDomain(current.hostname),
      status: response.status,
      method,
      location,
      timingMs: Date.now() - t0,
      blocked: false,
    };
    hops.push(hop);

    if (location && response.status >= 300 && response.status < 400) {
      await response.body?.cancel().catch(() => undefined);
      try {
        current = new URL(location, current);
        continue;
      } catch {
        notes.push(`Unparseable redirect location: ${location}`);
        break;
      }
    }

    try {
      const getRes = method === "GET" ? response : await fetchHop(current, "GET", hopSignal, deps);
      const contentType = getRes.headers.get("content-type");
      const declared = Number(getRes.headers.get("content-length") ?? "");
      if (Number.isFinite(declared) && declared > maxBodyBytes) {
        const error = new BodyTooLargeError(maxBodyBytes);
        sizeController.abort(error);
        await getRes.body?.cancel(error).catch(() => undefined);
        throw error;
      }
      const buf = await readCappedBody(getRes.body, maxBodyBytes, sizeController);
      const text = new TextDecoder("utf-8", { fatal: false }).decode(buf.subarray(0, PEEK_BYTES));
      destination = peekBody(text, current, contentType, getRes.status);
    } catch (error) {
      if (error instanceof BlockedHopError) {
        hop.blocked = true;
        hop.reason = error.message;
        blockedReason = blockedReason ?? error.message;
        notes.push(error.message);
      } else {
        const message = describeError(error, hopSignal, hopTimeoutMs);
        hop.reason = error instanceof BodyTooLargeError ? "body-too-large" : hopSignal.aborted ? "timeout" : hop.reason;
        notes.push(message);
      }
    }
    break;
  }

  if (hops.length >= MAX_HOPS) {
    notes.push("Redirect hop limit reached (8).");
    const last = hops[hops.length - 1];
    if (last) last.reason = last.reason ?? "hop-limit";
  }

  return analyzeStatic(raw, {
    hops,
    destination,
    fetchAttempted: true,
    fetchSucceeded,
    notes,
    ...(blockedReason ? { blockedReason } : {}),
  });
}
