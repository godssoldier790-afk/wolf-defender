const BLOCKED_SCHEMES = new Set(["javascript", "data", "file", "blob"]);

/**
 * Hostnames that resolve to cloud metadata services or are reserved for private use.
 * Exact matches; see isBlockedHostname for suffix rules (.localhost, .internal, .local).
 */
const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "metadata",
  "metadata.google.internal",
  "metadata.goog",
  "instance-data",
  "instance-data.ec2.internal",
  "kubernetes.default",
  "kubernetes.default.svc",
]);

const BLOCKED_HOST_SUFFIXES = [".localhost", ".internal", ".local", ".home.arpa"];

export function schemeOf(raw: string): string {
  const trimmed = raw.trim();
  const idx = trimmed.indexOf(":");
  if (idx <= 0) return "";
  return trimmed.slice(0, idx).toLowerCase();
}

export function isBlockedScheme(raw: string): boolean {
  return BLOCKED_SCHEMES.has(schemeOf(raw));
}

function stripBrackets(ip: string): string {
  return ip.trim().toLowerCase().replace(/^\[/, "").replace(/\]$/, "");
}

function parseIpv4(v: string): number[] | null {
  if (!/^\d{1,3}(?:\.\d{1,3}){3}$/.test(v)) return null;
  const p = v.split(".").map((n) => Number(n));
  return p.some((n) => n > 255) ? null : p;
}

/** Expands an IPv6 address (optionally with a trailing dotted quad) to eight 16-bit groups. */
export function parseIpv6(input: string): number[] | null {
  let v = stripBrackets(input);
  const zone = v.indexOf("%");
  if (zone >= 0) v = v.slice(0, zone);
  if (!v.includes(":")) return null;
  const lastColon = v.lastIndexOf(":");
  const maybeV4 = v.slice(lastColon + 1);
  if (maybeV4.includes(".")) {
    const quad = parseIpv4(maybeV4);
    if (!quad) return null;
    const hi = ((quad[0] << 8) | quad[1]).toString(16);
    const lo = ((quad[2] << 8) | quad[3]).toString(16);
    v = `${v.slice(0, lastColon + 1)}${hi}:${lo}`;
  }
  const halves = v.split("::");
  if (halves.length > 2) return null;
  const toGroups = (s: string) => (s === "" ? [] : s.split(":"));
  const head = toGroups(halves[0]);
  const rest = halves.length === 2 ? toGroups(halves[1]) : [];
  if ([...head, ...rest].some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return null;
  const hex = (g: string) => parseInt(g, 16);
  if (halves.length === 2) {
    const fill = 8 - head.length - rest.length;
    if (fill < 1) return null;
    return [...head.map(hex), ...Array<number>(fill).fill(0), ...rest.map(hex)];
  }
  return head.length === 8 ? head.map(hex) : null;
}

function isBlockedIpv4(p: number[]): boolean {
  const [a, b, c] = p;
  if (a === 0) return true; // 0.0.0.0/8 "this network" / unspecified
  if (a === 10) return true; // RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
  if (a === 127) return true; // loopback
  if (a === 169 && b === 254) return true; // link-local incl. 169.254.169.254 metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
  if (a === 192 && b === 0 && c === 0) return true; // IETF protocol assignments (192.0.0.0/24)
  if (a === 192 && b === 168) return true; // RFC1918
  if (a >= 224) return true; // multicast 224/4, reserved 240/4, broadcast
  return false;
}

function isBlockedIpv6(g: number[]): boolean {
  const allZeroUntil = (n: number) => g.slice(0, n).every((x) => x === 0);
  if (allZeroUntil(8)) return true; // :: unspecified
  if (allZeroUntil(7) && g[7] === 1) return true; // ::1 loopback
  const embedded = [g[6] >> 8, g[6] & 0xff, g[7] >> 8, g[7] & 0xff];
  if (allZeroUntil(5) && g[5] === 0xffff) return isBlockedIpv4(embedded); // ::ffff:a.b.c.d mapped
  if (allZeroUntil(6)) return true; // deprecated IPv4-compatible ::a.b.c.d
  if (g[0] === 0x64 && g[1] === 0xff9b && g.slice(2, 6).every((x) => x === 0)) return isBlockedIpv4(embedded); // NAT64
  if ((g[0] & 0xfe00) === 0xfc00) return true; // fc00::/7 unique-local (incl. fd00:ec2::254 metadata)
  if ((g[0] & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
  if ((g[0] & 0xffc0) === 0xfec0) return true; // fec0::/10 deprecated site-local
  if ((g[0] & 0xff00) === 0xff00) return true; // ff00::/8 multicast
  if (g[0] === 0x2002) return isBlockedIpv4([g[1] >> 8, g[1] & 0xff, g[2] >> 8, g[2] & 0xff]); // 6to4
  return false;
}

/**
 * True when an IP address (v4 or v6, bracketed or not) must never be fetched:
 * private, loopback, link-local, CGNAT, unique-local, IPv4-mapped private, multicast,
 * unspecified, reserved, or cloud metadata. Unparseable input is blocked. Documentation ranges
 * (TEST-NET-1/2/3, 2001:db8::/32) are intentionally NOT blocked: a locked fixture treats them as
 * public-looking hosts, and they are not routable to internal services.
 */
export function isBlockedIp(ip: string): boolean {
  const v = stripBrackets(ip);
  const v4 = parseIpv4(v);
  if (v4) return isBlockedIpv4(v4);
  const v6 = parseIpv6(v);
  if (v6) return isBlockedIpv6(v6);
  return true;
}

export function isPrivateOrLocalIp(ip: string): boolean {
  const v = stripBrackets(ip);
  if (v === "localhost") return true;
  if (!isIpLiteral(v)) return false;
  return isBlockedIp(v);
}

export function isIpLiteral(hostname: string): boolean {
  const host = hostname.replace(/^\[/, "").replace(/\]$/, "");
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) return true;
  return host.includes(":");
}

/** Hostname-level block list: loopback names, metadata service names, private-use suffixes. */
export function isBlockedHostname(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/\.$/, "");
  if (BLOCKED_HOSTNAMES.has(host)) return true;
  return BLOCKED_HOST_SUFFIXES.some((suffix) => host.endsWith(suffix));
}

export function ssrfReason(input: string | URL): string | null {
  try {
    const url = typeof input === "string" ? new URL(input.includes(":") ? input : `https://${input}`) : input;
    const scheme = url.protocol.replace(":", "").toLowerCase();
    if (BLOCKED_SCHEMES.has(scheme)) return `Blocked scheme: ${scheme}:`;
    const host = url.hostname.toLowerCase().replace(/\.$/, "");
    if (host === "localhost" || host.endsWith(".localhost")) return "Blocked loopback hostname";
    if (isBlockedHostname(host)) return "Blocked metadata or private-use hostname";
    if (isIpLiteral(host) && isPrivateOrLocalIp(host)) {
      return "Blocked private, loopback, link-local, or metadata address";
    }
    return null;
  } catch {
    if (typeof input === "string" && isBlockedScheme(input)) {
      return `Blocked scheme: ${schemeOf(input)}:`;
    }
    return null;
  }
}
