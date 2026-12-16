import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { describe, it } from "node:test";
import {
  BlockedHopError,
  BodyTooLargeError,
  MAX_RESPONSE_BYTES,
  nodeTransport,
  readCappedBody,
  resolveAndAnalyze,
  resolveHostSafely,
  type DnsLookupAll,
  type HopRequest,
  type HopTransport,
} from "../server/resolve.ts";

const PUBLIC = "93.184.216.34";

function fakeDns(map: Record<string, string[]>): DnsLookupAll & { calls: string[] } {
  const calls: string[] = [];
  const fn = (async (host: string) => {
    calls.push(host);
    const ips = map[host];
    if (!ips) throw Object.assign(new Error(`getaddrinfo ENOTFOUND ${host}`), { code: "ENOTFOUND" });
    return ips.map((address) => ({ address, family: address.includes(":") ? 6 : 4 }));
  }) as DnsLookupAll & { calls: string[] };
  fn.calls = calls;
  return fn;
}

function recordingTransport(handler: (url: URL, init: HopRequest) => Response | Promise<Response>) {
  const calls: { url: string; init: HopRequest }[] = [];
  const transport: HopTransport = async (url, init) => {
    calls.push({ url: url.href, init });
    return handler(url, init);
  };
  return { transport, calls };
}

function streamOf(totalBytes: number, chunk = 64 * 1024) {
  let sent = 0;
  let cancelled = false;
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (sent >= totalBytes) {
        controller.close();
        return;
      }
      const n = Math.min(chunk, totalBytes - sent);
      sent += n;
      controller.enqueue(new Uint8Array(n).fill(0x61));
    },
    cancel() {
      cancelled = true;
    },
  });
  return { stream, state: () => ({ sent, cancelled }) };
}

describe("DNS rebinding guard", () => {
  for (const ip of ["127.0.0.1", "10.1.2.3", "169.254.169.254", "::1", "fd00:ec2::254", "::ffff:192.168.0.1", "100.64.0.9"]) {
    it(`rejects a hostname that resolves to ${ip}`, async () => {
      await assert.rejects(resolveHostSafely("evil.example", fakeDns({ "evil.example": [ip] })), (error: unknown) => {
        assert.ok(error instanceof BlockedHopError);
        assert.match((error as Error).message, /DNS rebinding guard/);
        return true;
      });
    });
  }

  it("rejects when ANY resolved address is private", async () => {
    await assert.rejects(resolveHostSafely("mixed.example", fakeDns({ "mixed.example": [PUBLIC, "10.0.0.1"] })), BlockedHopError);
  });

  it("allows a public address and returns it for pinning", async () => {
    const addrs = await resolveHostSafely("good.example", fakeDns({ "good.example": [PUBLIC] }));
    assert.deepEqual(addrs, [{ address: PUBLIC, family: 4 }]);
  });

  it("rejects metadata hostnames without a DNS query", async () => {
    const dns = fakeDns({});
    await assert.rejects(resolveHostSafely("metadata.google.internal", dns), BlockedHopError);
    assert.equal(dns.calls.length, 0);
  });

  it("resolveAndAnalyze never connects when DNS returns a private IP", async () => {
    const { transport, calls } = recordingTransport(() => new Response("x"));
    const report = await resolveAndAnalyze("https://rebind.example/", { lookup: fakeDns({ "rebind.example": ["127.0.0.1"] }), transport });
    assert.equal(calls.length, 0);
    assert.equal(report.hops[0]?.blocked, true);
    assert.match(report.hops[0]?.reason ?? "", /DNS rebinding guard/);
    assert.ok(report.blockedReason);
  });

  it("re-validates DNS on every redirect hop", async () => {
    const dns = fakeDns({ "start.example": [PUBLIC], "inner.example": ["169.254.169.254"] });
    const { transport, calls } = recordingTransport(() => new Response(null, { status: 302, headers: { location: "http://inner.example/latest/meta-data" } }));
    const report = await resolveAndAnalyze("https://start.example/", { lookup: dns, transport });
    assert.deepEqual(dns.calls, ["start.example", "inner.example"]);
    assert.equal(calls.length, 1);
    assert.equal(report.hops.length, 2);
    assert.equal(report.hops[1]?.blocked, true);
  });

  it("pins the connection to the validated IP for public hosts", async () => {
    const { transport, calls } = recordingTransport((_url, init) =>
      init.method === "HEAD" ? new Response(null, { status: 200, headers: { "content-type": "text/html" } }) : new Response("<title>ok</title>", { status: 200, headers: { "content-type": "text/html" } }),
    );
    const report = await resolveAndAnalyze("https://good.example/path", { lookup: fakeDns({ "good.example": [PUBLIC] }), transport });
    assert.equal(calls[0]?.url, "https://good.example/path");
    assert.deepEqual(calls[0]?.init.addresses, [{ address: PUBLIC, family: 4 }]);
    assert.equal(report.destination?.title, "ok");
    assert.equal(report.fetchSucceeded, true);
  });
});

describe("body size cap", () => {
  it("readCappedBody aborts and cancels a stream over 1 MB", async () => {
    const { stream, state } = streamOf(MAX_RESPONSE_BYTES + 200_000);
    const controller = new AbortController();
    await assert.rejects(readCappedBody(stream, MAX_RESPONSE_BYTES, controller), BodyTooLargeError);
    assert.equal(controller.signal.aborted, true);
    assert.equal(state().cancelled, true);
    assert.ok(state().sent < MAX_RESPONSE_BYTES + 200_000, "stopped reading early");
  });

  it("readCappedBody accepts a body of exactly 1 MB", async () => {
    const { stream } = streamOf(MAX_RESPONSE_BYTES);
    const buf = await readCappedBody(stream, MAX_RESPONSE_BYTES, new AbortController());
    assert.equal(buf.byteLength, MAX_RESPONSE_BYTES);
  });

  it("resolveAndAnalyze rejects the hop when the destination body exceeds 1 MB", async () => {
    let signal: AbortSignal | undefined;
    const big = streamOf(2 * MAX_RESPONSE_BYTES);
    const { transport } = recordingTransport((_url, init) => {
      signal = init.signal;
      return init.method === "HEAD" ? new Response(null, { status: 405 }) : new Response(big.stream, { status: 200 });
    });
    const report = await resolveAndAnalyze("https://big.example/", { lookup: fakeDns({ "big.example": [PUBLIC] }), transport });
    assert.equal(report.destination, null);
    assert.equal(report.hops[0]?.reason, "body-too-large");
    assert.ok(report.notes.some((n) => /exceeded 1048576 bytes/.test(n)));
    assert.equal(signal?.aborted, true);
    assert.equal(big.state().cancelled, true);
  });

  it("rejects early when Content-Length declares more than 1 MB", async () => {
    const { transport } = recordingTransport(() => new Response("small", { status: 200, headers: { "content-length": String(5 * MAX_RESPONSE_BYTES) } }));
    const report = await resolveAndAnalyze("https://liar.example/", { lookup: fakeDns({ "liar.example": [PUBLIC] }), transport });
    assert.equal(report.hops[0]?.reason, "body-too-large");
  });
});

describe("per-hop timeout", () => {
  it("aborts a hop that never responds", async () => {
    const transport: HopTransport = (_url, init) =>
      new Promise((_resolve, reject) => {
        init.signal.addEventListener("abort", () => reject(init.signal.reason), { once: true });
      });
    const t0 = Date.now();
    const report = await resolveAndAnalyze("https://slow.example/", { lookup: fakeDns({ "slow.example": [PUBLIC] }), transport, hopTimeoutMs: 50 });
    assert.ok(Date.now() - t0 < 2_000);
    assert.equal(report.hops[0]?.reason, "timeout");
    assert.ok(report.notes.some((n) => /timed out after 50 ms/.test(n)));
  });

  it("times out a hanging DNS lookup too", async () => {
    const lookup: DnsLookupAll = () => new Promise(() => {});
    const report = await resolveAndAnalyze("https://hang.example/", { lookup, transport: async () => new Response("x"), hopTimeoutMs: 50 });
    assert.equal(report.hops[0]?.reason, "timeout");
  });
});

describe("nodeTransport (local loopback server, no external network)", () => {
  it("connects to the pinned IP while sending the original Host header", async () => {
    let seenHost: string | undefined;
    const server = http.createServer((req, res) => {
      seenHost = req.headers.host;
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("pinned");
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const { port } = server.address() as AddressInfo;
    try {
      // "pinned.test" does not exist in DNS; the request only succeeds because lookup is pinned.
      const res = await nodeTransport(new URL(`http://pinned.test:${port}/x`), {
        method: "GET",
        headers: {},
        signal: AbortSignal.timeout(5_000),
        addresses: [{ address: "127.0.0.1", family: 4 }],
      });
      assert.equal(res.status, 200);
      assert.equal(await res.text(), "pinned");
      assert.equal(seenHost, `pinned.test:${port}`);
    } finally {
      server.close();
    }
  });

  it("refuses to connect without validated addresses", async () => {
    await assert.rejects(
      nodeTransport(new URL("http://x.test/"), { method: "GET", headers: {}, signal: AbortSignal.timeout(1_000), addresses: [] }),
      BlockedHopError,
    );
  });
});
