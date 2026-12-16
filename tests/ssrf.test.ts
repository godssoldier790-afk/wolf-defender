import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { isBlockedHostname, isBlockedIp, parseIpv6, ssrfReason } from "../src/lib/ssrf.ts";

describe("isBlockedIp", () => {
  const blocked = [
    "127.0.0.1", "127.1.2.3", "10.0.0.5", "172.16.0.1", "172.31.255.255", "192.168.1.1",
    "169.254.169.254", "169.254.1.1", "100.64.0.1", "100.127.255.254", "0.0.0.0", "224.0.0.1",
    "255.255.255.255", "::", "::1", "[::1]", "fe80::1", "fe80::1%eth0", "fc00::1", "fd00:ec2::254",
    "::ffff:127.0.0.1", "::ffff:10.1.2.3", "::ffff:169.254.169.254", "::ffff:7f00:1", "ff02::1",
    "64:ff9b::10.0.0.1", "2002:a00:1::", "not-an-ip",
  ];
  const allowed = ["8.8.8.8", "93.184.216.34", "172.32.0.1", "100.128.0.1", "2606:4700:4700::1111", "::ffff:8.8.8.8", "203.0.113.50"];
  for (const ip of blocked) it(`blocks ${ip}`, () => assert.equal(isBlockedIp(ip), true));
  for (const ip of allowed) it(`allows ${ip}`, () => assert.equal(isBlockedIp(ip), false));
});

describe("parseIpv6", () => {
  it("expands compressed and mapped forms", () => {
    assert.deepEqual(parseIpv6("::1"), [0, 0, 0, 0, 0, 0, 0, 1]);
    assert.deepEqual(parseIpv6("::ffff:127.0.0.1"), [0, 0, 0, 0, 0, 0xffff, 0x7f00, 1]);
    assert.equal(parseIpv6("1:2:3"), null);
  });
});

describe("hostname guards", () => {
  it("blocks metadata and private-use hostnames", () => {
    for (const host of ["metadata.google.internal", "metadata.google.internal.", "foo.internal", "printer.local", "localhost", "instance-data"]) {
      assert.equal(isBlockedHostname(host), true, host);
    }
    assert.equal(isBlockedHostname("example.com"), false);
    assert.ok(ssrfReason("http://metadata.google.internal/computeMetadata/v1/"));
    assert.ok(ssrfReason("http://[::ffff:169.254.169.254]/"));
    assert.equal(ssrfReason("https://example.com/"), null);
  });
});
