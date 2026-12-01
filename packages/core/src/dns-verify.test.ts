import { describe, expect, it } from "vitest";
import { verifyDomainDns } from "./index.ts";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/dns-json" },
  });
}

describe("@tower/core DNS verification via Cloudflare DoH", () => {
  it("verifies MX, SPF, DKIM, and DMARC when all records match", async () => {
    const requestedUrls: string[] = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const url =
        typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      requestedUrls.push(url);
      expect(new Headers(init?.headers).get("accept")).toBe("application/dns-json");

      const parsed = new URL(url);
      const name = parsed.searchParams.get("name");
      const type = parsed.searchParams.get("type");

      if (name === "example.com" && type === "MX") {
        return jsonResponse({
          Status: 0,
          Answer: [{ name: "example.com.", type: 15, data: "10 route1.mx.cloudflare.net." }],
        });
      }
      if (name === "example.com" && type === "TXT") {
        return jsonResponse({
          Status: 0,
          Answer: [
            { name: "example.com.", type: 16, data: '"google-site-verification=abc123"' },
            {
              name: "example.com.",
              type: 16,
              data: '"v=spf1 include:_spf.mx.cloudflare.net ~all"',
            },
          ],
        });
      }
      if (name === "s2026._domainkey.example.com" && type === "TXT") {
        return jsonResponse({
          Status: 0,
          Answer: [
            {
              name: "s2026._domainkey.example.com.",
              type: 16,
              data: '"v=DKIM1; k=rsa; " "p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC"',
            },
          ],
        });
      }
      if (name === "_dmarc.example.com" && type === "TXT") {
        return jsonResponse({
          Status: 0,
          Answer: [
            {
              name: "_dmarc.example.com.",
              type: 16,
              data: '"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"',
            },
          ],
        });
      }
      return jsonResponse({ Status: 3 });
    };

    const result = await verifyDomainDns("Example.COM.", {
      dkimSelector: "s2026",
      expectedMxHost: "route1.mx.cloudflare.net",
      fetchImpl: mockFetch,
      domainId: "dom_123",
    });

    expect(requestedUrls).toHaveLength(4);
    expect(result.domainId).toBe("dom_123");
    expect(result.domain).toBe("example.com");
    expect(result.status).toBe("active");
    expect(result.inboundEnabled).toBe(true);
    expect(result.outboundEnabled).toBe(true);
    expect(result.mx).toBe("verified");
    expect(result.spf).toBe("verified");
    expect(result.dkim).toBe("verified");
    expect(result.dmarc).toBe("verified");
    expect(result.records).toHaveLength(4);
    expect(
      result.records.find((r) => r.name === "s2026._domainkey.example.com")?.observedValues,
    ).toEqual(["v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC"]);
    expect(result.lastCheckedAt).toBeTruthy();
    expect(Number.isFinite(Date.parse(result.lastCheckedAt ?? ""))).toBe(true);
  });

  it("reports missing when DNS returns NXDOMAIN or empty answers", async () => {
    const mockFetch: typeof fetch = async () => jsonResponse({ Status: 3 });

    const result = await verifyDomainDns("missing.example", {
      fetchImpl: mockFetch,
    });

    expect(result.mx).toBe("missing");
    expect(result.spf).toBe("missing");
    expect(result.dkim).toBe("missing");
    expect(result.dmarc).toBe("missing");
    expect(result.status).toBe("pending");
    expect(result.inboundEnabled).toBe(false);
    expect(result.outboundEnabled).toBe(false);
    for (const rec of result.records) {
      expect(rec.state).toBe("missing");
      expect(rec.observedValues).toEqual([]);
    }
  });

  it("reports mismatch when records exist but do not match expected values", async () => {
    const mockFetch: typeof fetch = async (input) => {
      const parsed = new URL(typeof input === "string" ? input : input.toString());
      const name = parsed.searchParams.get("name");
      const type = parsed.searchParams.get("type");

      if (type === "MX") {
        return jsonResponse({
          Status: 0,
          Answer: [{ type: 15, data: "10 wrong-mx.otherprovider.net." }],
        });
      }
      if (name === "mismatch.example" && type === "TXT") {
        // Two SPF records violate RFC 7208
        return jsonResponse({
          Status: 0,
          Answer: [
            { type: 16, data: '"v=spf1 include:a.example ~all"' },
            { type: 16, data: '"v=spf1 include:b.example ~all"' },
          ],
        });
      }
      if (name === "tower._domainkey.mismatch.example") {
        return jsonResponse({
          Status: 0,
          Answer: [{ type: 16, data: '"not-a-dkim-record"' }],
        });
      }
      if (name === "_dmarc.mismatch.example") {
        return jsonResponse({
          Status: 0,
          Answer: [{ type: 16, data: '"v=DMARC2; p=none"' }],
        });
      }
      return jsonResponse({ Status: 0, Answer: [] });
    };

    const result = await verifyDomainDns("mismatch.example", {
      expectedMxHost: "route1.mx.cloudflare.net",
      fetchImpl: mockFetch,
    });

    expect(result.mx).toBe("mismatch");
    expect(result.spf).toBe("mismatch");
    expect(result.dkim).toBe("mismatch");
    expect(result.dmarc).toBe("mismatch");
    expect(result.records.every((r) => r.observedValues.length > 0)).toBe(true);
  });

  it("handles network errors, HTTP failures, SERVFAIL, and timeouts gracefully as pending", async () => {
    let callCount = 0;
    const mockFetch: typeof fetch = async () => {
      callCount += 1;
      if (callCount === 1) {
        throw new Error("Simulated network timeout");
      }
      if (callCount === 2) {
        return new Response("upstream unavailable", { status: 503 });
      }
      if (callCount === 3) {
        return jsonResponse({ Status: 2 }); // SERVFAIL
      }
      return new Response("not-json", { status: 200 });
    };

    const result = await verifyDomainDns("flaky.example", {
      fetchImpl: mockFetch,
      timeoutMs: 1000,
    });

    expect(result.mx).toBe("pending");
    expect(result.spf).toBe("pending");
    expect(result.dkim).toBe("pending");
    expect(result.dmarc).toBe("pending");
    expect(result.status).toBe("pending");
    expect(result.lastCheckedAt).toBeTruthy();
  });

  it("auto-detects Cloudflare Email Service DKIM selector (cf2024-1) when default tower selector is absent", async () => {
    const mockFetch: typeof fetch = async (input) => {
      const parsed = new URL(typeof input === "string" ? input : input.toString());
      const name = parsed.searchParams.get("name");
      const type = parsed.searchParams.get("type");
      if (name === "flycockpit.app" && type === "MX") {
        return jsonResponse({
          Status: 0,
          Answer: [{ type: 15, data: "15 route2.mx.cloudflare.net." }],
        });
      }
      if (name === "flycockpit.app" && type === "TXT") {
        return jsonResponse({
          Status: 0,
          Answer: [{ type: 16, data: '"v=spf1 include:_spf.mx.cloudflare.net ~all"' }],
        });
      }
      if (name === "cf2024-1._domainkey.flycockpit.app" && type === "TXT") {
        return jsonResponse({
          Status: 0,
          Answer: [
            { type: 16, data: '"v=DKIM1; h=sha256; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"' },
          ],
        });
      }
      if (name === "_dmarc.flycockpit.app" && type === "TXT") {
        return jsonResponse({
          Status: 0,
          Answer: [{ type: 16, data: '"v=DMARC1; p=quarantine; rua=mailto:dmarc@flycockpit.app"' }],
        });
      }
      return jsonResponse({ Status: 3 });
    };

    const result = await verifyDomainDns("flycockpit.app", { fetchImpl: mockFetch });
    expect(result.mx).toBe("verified");
    expect(result.spf).toBe("verified");
    expect(result.dkim).toBe("verified");
    expect(result.dmarc).toBe("verified");
    expect(result.records.find((r) => r.name === "cf2024-1._domainkey.flycockpit.app")?.state).toBe(
      "verified",
    );
  });
});
