import { describe, expect, it } from "vitest";
import { computeCloudflareMxConflictHash, provisionCloudflareDomainDns } from "./index.ts";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("@tower/core Cloudflare DNS & Email Routing provisioner", () => {
  it("blocks mutation and reports conflict + conflictHash when non-Cloudflare MX records exist and acknowledgeConflict is not true", async () => {
    const calls: Array<{ method: string; url: string }> = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const method = (init?.method ?? "GET").toUpperCase();
      calls.push({ method, url });

      if (
        method === "GET" &&
        url === "https://api.cloudflare.com/client/v4/zones?name=example.com"
      ) {
        return jsonResponse({
          success: true,
          result: [{ id: "zone_123", name: "example.com", account: { id: "acct_1" } }],
        });
      }

      if (
        method === "GET" &&
        url === "https://api.cloudflare.com/client/v4/zones/zone_123/dns_records?per_page=100"
      ) {
        return jsonResponse({
          success: true,
          result: [
            {
              id: "rec_mx_google",
              type: "MX",
              name: "example.com",
              content: "aspmx.l.google.com",
              priority: 1,
            },
            {
              id: "rec_txt_other",
              type: "TXT",
              name: "example.com",
              content: "google-site-verification=abc",
            },
          ],
        });
      }

      throw new Error(`Unexpected mutation or API call during conflict check: ${method} ${url}`);
    };

    const result = await provisionCloudflareDomainDns({
      domain: "Example.COM.",
      apiToken: "cf-test-token",
      accountId: "acct_1",
      fetchImpl: mockFetch,
    });

    expect(result.status).toBe("conflict");
    expect(result.zoneId).toBe("zone_123");
    expect(result.createdRecords).toEqual([]);
    expect(result.conflicts).toEqual([
      {
        id: "rec_mx_google",
        type: "MX",
        name: "example.com",
        content: "aspmx.l.google.com",
        priority: 1,
      },
    ]);
    expect(result.conflictHash).toBe(await computeCloudflareMxConflictHash(result.conflicts));
    expect(result.priorRecords).toHaveLength(2);
    expect(result.message).toContain("acknowledgeConflict: true");
    expect(result.message).toContain("conflictHash");
    // Proves zero POST/PUT/DELETE mutations occurred
    expect(calls.every((c) => c.method === "GET")).toBe(true);
  });

  it("provisions SPF, DMARC, DKIM, snapshots before mutation, enables Email Routing before deleting conflicting MX when conflictHash matches", async () => {
    const events: string[] = [];
    const calls: Array<{ method: string; url: string; body?: unknown }> = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const method = (init?.method ?? "GET").toUpperCase();
      const body = init?.body ? JSON.parse(String(init.body)) : undefined;
      calls.push({ method, url, body });

      // Verify Bearer token is sent on every request
      const headers = new Headers(init?.headers);
      expect(headers.get("Authorization")).toBe("Bearer cf-token-xyz");

      if (method === "GET" && url.includes("/zones?name=acme.test")) {
        return jsonResponse({
          success: true,
          result: [{ id: "zone_acme", name: "acme.test", account: { id: "acct_99" } }],
        });
      }

      if (method === "GET" && url.includes("/zones/zone_acme/dns_records")) {
        return jsonResponse({
          success: true,
          result: [
            {
              id: "mx_old",
              type: "MX",
              name: "acme.test",
              content: "mail.oldprovider.net",
              priority: 10,
            },
          ],
        });
      }

      if (method === "DELETE" && url.endsWith("/zones/zone_acme/dns_records/mx_old")) {
        events.push("DELETE_MX");
        return jsonResponse({ success: true, result: { id: "mx_old" } });
      }

      if (method === "POST" && url.endsWith("/zones/zone_acme/dns_records")) {
        const payload = body as { type: string; name: string; content: string; ttl?: number };
        events.push(`POST_${payload.name}`);
        return jsonResponse({
          success: true,
          result: { id: `created_${payload.name}`, ...payload },
        });
      }

      if (method === "POST" && url.endsWith("/zones/zone_acme/email/routing/enable")) {
        events.push("ENABLE_ROUTING");
        return jsonResponse({ success: true, result: { enabled: true } });
      }

      throw new Error(`Unexpected call: ${method} ${url}`);
    };

    // First call with acknowledgeConflict: true but NO conflictHash -> rejected as conflict
    const missingHash = await provisionCloudflareDomainDns({
      domain: "acme.test",
      apiToken: "cf-token-xyz",
      accountId: "acct_99",
      acknowledgeConflict: true,
      enableInboundRouting: true,
      fetchImpl: mockFetch,
    });
    expect(missingHash.status).toBe("conflict");
    expect(missingHash.conflictHash).toBeTruthy();
    expect(events).toEqual([]);

    // Stale conflictHash -> also rejected as conflict
    const staleHash = await provisionCloudflareDomainDns({
      domain: "acme.test",
      apiToken: "cf-token-xyz",
      accountId: "acct_99",
      acknowledgeConflict: true,
      conflictHash: "0".repeat(64),
      enableInboundRouting: true,
      fetchImpl: mockFetch,
    });
    expect(staleHash.status).toBe("conflict");
    expect(events).toEqual([]);

    // Matching conflictHash -> snapshots BEFORE any mutation, creates SPF/DMARC/DKIM, enables routing BEFORE deleting old MX
    const result = await provisionCloudflareDomainDns({
      domain: "acme.test",
      apiToken: "cf-token-xyz",
      accountId: "acct_99",
      dkimSelector: "tower",
      dkimPublicKey: "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A",
      acknowledgeConflict: true,
      conflictHash: missingHash.conflictHash,
      enableInboundRouting: true,
      onBeforeMutate: (snap) => {
        expect(snap.zoneId).toBe("zone_acme");
        expect(snap.priorRecords).toHaveLength(1);
        events.push("SNAPSHOT");
      },
      fetchImpl: mockFetch,
    });

    expect(result.status).toBe("provisioned");
    expect(result.zoneId).toBe("zone_acme");
    expect(result.conflicts).toEqual([]);
    expect(result.errors).toEqual([]);
    expect(result.priorRecords).toHaveLength(1);
    expect(result.createdRecords).toEqual([
      {
        id: "created_acme.test",
        type: "TXT",
        name: "acme.test",
        content: "v=spf1 include:_spf.mx.cloudflare.net ~all",
        ttl: 1,
      },
      {
        id: "created__dmarc.acme.test",
        type: "TXT",
        name: "_dmarc.acme.test",
        content: "v=DMARC1; p=quarantine; rua=mailto:dmarc@acme.test",
        ttl: 1,
      },
      {
        id: "created_tower._domainkey.acme.test",
        type: "TXT",
        name: "tower._domainkey.acme.test",
        content: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A",
        ttl: 1,
      },
    ]);

    expect(events).toEqual([
      "SNAPSHOT",
      "POST_acme.test",
      "POST__dmarc.acme.test",
      "POST_tower._domainkey.acme.test",
      "ENABLE_ROUTING",
      "DELETE_MX",
    ]);
    expect(calls.some((c) => c.method === "DELETE" && c.url.endsWith("/dns_records/mx_old"))).toBe(
      true,
    );
    expect(calls.some((c) => c.method === "POST" && c.url.endsWith("/email/routing/enable"))).toBe(
      true,
    );
  });

  it("treats existing Cloudflare Email Routing MX records as non-conflicting and updates existing SPF in place", async () => {
    const putBodies: Array<Record<string, unknown>> = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const method = (init?.method ?? "GET").toUpperCase();
      const body = init?.body
        ? (JSON.parse(String(init.body)) as Record<string, unknown>)
        : undefined;

      if (method === "GET" && url === "https://api.cloudflare.com/client/v4/zones/zone_cf") {
        return jsonResponse({
          success: true,
          result: { id: "zone_cf", name: "cfmail.example", account: { id: "acct_1" } },
        });
      }

      if (method === "GET" && url.includes("/zones/zone_cf/dns_records")) {
        return jsonResponse({
          success: true,
          result: [
            {
              id: "mx_cf_1",
              type: "MX",
              name: "cfmail.example",
              content: "route1.mx.cloudflare.net",
              priority: 42,
            },
            {
              id: "txt_spf_1",
              type: "TXT",
              name: "cfmail.example",
              content: "v=spf1 include:sendgrid.net ~all",
              ttl: 300,
            },
            {
              id: "txt_dmarc_1",
              type: "TXT",
              name: "_dmarc.cfmail.example",
              content: "v=DMARC1; p=reject; rua=mailto:dmarc@cfmail.example",
              ttl: 300,
            },
          ],
        });
      }

      if (method === "PUT" && url.endsWith("/zones/zone_cf/dns_records/txt_spf_1")) {
        if (body) putBodies.push(body);
        return jsonResponse({
          success: true,
          result: { id: "txt_spf_1", ...body },
        });
      }

      throw new Error(`Unexpected call: ${method} ${url}`);
    };

    const result = await provisionCloudflareDomainDns({
      domain: "cfmail.example",
      apiToken: "cf-token",
      accountId: "acct_1",
      zoneId: "zone_cf",
      fetchImpl: mockFetch,
    });

    expect(result.status).toBe("provisioned");
    expect(result.conflicts).toEqual([]);
    expect(result.errors).toEqual([]);
    expect(putBodies).toEqual([
      {
        type: "TXT",
        name: "cfmail.example",
        content: "v=spf1 include:sendgrid.net include:_spf.mx.cloudflare.net ~all",
        ttl: 300,
      },
    ]);
    expect(result.createdRecords).toHaveLength(1);
  });

  it("rejects zoneId domain/account mismatches and never falls back to another account", async () => {
    const calls: string[] = [];
    const mismatchFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const method = (init?.method ?? "GET").toUpperCase();
      calls.push(`${method} ${url}`);

      if (method === "GET" && url.endsWith("/zones/zone_wrong_domain")) {
        return jsonResponse({
          success: true,
          result: { id: "zone_wrong_domain", name: "victim.example", account: { id: "acct_1" } },
        });
      }
      if (method === "GET" && url.endsWith("/zones/zone_wrong_acct")) {
        return jsonResponse({
          success: true,
          result: { id: "zone_wrong_acct", name: "target.example", account: { id: "acct_other" } },
        });
      }
      if (method === "GET" && url.includes("/zones?name=target.example")) {
        return jsonResponse({
          success: true,
          result: [{ id: "zone_other", name: "target.example", account: { id: "acct_other" } }],
        });
      }
      throw new Error(`Unexpected call after zone mismatch: ${method} ${url}`);
    };

    const wrongDomain = await provisionCloudflareDomainDns({
      domain: "target.example",
      apiToken: "token",
      accountId: "acct_1",
      zoneId: "zone_wrong_domain",
      fetchImpl: mismatchFetch,
    });
    expect(wrongDomain.status).toBe("partial");
    expect(wrongDomain.zoneId).toBeNull();
    expect(wrongDomain.errors[0]).toContain("victim.example");

    const wrongAccount = await provisionCloudflareDomainDns({
      domain: "target.example",
      apiToken: "token",
      accountId: "acct_1",
      zoneId: "zone_wrong_acct",
      fetchImpl: mismatchFetch,
    });
    expect(wrongAccount.status).toBe("partial");
    expect(wrongAccount.zoneId).toBeNull();
    expect(wrongAccount.errors[0]).toContain("acct_1");

    const noFallback = await provisionCloudflareDomainDns({
      domain: "target.example",
      apiToken: "token",
      accountId: "acct_1",
      fetchImpl: mismatchFetch,
    });
    expect(noFallback.status).toBe("partial");
    expect(noFallback.zoneId).toBeNull();
    expect(noFallback.errors[0]).toContain("acct_1");
    expect(calls.every((c) => !c.includes("/dns_records"))).toBe(true);
  });

  it("paginates DNS records across multiple pages and keeps old MX intact when Email Routing enable fails", async () => {
    const deletedIds: string[] = [];

    const pagedFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const method = (init?.method ?? "GET").toUpperCase();
      const body = init?.body ? (JSON.parse(String(init.body)) as { name?: string }) : undefined;

      if (method === "GET" && url.endsWith("/zones/zone_paged")) {
        return jsonResponse({
          success: true,
          result: { id: "zone_paged", name: "paged.example", account: { id: "acct_1" } },
        });
      }
      if (method === "GET" && url.endsWith("/zones/zone_paged/dns_records?per_page=100")) {
        return jsonResponse({
          success: true,
          result_info: { page: 1, per_page: 100, total_pages: 2 },
          result: [{ id: "rec_a", type: "A", name: "paged.example", content: "192.0.2.1" }],
        });
      }
      if (method === "GET" && url.endsWith("/zones/zone_paged/dns_records?per_page=100&page=2")) {
        return jsonResponse({
          success: true,
          result_info: { page: 2, per_page: 100, total_pages: 2 },
          result: [
            {
              id: "mx_page2",
              type: "MX",
              name: "paged.example",
              content: "mx.legacy.example",
              priority: 5,
            },
          ],
        });
      }
      if (method === "POST" && url.endsWith("/zones/zone_paged/dns_records")) {
        return jsonResponse({ success: true, result: { id: `new_${body?.name}`, ...body } });
      }
      if (method === "POST" && url.endsWith("/zones/zone_paged/email/routing/enable")) {
        return jsonResponse({ success: false, errors: [{ message: "Routing unavailable" }] }, 500);
      }
      if (method === "DELETE") {
        deletedIds.push(url);
        return jsonResponse({ success: true, result: {} });
      }
      throw new Error(`Unexpected call: ${method} ${url}`);
    };

    const conflictCheck = await provisionCloudflareDomainDns({
      domain: "paged.example",
      apiToken: "token",
      accountId: "acct_1",
      zoneId: "zone_paged",
      fetchImpl: pagedFetch,
    });
    expect(conflictCheck.status).toBe("conflict");
    expect(conflictCheck.conflicts).toHaveLength(1);
    expect(conflictCheck.conflicts[0]?.id).toBe("mx_page2");

    // Re-run with matching conflictHash + enableInboundRouting; enable fails so mx_page2 MUST NOT be deleted!
    const failedEnable = await provisionCloudflareDomainDns({
      domain: "paged.example",
      apiToken: "token",
      accountId: "acct_1",
      zoneId: "zone_paged",
      acknowledgeConflict: true,
      conflictHash: conflictCheck.conflictHash,
      enableInboundRouting: true,
      fetchImpl: pagedFetch,
    });
    expect(failedEnable.status).toBe("partial");
    expect(failedEnable.errors.some((e) => e.includes("Routing unavailable"))).toBe(true);
    expect(deletedIds).toEqual([]);
  });

  it("handles Cloudflare API failures and partial write errors cleanly without throwing", async () => {
    // 1. Zone lookup HTTP 403 error
    const failAuthFetch: typeof fetch = async () =>
      jsonResponse(
        { success: false, errors: [{ code: 10000, message: "Authentication error" }] },
        403,
      );

    const authErrResult = await provisionCloudflareDomainDns({
      domain: "fail.example",
      apiToken: "bad-token",
      accountId: "acct_1",
      fetchImpl: failAuthFetch,
    });
    expect(authErrResult.status).toBe("partial");
    expect(authErrResult.zoneId).toBeNull();
    expect(authErrResult.errors[0]).toContain("Authentication error");

    // 2. Partial provisioning when SPF succeeds but DMARC and Email Routing fail
    const partialFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const method = (init?.method ?? "GET").toUpperCase();
      const body = init?.body ? (JSON.parse(String(init.body)) as { name?: string }) : undefined;

      if (method === "GET" && url === "https://api.cloudflare.com/client/v4/zones/zone_partial") {
        return jsonResponse({
          success: true,
          result: { id: "zone_partial", name: "partial.example", account: { id: "acct_1" } },
        });
      }
      if (method === "GET" && url.includes("/dns_records")) {
        return jsonResponse({ success: true, result: [] });
      }
      if (method === "POST" && url.endsWith("/dns_records") && body?.name === "partial.example") {
        return jsonResponse({
          success: true,
          result: {
            id: "rec_spf",
            type: "TXT",
            name: "partial.example",
            content: "v=spf1 include:_spf.mx.cloudflare.net ~all",
          },
        });
      }
      if (
        method === "POST" &&
        url.endsWith("/dns_records") &&
        body?.name === "_dmarc.partial.example"
      ) {
        return jsonResponse(
          { success: false, errors: [{ code: 81057, message: "Record already exists" }] },
          400,
        );
      }
      if (method === "POST" && url.endsWith("/email/routing/enable")) {
        throw new Error("Simulated network reset");
      }
      throw new Error(`Unexpected call: ${method} ${url}`);
    };

    const partialResult = await provisionCloudflareDomainDns({
      domain: "partial.example",
      apiToken: "token",
      accountId: "acct_1",
      zoneId: "zone_partial",
      enableInboundRouting: true,
      fetchImpl: partialFetch,
    });

    expect(partialResult.status).toBe("partial");
    expect(partialResult.zoneId).toBe("zone_partial");
    expect(partialResult.createdRecords).toHaveLength(1);
    expect(partialResult.errors).toHaveLength(2);
    expect(partialResult.errors[0]).toContain("Record already exists");
    expect(partialResult.errors[1]).toContain("Simulated network reset");
  });

  it("configures Cloudflare Email Routing catch-all rule to forward inbound mail to the Tower Worker", async () => {
    let catchAllPayload: unknown = null;
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const method = (init?.method ?? "GET").toUpperCase();
      const body = init?.body ? JSON.parse(String(init.body)) : undefined;

      if (method === "GET" && url.endsWith("/zones/zone_ca")) {
        return jsonResponse({
          success: true,
          result: { id: "zone_ca", name: "flycockpit.app", account: { id: "acct_1" } },
        });
      }
      if (method === "GET" && url.includes("/zones/zone_ca/dns_records")) {
        return jsonResponse({ success: true, result: [] });
      }
      if (method === "POST" && url.endsWith("/zones/zone_ca/dns_records")) {
        return jsonResponse({ success: true, result: { id: "rec_1", ...body } });
      }
      if (method === "POST" && url.endsWith("/zones/zone_ca/email/routing/enable")) {
        return jsonResponse({ success: true, result: { enabled: true } });
      }
      if (method === "PUT" && url.endsWith("/zones/zone_ca/email/routing/rules/catch_all")) {
        catchAllPayload = body;
        return jsonResponse({ success: true, result: { enabled: true, ...body } });
      }
      throw new Error(`Unexpected call: ${method} ${url}`);
    };

    const result = await provisionCloudflareDomainDns({
      domain: "flycockpit.app",
      apiToken: "token",
      accountId: "acct_1",
      zoneId: "zone_ca",
      enableInboundRouting: true,
      catchAllWorkerName: "flycockpit-tower",
      fetchImpl: mockFetch,
    });

    expect(result.status).toBe("provisioned");
    expect(result.catchAllWorkerConfigured).toBe(true);
    expect(result.errors).toEqual([]);
    expect(catchAllPayload).toEqual({
      actions: [{ type: "worker", value: ["flycockpit-tower"] }],
      enabled: true,
      matchers: [{ type: "all" }],
      name: "Route inbound email to Cockpit Tower Worker",
    });
  });
});
