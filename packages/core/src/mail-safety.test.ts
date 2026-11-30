import { describe, expect, it } from "vitest";
import { sanitizeEmailHtml, sanitizeMailHtml } from "./mail-safety.ts";

describe("@tower/core mail HTML safety (SEC-14)", () => {
  it("blocks remote HTTPS img src by default and preserves safe URL in data-tower-remote-src for opt-in proxy", () => {
    const result = sanitizeMailHtml('<img src="https://cdn.example/banner.png">');
    expect(result.hasRemoteImages).toBe(true);
    expect(result.strippedTrackingPixels).toBe(0);
    // Must remove direct src attribute so browser never fetches remote image directly
    expect(result.html).not.toMatch(/(?:^|\s)src\s*=/i);
    expect(result.html).toContain('data-blocked-remote-src="1"');
    expect(result.html).toContain('data-tower-remote-src="https://cdn.example/banner.png"');
    expect(result.html).toContain('alt="[Remote image blocked]"');

    // Self-closing img tags and pre-existing alt attributes are handled cleanly
    const selfClosing = sanitizeEmailHtml(
      '<img alt="Company Logo" src="https://cdn.example/logo.png?w=200&amp;h=50" />',
    );
    expect(selfClosing.hasRemoteImages).toBe(true);
    expect(selfClosing.html).not.toMatch(/(?:^|\s)src\s*=/i);
    expect(selfClosing.html).toContain('alt="Company Logo"');
    expect(selfClosing.html).not.toContain("[Remote image blocked]");
    expect(selfClosing.html).toContain(
      'data-tower-remote-src="https://cdn.example/logo.png?w=200&amp;h=50"',
    );
  });

  it("strips javascript:, data:, and plaintext http:// image URLs completely without preserving them", () => {
    const jsRes = sanitizeMailHtml('<img src="javascript:alert(1)">');
    expect(jsRes.html).not.toMatch(/(?:^|\s)src\s*=/i);
    expect(jsRes.html).not.toContain("javascript:");
    expect(jsRes.html).not.toContain("data-tower-remote-src");

    const dataRes = sanitizeMailHtml(
      '<img src="data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+PC9zdmc+">',
    );
    expect(dataRes.html).not.toMatch(/(?:^|\s)src\s*=/i);
    expect(dataRes.html).not.toContain("data:image");
    expect(dataRes.html).not.toContain("data-tower-remote-src");

    const httpRes = sanitizeMailHtml('<img src="http://insecure.example/banner.png">');
    expect(httpRes.hasRemoteImages).toBe(true);
    expect(httpRes.html).not.toMatch(/(?:^|\s)src\s*=/i);
    expect(httpRes.html).not.toContain("http://insecure.example");
    expect(httpRes.html).not.toContain("data-tower-remote-src");

    // Attacker-supplied inert attribute cannot smuggle an unsafe URL
    const spoofed = sanitizeMailHtml(
      '<img data-tower-remote-src="javascript:alert(1)" src="cid:inline-1">',
    );
    expect(spoofed.html).toContain('src="cid:inline-1"');
    expect(spoofed.html).not.toContain("data-tower-remote-src");
    expect(spoofed.html).not.toContain("javascript:");
  });

  it("still strips 1x1 and hidden tracking pixels completely without preserving remote URLs", () => {
    const res = sanitizeMailHtml(
      '<img width="1" height="1" src="https://track.example/open.gif"><img style="display:none" src="https://track.example/hidden.png">',
    );
    expect(res.strippedTrackingPixels).toBe(2);
    expect(res.hasRemoteImages).toBe(false);
    expect(res.html).toBe("");
  });
});
