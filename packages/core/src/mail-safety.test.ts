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

  it("strips slash-delimited event handlers on otherwise benign-looking tags", () => {
    const lt = String.fromCharCode(60);
    const details = sanitizeMailHtml(lt + "details/open/ontoggle=alert(1)>hi" + lt + "/details>");
    expect(details.html).not.toContain("ontoggle");
    expect(details.html).not.toContain("alert");
    expect(details.html).toContain("hi");

    const div = sanitizeMailHtml('\u003cdiv/onmouseover="alert(1)"\u003ex\u003c/div>');
    expect(div.html).not.toContain("onmouseover");
    expect(div.html).not.toContain("alert");
    expect(div.html).toContain("x");
  });

  it("does not let nested re-forming tags resurrect dangerous markup", () => {
    const lt = String.fromCharCode(60);

    const meta = sanitizeMailHtml(
      lt + "me" + lt + 'meta>ta http-equiv="refresh" content="0;url=https://evil.example/">hi',
    );
    expect(meta.html).not.toContain(lt + "meta");

    const script = sanitizeMailHtml(lt + "scr" + lt + "script>ipt>alert(1)" + lt + "/script>");
    expect(script.html).not.toContain(lt + "script");

    const svg = sanitizeMailHtml(
      lt +
        "svg>" +
        lt +
        'a xlink:href="javascript:alert(1)">' +
        lt +
        "text>click" +
        lt +
        "/text>" +
        lt +
        "/a>" +
        lt +
        "/svg>",
    );
    expect(svg.html).not.toContain("xlink:href");
    expect(svg.html).not.toContain(lt + "svg");
  });

  it("strips entity/control-obfuscated dangerous URL schemes in href and src, preserving safe links", () => {
    const lt = String.fromCharCode(60);
    const dangerousHrefs = [
      "jav&#x61;script:alert(1)",
      "&#106;avascript:alert(1)",
      "&#x6a;avascript:alert(1)",
      "vbscript:msgbox(1)",
      "data:text/html;base64,xxx",
      " javascript:alert(1)",
      "JaVaScRiPt:alert(1)",
    ];
    for (const href of dangerousHrefs) {
      const anchor = sanitizeMailHtml(lt + 'a href="' + href + '">click' + lt + "/a>");
      expect(anchor.html).not.toMatch(/href\s*=\s*["']?\s*(javascript|vbscript|data\s*:)/i);
      expect(anchor.html).not.toContain("alert");
      expect(anchor.html).not.toContain("msgbox");
      expect(anchor.html).not.toContain(href.trim());

      const img = sanitizeMailHtml(lt + 'img src="' + href + '">');
      expect(img.html).not.toMatch(/(?:^|\s)src\s*=/i);
      expect(img.html).not.toContain("data-tower-remote-src");
      expect(img.html).not.toContain("alert");
      expect(img.html).not.toContain("msgbox");
    }

    const safeHrefs = [
      "https://example.com/page",
      "mailto:a@b.com",
      "/relative",
      "#frag",
      "tel:+123",
    ];
    for (const href of safeHrefs) {
      const anchor = sanitizeMailHtml(lt + 'a href="' + href + '">ok' + lt + "/a>");
      expect(anchor.html).toContain('href="' + href + '"');
    }
  });

  it("strips dangerous tags/attrs and expression/url styles while preserving legit markup", () => {
    const lt = String.fromCharCode(60);
    const dangerous =
      lt +
      'script>alert("xss")' +
      lt +
      "/script>" +
      lt +
      'style>@import "https://evil.example/x.css"; .a{background:url(https://evil.example/x.png)}' +
      lt +
      "/style>" +
      lt +
      'iframe srcdoc="x">' +
      lt +
      "/iframe>" +
      lt +
      'form action="javascript:alert(1)">' +
      lt +
      "/form>" +
      lt +
      "object>" +
      lt +
      "/object>" +
      lt +
      "embed>" +
      lt +
      'meta http-equiv="refresh" content="0;url=https://evil.example/">' +
      lt +
      'base href="https://evil.example/">' +
      lt +
      'link rel="stylesheet" href="https://evil.example/x.css">' +
      lt +
      'img src="https://cdn.example/pic.png" onerror="alert(1)" srcset="https://evil.example/a.png 1x" ping="https://evil.example/track">' +
      lt +
      'a href="https://example.com/safe" onclick="alert(1)">safe' +
      lt +
      "/a>" +
      lt +
      'div style="width: expression(alert(1)); background: url(javascript:alert(1))">styled' +
      lt +
      "/div>";
    const res = sanitizeMailHtml(dangerous);
    expect(res.html).not.toContain(lt + "script");
    expect(res.html).not.toContain(lt + "style");
    expect(res.html).not.toContain("@import");
    expect(res.html).not.toContain(lt + "iframe");
    expect(res.html).not.toContain("srcdoc");
    expect(res.html).not.toContain(lt + "form");
    expect(res.html).not.toContain("javascript:");
    expect(res.html).not.toContain(lt + "object");
    expect(res.html).not.toContain(lt + "embed");
    expect(res.html).not.toContain(lt + "meta");
    expect(res.html).not.toContain("http-equiv");
    expect(res.html).not.toContain(lt + "base");
    expect(res.html).not.toContain(lt + "link");
    expect(res.html).not.toContain("onerror");
    expect(res.html).not.toContain("srcset");
    expect(res.html).not.toContain("ping");
    expect(res.html).not.toContain("expression");
    expect(res.html).not.toContain("url(");
    expect(res.html).not.toContain("onclick");
    expect(res.html).not.toContain("alert");
    expect(res.html).toContain("safe");
    expect(res.html).toContain('href="https://example.com/safe"');

    const legit =
      lt +
      "table>" +
      lt +
      "tbody>" +
      lt +
      "tr>" +
      lt +
      "td>" +
      lt +
      "strong>bold" +
      lt +
      "/strong>" +
      lt +
      "/td>" +
      lt +
      "/tr>" +
      lt +
      "/tbody>" +
      lt +
      "/table>" +
      lt +
      'div id="box">' +
      lt +
      "p>para" +
      lt +
      "/p>" +
      lt +
      "span>text" +
      lt +
      "/span>" +
      lt +
      "strong>bold" +
      lt +
      "/strong>" +
      lt +
      "em>em" +
      lt +
      "/em>" +
      lt +
      "/div>" +
      lt +
      'img src="cid:inline-1" alt="inline">';
    const legitRes = sanitizeMailHtml(legit);
    expect(legitRes.html).toContain(lt + "table");
    expect(legitRes.html).toContain(lt + "div");
    expect(legitRes.html).toContain(lt + "p");
    expect(legitRes.html).toContain(lt + "span");
    expect(legitRes.html).toContain(lt + "strong");
    expect(legitRes.html).toContain(lt + "em");
    expect(legitRes.html).toContain("bold");
    expect(legitRes.html).toContain('src="cid:inline-1"');

    const unquoted = sanitizeMailHtml(lt + "img src=https://cdn.example/unquoted.png>");
    expect(unquoted.hasRemoteImages).toBe(true);
    expect(unquoted.html).not.toMatch(/(?:^|\s)src\s*=/i);
    expect(unquoted.html).toContain('data-blocked-remote-src="1"');
    expect(unquoted.html).toContain("data-tower-remote-src=");
  });

  it("preserves safe content after self-closing dangerous tags", () => {
    const lt = String.fromCharCode(60);
    const cases: [string, string][] = [
      [lt + "svg/>after", "after"],
      [lt + "svg />after", "after"],
      [lt + 'svg class="x"/>after', "after"],
      [lt + 'script src="https://evil.example/x.js"/>after', "after"],
      [lt + "object/>after", "after"],
      [lt + "style/>after", "after"],
      [lt + "iframe/>after", "after"],
      [lt + "math/>after", "after"],
      [lt + "form/>after", "after"],
      [lt + "svg/>safe text", "safe text"],
    ];
    for (const [input, marker] of cases) {
      const res = sanitizeMailHtml(input);
      expect(res.html).toContain(marker);
      expect(res.html).not.toContain(lt + "svg");
      expect(res.html).not.toContain(lt + "script");
      expect(res.html).not.toContain(lt + "object");
      expect(res.html).not.toContain(lt + "style");
      expect(res.html).not.toContain(lt + "iframe");
      expect(res.html).not.toContain(lt + "math");
      expect(res.html).not.toContain(lt + "form");
    }

    // Safe markup after a self-closing dangerous tag survives intact
    const withPara = sanitizeMailHtml(lt + "svg/>" + lt + "p>para" + lt + "/p>");
    expect(withPara.html).toContain(lt + "p>para" + lt + "/p>");

    // Non-self-closing dangerous tags still drop their content
    const closed = sanitizeMailHtml(lt + "script>evil()" + lt + "/script>safe");
    expect(closed.html).toContain("safe");
    expect(closed.html).not.toContain("evil");
  });
});
