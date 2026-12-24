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

  it("filters inline CSS through a property allowlist, decodes CSS escapes/comments, and flags remote CSS image URLs", () => {
    const escapedUrl1 = sanitizeMailHtml(
      '<div style="background: \\75 rl(https://cdn.example/bg.png); color: #222">box</div>',
    );
    expect(escapedUrl1.hasRemoteImages).toBe(true);
    expect(escapedUrl1.html).not.toContain("background:");
    expect(escapedUrl1.html).not.toContain("cdn.example");
    expect(escapedUrl1.html).toContain('style="color: #222"');

    const escapedUrl2 = sanitizeMailHtml(
      '<div style="background-image: u\\72l(http://cdn.example/bg2.png)">box</div>',
    );
    expect(escapedUrl2.hasRemoteImages).toBe(true);
    expect(escapedUrl2.html).not.toContain("style=");
    expect(escapedUrl2.html).not.toContain("cdn.example");

    const commentUrl = sanitizeMailHtml(
      '<div style="background-image: u/*c*/rl(https://cdn.example/c.png)">box</div>',
    );
    expect(commentUrl.hasRemoteImages).toBe(true);
    expect(commentUrl.html).not.toContain("style=");

    const imageSet = sanitizeMailHtml(
      '<div style="background-image: image-set(&quot;https://cdn.example/hi.png&quot; 2x); font-size: 14px">box</div>',
    );
    expect(imageSet.hasRemoteImages).toBe(true);
    expect(imageSet.html).not.toContain("image-set");
    expect(imageSet.html).not.toContain("cdn.example");
    expect(imageSet.html).toContain('style="font-size: 14px"');

    const escapedExpr = sanitizeMailHtml(
      '<div style="width: \\65 xpression(1); padding: 8px; position: fixed; z-index: 9999; content: &quot;x&quot;">box</div>',
    );
    expect(escapedExpr.hasRemoteImages).toBe(false);
    expect(escapedExpr.html).not.toContain("expression");
    expect(escapedExpr.html).not.toContain("position");
    expect(escapedExpr.html).not.toContain("z-index");
    expect(escapedExpr.html).not.toContain("content");
    expect(escapedExpr.html).toContain('style="padding: 8px"');

    const borderImg = sanitizeMailHtml(
      '<div style="border-image: url(https://cdn.example/frame.png); border: 1px solid #ccc">box</div>',
    );
    expect(borderImg.hasRemoteImages).toBe(true);
    expect(borderImg.html).not.toContain("border-image");
    expect(borderImg.html).toContain('style="border: 1px solid #ccc"');

    const safeTypography = sanitizeMailHtml(
      '<p style="color: #111; background-color: #fafafa; font-family: Arial, sans-serif; font-size: 14px; font-weight: 600; line-height: 1.5; margin: 0 0 12px; padding: 8px 12px; border: 1px solid #ddd; border-radius: 4px; text-align: left; max-width: 600px">Hello</p>',
    );
    expect(safeTypography.hasRemoteImages).toBe(false);
    expect(safeTypography.html).toContain("color: #111");
    expect(safeTypography.html).toContain("background-color: #fafafa");
    expect(safeTypography.html).toContain("font-family: Arial, sans-serif");
    expect(safeTypography.html).toContain("font-size: 14px");
    expect(safeTypography.html).toContain("font-weight: 600");
    expect(safeTypography.html).toContain("line-height: 1.5");
    expect(safeTypography.html).toContain("margin: 0 0 12px");
    expect(safeTypography.html).toContain("padding: 8px 12px");
    expect(safeTypography.html).toContain("border: 1px solid #ddd");
    expect(safeTypography.html).toContain("border-radius: 4px");
    expect(safeTypography.html).toContain("text-align: left");
    expect(safeTypography.html).toContain("max-width: 600px");

    // Decoded CSS values containing ';' cannot split into extra declarations
    const escapedSemicolon = sanitizeMailHtml(
      '<div style="color: red\\3b position: fixed; padding: 4px">box</div>',
    );
    expect(escapedSemicolon.html).not.toContain("position");
    expect(escapedSemicolon.html).not.toContain("color: red");
    expect(escapedSemicolon.html).toContain('style="padding: 4px"');

    const escapedSemicolonRemote = sanitizeMailHtml(
      '<div style="color: red\\3b background-image: url(https://cdn.example/bg.png)">box</div>',
    );
    expect(escapedSemicolonRemote.hasRemoteImages).toBe(true);
    expect(escapedSemicolonRemote.html).not.toContain("style=");
    expect(escapedSemicolonRemote.html).not.toContain("cdn.example");
  });

  it("handles hidden-style tracking pixel checks in linear time on long whitespace values", () => {
    const padded = `<img style="display:${" ".repeat(40_000)}block" src="cid:inline-1">`;
    const startedAt = performance.now();
    const res = sanitizeMailHtml(padded);
    const elapsedMs = performance.now() - startedAt;
    expect(res.strippedTrackingPixels).toBe(0);
    expect(res.html).toContain('src="cid:inline-1"');
    expect(elapsedMs).toBeLessThan(250);

    const hiddenImportant = sanitizeMailHtml(
      '<img style="display: none !important" src="https://track.example/p.gif"><img style="opacity: 0 ! important" src="https://track.example/q.gif">',
    );
    expect(hiddenImportant.strippedTrackingPixels).toBe(2);
    expect(hiddenImportant.html).toBe("");
  });
});
