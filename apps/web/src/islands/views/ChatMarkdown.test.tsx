import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { ChatMarkdown, safeChatUrlTransform } from "./ChatMarkdown";

describe("ChatMarkdown security and GFM formatting", () => {
  it("escapes raw HTML instead of executing or rendering untrusted tags", () => {
    const html = renderToStaticMarkup(
      <ChatMarkdown
        content={
          'Hello <script>alert("xss")</script> <img src=x onerror=alert(1)> <iframe>bad</iframe>'
        }
      />,
    );
    expect(html).not.toContain("<script>");
    expect(html).not.toContain("<img");
    expect(html).not.toContain("<iframe");
    expect(html).toContain("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;");
  });

  it("blocks javascript:, data:, and vbscript: URLs while allowing safe external links", () => {
    expect(safeChatUrlTransform("javascript:alert(1)")).toBe("");
    expect(safeChatUrlTransform("data:text/html,<script>alert(1)</script>")).toBe("");
    expect(safeChatUrlTransform("vbscript:msgbox(1)")).toBe("");
    expect(safeChatUrlTransform("https://tower.flycockpit.app/mail")).toBe(
      "https://tower.flycockpit.app/mail",
    );
    expect(safeChatUrlTransform("mailto:support@flycockpit.app")).toBe(
      "mailto:support@flycockpit.app",
    );

    const html = renderToStaticMarkup(
      <ChatMarkdown
        content={
          "[bad](javascript:alert(1)) and [ok](https://flycockpit.app) and ![tracker](https://evil.example/pixel.png)"
        }
      />,
    );
    expect(html).not.toContain("javascript:");
    expect(html).not.toContain("<img");
    expect(html).toContain(
      '<a href="https://flycockpit.app/" target="_blank" rel="noopener noreferrer">ok</a>',
    );
    expect(html).toContain(
      '<a href="https://evil.example/pixel.png" target="_blank" rel="noopener noreferrer">tracker</a>',
    );
  });

  it("renders GFM formatting, fenced code blocks with copy button, tables, and Shift+Enter line breaks", () => {
    const md = [
      "# Status Update",
      "",
      "Line one",
      "Line two with **bold**, *italic*, ~~strike~~, and `inline_code`.",
      "",
      "- [x] Ship UI polish",
      "- [ ] Add Markdown",
      "",
      "| Service | Status |",
      "| --- | --- |",
      "| Mail | OK |",
      "",
      "```ts",
      "const ok = true;",
      "```",
    ].join("\n");

    const html = renderToStaticMarkup(<ChatMarkdown content={md} />);
    expect(html).toContain("<h3>Status Update</h3>");
    expect(html).toContain("Line one<br/>Line two");
    expect(html).toContain("<strong>bold</strong>");
    expect(html).toContain("<em>italic</em>");
    expect(html).toContain("<del>strike</del>");
    expect(html).toContain("<code>inline_code</code>");
    expect(html).toContain("<table");
    expect(html).toContain('aria-label="Copy code"');
    expect(html).toContain(">ts<");
    expect(html).toContain("const ok = true;");
  });

  it("highlights @mentions in prose while leaving emails and code spans untouched", () => {
    const html = renderToStaticMarkup(
      <ChatMarkdown
        content={"Ping @triage-bot and email admin@example.com or run `@not-a-mention`"}
      />,
    );
    expect(html).toContain('data-chat-mention="triage-bot"');
    expect(html).toContain("@triage-bot");
    expect(html).not.toContain('data-chat-mention="example"');
    expect(html).not.toContain('data-chat-mention="not-a-mention"');
  });
});
