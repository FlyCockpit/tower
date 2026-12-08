import { Check, Copy } from "lucide-react";
import { memo, useId, useMemo, useState } from "react";
import ReactMarkdown, { type Components, defaultUrlTransform } from "react-markdown";
import remarkGfm from "remark-gfm";

/**
 * Secure, clean-room Markdown renderer for Tower Team Messages & Threads.
 *
 * Security invariants (matching FlyCockpit's ws-model-proxy & cockpit-context):
 *  - Raw HTML is NEVER parsed into DOM nodes (no rehype-raw); raw tags render as plain text.
 *  - URLs are restricted to safe protocols (http:, https:, mailto:, or in-message #hash).
 *    Disallowed URLs (`javascript:`, `data:`, `vbscript:`, etc.) render as plain text.
 *  - External links always include `target="_blank" rel="noopener noreferrer"`.
 *  - Markdown images render as clickable links rather than `<img>` elements so untrusted
 *    messages cannot trigger third-party tracking requests or IP leaks.
 *  - Headings are demoted below page/channel headings (`h1` -> `h3` .. `h5` -> `h6`).
 *  - Footnote IDs are prefixed with `useId()` so multiple messages never collide in the DOM.
 */

type HastNode = {
  type?: string;
  tagName?: string;
  value?: unknown;
  properties?: Record<string, unknown>;
  children?: HastNode[];
};

const FOOTNOTE_LABEL_ID = "footnote-label";

const INLINE_BREAK_CONTAINERS = new Set(["p", "li", "em", "strong", "del", "a", "td", "th"]);

const SKIP_MENTION_TAGS = new Set(["code", "pre", "a"]);

const MENTION_REGEX = /(^|[\s([{"'.,!?;:])(@[a-z0-9][a-z0-9_-]*)/gi;

function textOf(node: HastNode | undefined): string {
  if (!node) return "";
  if (node.type === "text" && typeof node.value === "string") return node.value;
  return (node.children ?? []).map(textOf).join("");
}

function codeLanguageOf(node: HastNode | undefined): string | null {
  const codeChild = node?.children?.find((c) => c.type === "element" && c.tagName === "code");
  const rawClass = codeChild?.properties?.className;
  const classes = Array.isArray(rawClass)
    ? rawClass.map(String)
    : typeof rawClass === "string"
      ? rawClass.split(/\s+/)
      : [];
  for (const cls of classes) {
    if (cls.startsWith("language-")) {
      const lang = cls.slice("language-".length).trim();
      if (lang) return lang;
    }
  }
  return null;
}

export function safeChatUrlTransform(url: string): string {
  const trimmed = url.trim();
  if (!trimmed) return "";
  if (trimmed.startsWith("#")) return trimmed;
  const transformed = defaultUrlTransform(trimmed);
  if (!transformed) return "";
  try {
    const parsed = new URL(transformed);
    if (
      parsed.protocol === "http:" ||
      parsed.protocol === "https:" ||
      parsed.protocol === "mailto:"
    ) {
      return parsed.toString();
    }
    return "";
  } catch {
    return "";
  }
}

/** Prefix footnote section labels with the message's `useId()` to prevent duplicate DOM IDs. */
function rehypePrefixFootnoteLabel(prefix: string) {
  const prefixed = `${prefix}${FOOTNOTE_LABEL_ID}`;
  const visit = (node: HastNode) => {
    const properties = node.properties;
    if (properties) {
      if (properties.id === FOOTNOTE_LABEL_ID) properties.id = prefixed;
      const describedBy = properties.ariaDescribedBy;
      if (Array.isArray(describedBy)) {
        properties.ariaDescribedBy = describedBy.map((id) =>
          id === FOOTNOTE_LABEL_ID ? prefixed : id,
        );
      }
    }
    node.children?.forEach(visit);
  };
  return (tree: HastNode) => visit(tree);
}

/** Preserve single Shift+Enter newlines inside chat inline text without touching code/tables. */
function rehypeChatLineBreaks() {
  const visit = (node: HastNode, parentTag: string | null) => {
    const children = node.children;
    if (!children || children.length === 0) return;

    const tag = node.type === "element" ? (node.tagName ?? null) : parentTag;
    if (tag === "pre" || tag === "code") return;

    const allowBreaks = tag !== null && INLINE_BREAK_CONTAINERS.has(tag);
    const nextChildren: HastNode[] = [];

    for (const child of children) {
      if (
        allowBreaks &&
        child.type === "text" &&
        typeof child.value === "string" &&
        child.value.includes("\n")
      ) {
        const lines = child.value.split("\n");
        lines.forEach((line, idx) => {
          if (line.length > 0) {
            nextChildren.push({ type: "text", value: line });
          }
          if (idx < lines.length - 1) {
            nextChildren.push({ type: "element", tagName: "br", properties: {}, children: [] });
          }
        });
      } else {
        visit(child, tag);
        nextChildren.push(child);
      }
    }
    node.children = nextChildren;
  };
  return (tree: HastNode) => visit(tree, null);
}

/** Highlight standalone `@handle` mentions outside code blocks, inline code, and links. */
function rehypeChatMentions() {
  const visit = (node: HastNode, blocked: boolean) => {
    const children = node.children;
    if (!children || children.length === 0) return;

    const nextChildren: HastNode[] = [];
    for (const child of children) {
      if (!blocked && child.type === "text" && typeof child.value === "string") {
        const text = child.value;
        MENTION_REGEX.lastIndex = 0;
        let lastIndex = 0;
        let matched = false;
        for (const match of text.matchAll(MENTION_REGEX)) {
          const matchIndex = match.index ?? 0;
          const prefix = match[1] ?? "";
          const handle = match[2] ?? "";
          if (!handle) continue;
          matched = true;
          const beforeEnd = matchIndex + prefix.length;
          if (beforeEnd > lastIndex) {
            nextChildren.push({ type: "text", value: text.slice(lastIndex, beforeEnd) });
          }
          nextChildren.push({
            type: "element",
            tagName: "span",
            properties: {
              className: ["rounded", "bg-accent", "px-1", "py-0.5", "font-medium", "text-primary"],
              dataChatMention: handle.slice(1).toLowerCase(),
            },
            children: [{ type: "text", value: handle }],
          });
          lastIndex = beforeEnd + handle.length;
        }
        if (matched) {
          if (lastIndex < text.length) {
            nextChildren.push({ type: "text", value: text.slice(lastIndex) });
          }
        } else {
          nextChildren.push(child);
        }
      } else {
        const childBlocked =
          blocked || (child.type === "element" && SKIP_MENTION_TAGS.has(child.tagName ?? ""));
        visit(child, childBlocked);
        nextChildren.push(child);
      }
    }
    node.children = nextChildren;
  };
  return (tree: HastNode) => visit(tree, false);
}

function ChatCodeBlock({ code, language }: { code: string; language: string | null }) {
  const [copied, setCopied] = useState(false);

  function handleCopy() {
    if (typeof navigator === "undefined" || !navigator.clipboard) return;
    void navigator.clipboard.writeText(code).then(() => {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    });
  }

  return (
    <div className="my-2 max-w-full overflow-hidden rounded-lg border border-border bg-muted/55">
      <div className="flex items-center justify-between gap-2 border-b border-border/70 bg-muted/70 px-3 py-1">
        <span className="font-mono text-[11px] font-medium text-muted-foreground">
          {language ?? "code"}
        </span>
        <button
          type="button"
          onClick={handleCopy}
          aria-label={copied ? "Copied code" : "Copy code"}
          title={copied ? "Copied code" : "Copy code"}
          className="inline-flex min-h-11 cursor-pointer items-center gap-1 rounded px-2 text-[11px] font-medium text-muted-foreground transition-colors duration-150 hover:bg-background/70 hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring sm:min-h-8"
        >
          {copied ? (
            <>
              <Check className="size-3 text-state-success" aria-hidden="true" />
              <span>Copied</span>
            </>
          ) : (
            <>
              <Copy className="size-3" aria-hidden="true" />
              <span>Copy</span>
            </>
          )}
        </button>
      </div>
      <pre className="max-w-full overflow-x-auto p-3 font-mono text-xs leading-relaxed text-foreground">
        <code>{code}</code>
      </pre>
    </div>
  );
}

const markdownComponents: Components = {
  a: ({ node: _node, children, href, ...props }) => {
    if (!href) return <span>{children}</span>;
    if (href.startsWith("#")) {
      return (
        <a {...props} href={href}>
          {children}
        </a>
      );
    }
    return (
      <a {...props} href={href} target="_blank" rel="noopener noreferrer">
        {children}
      </a>
    );
  },
  h1: ({ node: _node, ...props }) => <h3 {...props} />,
  h2: ({ node: _node, ...props }) => <h4 {...props} />,
  h3: ({ node: _node, ...props }) => <h5 {...props} />,
  h4: ({ node: _node, ...props }) => <h6 {...props} />,
  h5: ({ node: _node, ...props }) => <h6 {...props} />,
  img: ({ src, alt }) => {
    const safeSrc = typeof src === "string" ? safeChatUrlTransform(src) : "";
    if (!safeSrc) return <span>{alt || ""}</span>;
    return (
      <a href={safeSrc} target="_blank" rel="noopener noreferrer">
        {alt || safeSrc}
      </a>
    );
  },
  pre: ({ node }) => {
    const hast = node as unknown as HastNode | undefined;
    const code = textOf(hast).replace(/\n$/, "");
    const language = codeLanguageOf(hast);
    return <ChatCodeBlock code={code} language={language} />;
  },
  table: ({ node: _node, ...props }) => (
    <div className="my-2 max-w-full overflow-x-auto rounded-lg border border-border">
      <table {...props} />
    </div>
  ),
};

const CHAT_MARKDOWN_CLASS =
  "mt-1 min-w-0 max-w-full break-words text-sm leading-relaxed text-foreground [&>*:first-child]:mt-0 [&>*:last-child]:mb-0 [&>*+*]:mt-2 [&_a]:text-primary [&_a]:underline [&_a]:underline-offset-2 [&_a:hover]:opacity-85 [&_blockquote]:border-s-2 [&_blockquote]:border-border [&_blockquote]:ps-3 [&_blockquote]:text-muted-foreground [&_code]:font-mono [&_:not(pre)>code]:rounded [&_:not(pre)>code]:bg-muted [&_:not(pre)>code]:px-1.5 [&_:not(pre)>code]:py-0.5 [&_:not(pre)>code]:text-[0.84em] [&_h3]:text-base [&_h3]:font-semibold [&_h4]:text-sm [&_h4]:font-semibold [&_h5]:text-sm [&_h5]:font-medium [&_h6]:text-xs [&_h6]:font-semibold [&_hr]:my-2.5 [&_hr]:border-border [&_input[type=checkbox]]:me-1.5 [&_input[type=checkbox]]:align-middle [&_li]:ms-5 [&_li:has(>input[type=checkbox])]:ms-0 [&_li:has(>input[type=checkbox])]:list-none [&_ol]:list-decimal [&_ol]:space-y-0.5 [&_strong]:font-semibold [&_sup]:text-xs [&_table]:w-full [&_table]:border-collapse [&_table]:text-xs [&_td]:border-t [&_td]:border-border [&_td]:px-2.5 [&_td]:py-1.5 [&_th]:bg-muted/50 [&_th]:px-2.5 [&_th]:py-1.5 [&_th]:text-start [&_th]:font-semibold [&_ul]:list-disc [&_ul]:space-y-0.5";

export const ChatMarkdown = memo(function ChatMarkdown({ content }: { content: string }) {
  const id = useId();
  const rehypePlugins = useMemo(
    () => [
      [rehypePrefixFootnoteLabel, `${id}-`] as [typeof rehypePrefixFootnoteLabel, string],
      rehypeChatMentions,
      rehypeChatLineBreaks,
    ],
    [id],
  );

  return (
    <div className={CHAT_MARKDOWN_CLASS}>
      <ReactMarkdown
        remarkPlugins={[remarkGfm]}
        remarkRehypeOptions={{ clobberPrefix: `${id}-` }}
        rehypePlugins={rehypePlugins}
        urlTransform={safeChatUrlTransform}
        components={markdownComponents}
      >
        {content}
      </ReactMarkdown>
    </div>
  );
});
