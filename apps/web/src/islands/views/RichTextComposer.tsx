import Link from "@tiptap/extension-link";
import Underline from "@tiptap/extension-underline";
import { EditorContent, useEditor } from "@tiptap/react";
import StarterKit from "@tiptap/starter-kit";
import { cn } from "@tower/ui";
import {
  Bold,
  Check,
  Code2,
  Italic,
  Link2,
  List,
  ListOrdered,
  Quote,
  Redo2,
  RemoveFormatting,
  Strikethrough,
  Underline as UnderlineIcon,
  Undo2,
  Unlink,
  X,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";

export interface RichTextComposerProps {
  initialHtml?: string;
  initialText?: string;
  placeholder?: string;
  onChange: (val: { html: string; text: string }) => void;
  disabled?: boolean;
}

function escapeHtml(text: string): string {
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function plainTextToHtml(text: string): string {
  const normalized = text.replace(/\r\n/g, "\n");
  if (!normalized) return "";
  return normalized
    .split("\n")
    .map((line) => (line.length > 0 ? `<p>${escapeHtml(line)}</p>` : "<p></p>"))
    .join("");
}

function stripControlChars(input: string, preserveNewlineAndTab: boolean): string {
  let out = "";
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (preserveNewlineAndTab && (code === 9 || code === 10)) {
      out += input[i] ?? "";
      continue;
    }
    if (code <= 31 || code === 127) continue;
    out += input[i] ?? "";
  }
  return out;
}

function sanitizePlainText(raw: string): string {
  return stripControlChars(raw.replace(/\r\n?/g, "\n"), true);
}

function sanitizeComposerHtml(rawHtml: string): string {
  if (!rawHtml) return "";
  let cleaned = rawHtml
    .replace(/<!--[\s\S]*?-->/g, "")
    .replace(
      /<(script|style|iframe|object|embed|form|input|button|select|textarea|meta|link|base|svg|math|noscript)\b[^>]*>[\s\S]*?<\/\1>/gi,
      "",
    )
    .replace(
      /<\/?(script|style|iframe|object|embed|form|input|button|select|textarea|meta|link|base|svg|math|noscript)\b[^>]*\/?>/gi,
      "",
    );

  // Strip inline event handlers, style attributes, and unsafe URL protocols on remaining tags
  cleaned = cleaned.replace(
    /<([a-z][a-z0-9-]*)\b([^>]*)>/gi,
    (_full, tag: string, attrs: string) => {
      const safeAttrs = attrs
        .replace(/\s+on[a-z]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>`]+)/gi, "")
        .replace(/\s+style\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>`]+)/gi, "")
        .replace(/\s+(?:class|id|data-[a-z0-9-]+)\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>`]+)/gi, "")
        .replace(
          /(\s(?:href|src)\s*=\s*)(?:"([^"]*)"|'([^']*)')/gi,
          (_attrFull, prefix: string, dq?: string, sq?: string) => {
            const val = (dq ?? sq ?? "").trim();
            const normalizedScheme = stripControlChars(val, false).replace(/\s+/g, "");
            if (/^(?:javascript|vbscript|data):/i.test(normalizedScheme)) {
              return "";
            }
            return `${prefix}"${escapeHtml(val)}"`;
          },
        );
      return `<${tag}${safeAttrs}>`;
    },
  );

  return cleaned;
}

function normalizeSafeHref(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const candidate =
    /^(https?:|mailto:)/i.test(trimmed) || trimmed.startsWith("//")
      ? trimmed
      : `https://${trimmed}`;
  try {
    const parsed = new URL(candidate, "https://tower.local");
    if (
      parsed.protocol === "http:" ||
      parsed.protocol === "https:" ||
      parsed.protocol === "mailto:"
    ) {
      return parsed.href;
    }
    return null;
  } catch {
    return null;
  }
}

export function RichTextComposer({
  initialHtml,
  initialText,
  placeholder = "Write your message…",
  onChange,
  disabled = false,
}: RichTextComposerProps) {
  const [plainMode, setPlainMode] = useState(false);
  const [plainTextValue, setPlainTextValue] = useState(initialText ?? "");
  const [linkBarOpen, setLinkBarOpen] = useState(false);
  const [linkInput, setLinkInput] = useState("");
  const [linkError, setLinkError] = useState<string | null>(null);

  const linkInputRef = useRef<HTMLInputElement | null>(null);
  const plainTextareaRef = useRef<HTMLTextAreaElement | null>(null);
  const onChangeRef = useRef(onChange);
  onChangeRef.current = onChange;

  const initialContent =
    initialHtml && initialHtml.trim().length > 0
      ? sanitizeComposerHtml(initialHtml)
      : initialText
        ? plainTextToHtml(initialText)
        : "";

  const lastEmittedRef = useRef<{ html: string; text: string }>({
    html: initialContent,
    text: initialText ?? "",
  });

  const editor = useEditor({
    immediatelyRender: false,
    shouldRerenderOnTransaction: true,
    editable: !disabled,
    extensions: [
      StarterKit.configure({
        link: false,
        underline: false,
      }),
      Underline,
      Link.configure({
        openOnClick: false,
        autolink: true,
        defaultProtocol: "https",
        HTMLAttributes: {
          rel: "noopener noreferrer nofollow",
          target: "_blank",
          class: "text-primary underline underline-offset-2",
        },
      }),
    ],
    content: initialContent,
    editorProps: {
      transformPastedHTML: (html) => sanitizeComposerHtml(html),
      transformPastedText: (text) => sanitizePlainText(text),
      attributes: {
        "aria-label": "Rich text message editor",
        role: "textbox",
        "aria-multiline": "true",
        class:
          "min-h-[120px] max-h-[240px] overflow-y-auto px-3 py-2.5 text-sm text-foreground caret-foreground focus:outline-none",
      },
    },
    onUpdate: ({ editor: currentEditor }) => {
      const html = currentEditor.isEmpty ? "" : currentEditor.getHTML();
      const text = currentEditor.getText({ blockSeparator: "\n" });
      lastEmittedRef.current = { html, text };
      setPlainTextValue(text);
      onChangeRef.current({ html, text });
    },
  });

  useEffect(() => {
    if (!editor) return;
    editor.setEditable(!disabled);
  }, [editor, disabled]);

  useEffect(() => {
    if (linkBarOpen) {
      window.setTimeout(() => linkInputRef.current?.focus(), 0);
    }
  }, [linkBarOpen]);

  // Sync external updates (template insert, signature append, draft load, reply quote, reset)
  useEffect(() => {
    const incomingHtml = initialHtml ?? "";
    const incomingText = initialText ?? "";
    const hasHtml = incomingHtml.trim().length > 0;
    const isSameAsLastEmitted =
      incomingHtml === lastEmittedRef.current.html && incomingText === lastEmittedRef.current.text;

    if (isSameAsLastEmitted) {
      return;
    }

    const nextContent = hasHtml
      ? sanitizeComposerHtml(incomingHtml)
      : incomingText
        ? plainTextToHtml(incomingText)
        : "";
    if (editor) {
      const currentHtml = editor.isEmpty ? "" : editor.getHTML();
      const currentText = editor.getText({ blockSeparator: "\n" });
      if (nextContent !== currentHtml || incomingText !== currentText) {
        editor.commands.setContent(nextContent, { emitUpdate: false });
        const syncedHtml = editor.isEmpty ? "" : editor.getHTML();
        const syncedText = incomingText || editor.getText({ blockSeparator: "\n" });
        lastEmittedRef.current = { html: syncedHtml, text: syncedText };
        setPlainTextValue(syncedText);
      }
    } else {
      lastEmittedRef.current = { html: nextContent, text: incomingText };
      setPlainTextValue(incomingText);
    }
  }, [editor, initialHtml, initialText]);

  function handlePlainTextChange(rawText: string) {
    const nextText = sanitizePlainText(rawText);
    setPlainTextValue(nextText);
    const nextHtml = nextText ? plainTextToHtml(nextText) : "";
    lastEmittedRef.current = { html: nextHtml, text: nextText };
    if (editor) {
      editor.commands.setContent(nextHtml, { emitUpdate: false });
    }
    onChangeRef.current({ html: nextHtml, text: nextText });
  }

  function openLinkEditor() {
    if (!editor) return;
    const currentHref = (editor.getAttributes("link").href as string | undefined) ?? "";
    setLinkInput(currentHref);
    setLinkError(null);
    setLinkBarOpen(true);
  }

  function applyLink() {
    if (!editor) return;
    if (!linkInput.trim()) {
      editor.chain().focus().extendMarkRange("link").unsetLink().run();
      setLinkBarOpen(false);
      setLinkError(null);
      return;
    }
    const safeHref = normalizeSafeHref(linkInput);
    if (!safeHref) {
      setLinkError("Enter a valid http://, https://, or mailto: URL.");
      return;
    }
    editor.chain().focus().extendMarkRange("link").setLink({ href: safeHref }).run();
    setLinkBarOpen(false);
    setLinkError(null);
  }

  function removeLink() {
    if (!editor) return;
    editor.chain().focus().extendMarkRange("link").unsetLink().run();
    setLinkBarOpen(false);
    setLinkError(null);
  }

  function handleTogglePlainMode() {
    setLinkBarOpen(false);
    setLinkError(null);
    setPlainMode((prev) => {
      const next = !prev;
      window.setTimeout(() => {
        if (next) {
          plainTextareaRef.current?.focus();
        } else {
          editor?.commands.focus();
        }
      }, 0);
      return next;
    });
  }

  const toolbarButtons = [
    {
      id: "bold",
      label: "Bold",
      title: "Bold (Ctrl+B)",
      icon: Bold,
      isToggle: true,
      active: Boolean(editor?.isActive("bold")),
      disabled: disabled || plainMode || !editor,
      onClick: () => editor?.chain().focus().toggleBold().run(),
    },
    {
      id: "italic",
      label: "Italic",
      title: "Italic (Ctrl+I)",
      icon: Italic,
      isToggle: true,
      active: Boolean(editor?.isActive("italic")),
      disabled: disabled || plainMode || !editor,
      onClick: () => editor?.chain().focus().toggleItalic().run(),
    },
    {
      id: "underline",
      label: "Underline",
      title: "Underline (Ctrl+U)",
      icon: UnderlineIcon,
      isToggle: true,
      active: Boolean(editor?.isActive("underline")),
      disabled: disabled || plainMode || !editor,
      onClick: () => editor?.chain().focus().toggleUnderline().run(),
    },
    {
      id: "strike",
      label: "Strikethrough",
      title: "Strikethrough",
      icon: Strikethrough,
      isToggle: true,
      active: Boolean(editor?.isActive("strike")),
      disabled: disabled || plainMode || !editor,
      onClick: () => editor?.chain().focus().toggleStrike().run(),
    },
    {
      id: "bulletList",
      label: "Bullet list",
      title: "Bullet list",
      icon: List,
      isToggle: true,
      active: Boolean(editor?.isActive("bulletList")),
      disabled: disabled || plainMode || !editor,
      onClick: () => editor?.chain().focus().toggleBulletList().run(),
    },
    {
      id: "orderedList",
      label: "Numbered list",
      title: "Numbered list",
      icon: ListOrdered,
      isToggle: true,
      active: Boolean(editor?.isActive("orderedList")),
      disabled: disabled || plainMode || !editor,
      onClick: () => editor?.chain().focus().toggleOrderedList().run(),
    },
    {
      id: "blockquote",
      label: "Blockquote",
      title: "Blockquote",
      icon: Quote,
      isToggle: true,
      active: Boolean(editor?.isActive("blockquote")),
      disabled: disabled || plainMode || !editor,
      onClick: () => editor?.chain().focus().toggleBlockquote().run(),
    },
    {
      id: "link",
      label: "Add or edit link",
      title: "Add or edit link",
      icon: Link2,
      isToggle: true,
      active: Boolean(editor?.isActive("link")) || linkBarOpen,
      disabled: disabled || plainMode || !editor,
      onClick: openLinkEditor,
    },
    {
      id: "clearFormatting",
      label: "Clear formatting",
      title: "Clear formatting",
      icon: RemoveFormatting,
      isToggle: false,
      active: false,
      disabled: disabled || plainMode || !editor,
      onClick: () => editor?.chain().focus().unsetAllMarks().clearNodes().run(),
    },
    {
      id: "undo",
      label: "Undo",
      title: "Undo (Ctrl+Z)",
      icon: Undo2,
      isToggle: false,
      active: false,
      disabled: disabled || plainMode || !editor || !editor.can().undo(),
      onClick: () => editor?.chain().focus().undo().run(),
    },
    {
      id: "redo",
      label: "Redo",
      title: "Redo (Ctrl+Shift+Z)",
      icon: Redo2,
      isToggle: false,
      active: false,
      disabled: disabled || plainMode || !editor || !editor.can().redo(),
      onClick: () => editor?.chain().focus().redo().run(),
    },
  ];

  const showPlaceholder = !plainMode && (!editor || editor.isEmpty) && plainTextValue.length === 0;

  return (
    <div className="overflow-hidden rounded-lg border border-input bg-background transition-colors duration-150 focus-within:border-ring focus-within:ring-2 focus-within:ring-ring/20">
      {/* Formatting Toolbar */}
      <div
        role="toolbar"
        aria-label="Message formatting"
        className="flex flex-wrap items-center gap-0.5 border-b border-border bg-muted/40 px-1.5 py-1"
      >
        {toolbarButtons.map((btn) => {
          const Icon = btn.icon;
          return (
            <button
              key={btn.id}
              type="button"
              title={btn.title}
              aria-label={btn.label}
              aria-pressed={btn.isToggle ? btn.active : undefined}
              disabled={btn.disabled}
              onClick={btn.onClick}
              className={cn(
                "inline-flex min-h-11 min-w-11 cursor-pointer items-center justify-center rounded-md text-xs transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-ring disabled:cursor-not-allowed disabled:opacity-40 sm:min-h-8 sm:min-w-8",
                btn.active
                  ? "bg-accent text-primary ring-1 ring-primary/30"
                  : "text-muted-foreground hover:bg-muted hover:text-foreground",
              )}
            >
              <Icon className="size-3.5" aria-hidden="true" />
            </button>
          );
        })}

        <button
          type="button"
          title={plainMode ? "Switch to rich text editor" : "Switch to plain text mode"}
          aria-label={plainMode ? "Switch to rich text editor" : "Switch to plain text mode"}
          aria-pressed={plainMode}
          disabled={disabled}
          onClick={handleTogglePlainMode}
          className={cn(
            "ms-auto inline-flex min-h-11 cursor-pointer items-center gap-1 rounded-md px-2 text-[11px] font-medium transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-ring sm:min-h-8",
            plainMode
              ? "bg-accent text-primary ring-1 ring-primary/30"
              : "text-muted-foreground hover:bg-muted hover:text-foreground",
          )}
        >
          <Code2 className="size-3.5" aria-hidden="true" />
          <span>{plainMode ? "Plain" : "Rich"}</span>
        </button>
      </div>

      {/* Inline Link Editor Bar */}
      {linkBarOpen && !plainMode && (
        <div className="space-y-1 border-b border-border bg-muted/30 px-2.5 py-2">
          <div className="flex flex-wrap items-center gap-1.5">
            <input
              ref={linkInputRef}
              type="url"
              value={linkInput}
              onChange={(e) => {
                setLinkInput(e.target.value);
                setLinkError(null);
              }}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault();
                  applyLink();
                } else if (e.key === "Escape") {
                  e.preventDefault();
                  setLinkBarOpen(false);
                  setLinkError(null);
                  editor?.commands.focus();
                }
              }}
              placeholder="https://example.com"
              aria-label="Link URL"
              className="min-h-11 min-w-0 flex-1 rounded-md border border-input bg-background px-2.5 text-base text-foreground placeholder:text-muted-foreground focus:border-ring focus:outline-none sm:min-h-9 md:text-sm"
            />
            <button
              type="button"
              onClick={applyLink}
              aria-label="Apply link"
              title="Apply link"
              className="inline-flex min-h-11 cursor-pointer items-center gap-1 rounded-md bg-primary px-2.5 text-xs font-medium text-primary-foreground transition-opacity duration-150 hover:opacity-90 focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-ring sm:min-h-9"
            >
              <Check className="size-3.5" aria-hidden="true" />
              <span>Apply</span>
            </button>
            {editor?.isActive("link") && (
              <button
                type="button"
                onClick={removeLink}
                aria-label="Remove link"
                title="Remove link"
                className="inline-flex min-h-11 min-w-11 cursor-pointer items-center justify-center gap-1 rounded-md border border-border bg-background px-2 text-xs text-muted-foreground transition-colors duration-150 hover:bg-muted hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-ring sm:min-h-9 sm:min-w-9"
              >
                <Unlink className="size-3.5" aria-hidden="true" />
              </button>
            )}
            <button
              type="button"
              onClick={() => {
                setLinkBarOpen(false);
                setLinkError(null);
                editor?.commands.focus();
              }}
              aria-label="Cancel link edit"
              title="Cancel link edit"
              className="inline-flex min-h-11 min-w-11 cursor-pointer items-center justify-center rounded-md text-muted-foreground transition-colors duration-150 hover:bg-muted hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-ring sm:min-h-9 sm:min-w-9"
            >
              <X className="size-3.5" aria-hidden="true" />
            </button>
          </div>
          {linkError && (
            <p role="alert" className="text-[11px] font-medium text-destructive">
              {linkError}
            </p>
          )}
        </div>
      )}

      {/* Editor Surface + Synced Plain-Text Textarea (keeps accessibility & E2E fill compatibility) */}
      <div className="relative bg-background">
        <textarea
          ref={plainTextareaRef}
          rows={5}
          value={plainTextValue}
          disabled={disabled}
          onChange={(e) => handlePlainTextChange(e.target.value)}
          placeholder={placeholder}
          aria-label="Message body"
          tabIndex={plainMode ? 0 : -1}
          className={
            plainMode
              ? "block min-h-[120px] max-h-[240px] w-full resize-y bg-background px-3 py-2.5 text-sm text-foreground caret-foreground placeholder:text-muted-foreground focus:outline-none"
              : "sr-only"
          }
        />

        {!plainMode && (
          <div
            className={cn(
              "relative min-h-[120px] bg-background text-foreground",
              "[&_.ProseMirror_p]:my-1 [&_.ProseMirror_p:first-child]:mt-0 [&_.ProseMirror_p:last-child]:mb-0",
              "[&_.ProseMirror_ul]:my-1.5 [&_.ProseMirror_ul]:list-disc [&_.ProseMirror_ul]:ps-5",
              "[&_.ProseMirror_ol]:my-1.5 [&_.ProseMirror_ol]:list-decimal [&_.ProseMirror_ol]:ps-5",
              "[&_.ProseMirror_blockquote]:my-2 [&_.ProseMirror_blockquote]:border-s-2 [&_.ProseMirror_blockquote]:border-primary/50 [&_.ProseMirror_blockquote]:ps-3 [&_.ProseMirror_blockquote]:text-muted-foreground",
              "[&_.ProseMirror_code]:rounded [&_.ProseMirror_code]:bg-muted [&_.ProseMirror_code]:px-1 [&_.ProseMirror_code]:py-0.5 [&_.ProseMirror_code]:font-mono [&_.ProseMirror_code]:text-xs",
              "[&_.ProseMirror_pre]:my-2 [&_.ProseMirror_pre]:overflow-x-auto [&_.ProseMirror_pre]:rounded-md [&_.ProseMirror_pre]:border [&_.ProseMirror_pre]:border-border [&_.ProseMirror_pre]:bg-muted/60 [&_.ProseMirror_pre]:p-2.5 [&_.ProseMirror_pre]:font-mono [&_.ProseMirror_pre]:text-xs",
              "[&_.ProseMirror_a]:text-primary [&_.ProseMirror_a]:underline",
            )}
          >
            {showPlaceholder && (
              <span
                aria-hidden="true"
                className="pointer-events-none absolute start-3 top-2.5 text-sm text-muted-foreground"
              >
                {placeholder}
              </span>
            )}
            <EditorContent editor={editor} />
          </div>
        )}
      </div>
    </div>
  );
}

export default RichTextComposer;
