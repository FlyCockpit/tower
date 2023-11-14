import { readdirSync, readFileSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { describe, expect, it } from "vitest";

/**
 * Static guard for FlyCockpit's scroll-chaining contract.
 *
 * Nested scroll boxes inside a scrolling page or dialog must let the wheel/trackpad gesture chain
 * outward once they reach their own top/bottom limit, so they must not carry vertical scroll
 * containment (`overscroll-contain` / `overscroll-y-contain` / `overscroll-none`). Containment is
 * only allowed on root page shells, modal overlays and explicitly marked standalone viewport panes
 * (`data-overscroll-pane`).
 */

const WEB_ROOT = resolve(import.meta.dirname, "..", "..");
const WORKSPACE_ROOT = resolve(WEB_ROOT, "..", "..");
const WEB_SRC_ROOT = resolve(WEB_ROOT, "src");
const SCANNABLE_EXTENSIONS = [".ts", ".tsx", ".astro"];

/** `overscroll-contain`, `overscroll-y-contain`, `overscroll-none`, `overscroll-y-none`. */
const VERTICAL_CONTAINMENT = /\boverscroll-(?:y-)?(?:contain|none)\b/g;

const ALLOWED_FILE_PREFIXES: ReadonlyArray<readonly [prefix: string, reason: string]> = [
  [
    "apps/web/src/pages/",
    "standalone h-svh root page shell (top-level scroller, nothing to chain to)",
  ],
];

const ALLOWED_ELEMENT_MARKERS: ReadonlyArray<readonly [marker: string, reason: string]> = [
  ["data-overscroll-pane", "explicitly marked standalone viewport pane"],
  ['id="main-content"', "root <main> page shell scroller"],
  ["h-svh", "standalone h-svh root page wrapper"],
  ['role="dialog"', "modal dialog overlay"],
  ["aria-modal", "modal overlay"],
  ['data-app-nav="sidebar"', "sticky full-height desktop sidebar pane"],
];

export interface OverscrollViolation {
  file: string;
  line: number;
  className: string;
  element: string;
}

/**
 * Returns the text of the enclosing JSX/HTML opening tag for a character offset, tolerating
 * multi-line tags, quoted attribute values and nested `{...}` expressions.
 */
function enclosingOpeningTag(content: string, offset: number): string | null {
  const starts = [...content.slice(0, offset).matchAll(/</g)]
    .map((match) => match.index ?? -1)
    .reverse();

  for (const start of starts) {
    let braceDepth = 0;
    let quote: string | null = null;

    for (let i = start + 1; i < content.length; i += 1) {
      const char = content[i];
      if (quote) {
        if (char === "\\") {
          i += 1;
          continue;
        }
        if (char === quote) quote = null;
        continue;
      }
      if (char === '"' || char === "'" || char === "`") {
        quote = char;
        continue;
      }
      if (char === "{") {
        braceDepth += 1;
        continue;
      }
      if (char === "}") {
        braceDepth = Math.max(0, braceDepth - 1);
        continue;
      }
      if (char === "<" && braceDepth === 0) break;
      if (char === ">" && braceDepth === 0) {
        // Only accept this tag when the offset really sits inside its attribute list.
        return offset < i ? content.slice(start, i + 1) : null;
      }
    }
  }

  return null;
}

function isAllowedElement(tag: string): boolean {
  return ALLOWED_ELEMENT_MARKERS.some(([marker]) => tag.includes(marker));
}

function isAllowedFile(relativePath: string): boolean {
  return ALLOWED_FILE_PREFIXES.some(([prefix]) => relativePath.startsWith(prefix));
}

/**
 * Audits one file's contents and returns every vertical scroll-containment class that is not
 * covered by the allowlist. Exported so the guard itself can be regression tested.
 */
export function auditOverscrollSource(
  relativePath: string,
  content: string,
): OverscrollViolation[] {
  if (isAllowedFile(relativePath)) return [];

  const violations: OverscrollViolation[] = [];
  const lines = content.split("\n");
  let offset = 0;

  for (const [index, lineText] of lines.entries()) {
    for (const match of lineText.matchAll(VERTICAL_CONTAINMENT)) {
      const matchOffset = offset + (match.index ?? 0);
      const tag = enclosingOpeningTag(content, matchOffset);
      // Only class-attribute hits matter; stray prose in comments must not trip the guard.
      const insideClassAttribute = tag !== null && /\b(class|className)\s*=/.test(tag);
      if (tag !== null && insideClassAttribute && isAllowedElement(tag)) continue;
      if (!insideClassAttribute) continue;

      violations.push({
        file: relativePath,
        line: index + 1,
        className: match[0],
        element: tag ?? lineText.trim(),
      });
    }
    offset += lineText.length + 1;
  }

  return violations;
}

function listSourceFiles(dir: string): string[] {
  const files: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const fullPath = join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...listSourceFiles(fullPath));
      continue;
    }
    if (!SCANNABLE_EXTENSIONS.some((extension) => entry.name.endsWith(extension))) continue;
    if (/\.test\.(?:ts|tsx)$/.test(entry.name)) continue;
    files.push(fullPath);
  }
  return files;
}

function reportViolation(violation: OverscrollViolation): string {
  const elementPreview = violation.element.replace(/\s+/g, " ").slice(0, 160);
  return [
    `${violation.file}:${violation.line} applies vertical scroll containment`,
    `(${violation.className}) to a nested scroll box:`,
    `  ${elementPreview}`,
    "Fix: drop the vertical containment class so wheel scrolling chains to the outer scroller.",
    "Opt out only if this is a root page shell, a modal overlay, or a standalone viewport pane:",
    '  - root page shell / <main id="main-content"> / h-svh wrapper, or',
    '  - add data-overscroll-pane="" to the element.',
  ].join("\n");
}

describe("nested vertical scroll containment guard", () => {
  it("flags vertical containment on an unmarked nested scroll box", () => {
    const violations = auditOverscrollSource(
      "apps/web/src/islands/views/FakeFloatingList.tsx",
      [
        "export function FakeFloatingList() {",
        "  return (",
        "    <div>",
        '      <div className="absolute mt-1 max-h-60 overflow-y-auto overscroll-contain" />',
        "    </div>",
        "  );",
        "}",
      ].join("\n"),
    );

    expect(violations).toHaveLength(1);
    expect(violations[0]).toMatchObject({
      file: "apps/web/src/islands/views/FakeFloatingList.tsx",
      line: 4,
      className: "overscroll-contain",
    });
    expect(reportViolation(violations[0] as OverscrollViolation)).toContain(
      "apps/web/src/islands/views/FakeFloatingList.tsx:4",
    );
  });

  it("flags y-axis containment and none but ignores horizontal containment and auto", () => {
    const source = [
      "export function Rows() {",
      "  return (",
      '    <div className="overflow-x-auto overscroll-x-contain" />',
      "  );",
      "}",
      "",
      "export function More() {",
      "  return (",
      "    <>",
      '      <div className="overflow-y-auto overscroll-y-contain" />',
      '      <div className="overflow-y-auto overscroll-none" />',
      '      <div className="overflow-y-auto overscroll-auto overscroll-y-auto" />',
      "    </>",
      "  );",
      "}",
    ].join("\n");

    const violations = auditOverscrollSource("apps/web/src/islands/views/Rows.tsx", source);
    expect(violations.map((violation) => [violation.line, violation.className])).toEqual([
      [10, "overscroll-y-contain"],
      [11, "overscroll-none"],
    ]);
  });

  it("allows marked panes, root shells and modal overlays", () => {
    const source = [
      "export function Shell() {",
      "  return (",
      "    <main",
      '      id="main-content"',
      '      className="min-h-0 overflow-y-auto overscroll-contain"',
      "    >",
      '      <div data-overscroll-pane="" className="flex-1 overflow-y-auto overscroll-contain" />',
      '      <div role="dialog" className="overflow-y-auto overscroll-contain" />',
      '      <div aria-modal="true" className="overflow-y-auto overscroll-contain" />',
      '      <aside data-app-nav="sidebar" className="overflow-y-auto overscroll-contain" />',
      "    </main>",
      "  );",
      "}",
    ].join("\n");

    expect(auditOverscrollSource("apps/web/src/islands/views/Shell.tsx", source)).toEqual([]);
    expect(
      auditOverscrollSource(
        "apps/web/src/pages/login.astro",
        '<main class="h-svh overflow-y-auto overscroll-contain"></main>',
      ),
    ).toEqual([]);
  });

  it("associates multi-line tags and skips preceding siblings and markup in expressions", () => {
    const source = [
      "export function Rows() {",
      "  return (",
      "    <div>",
      '      <span className="text-xs">Label</span>',
      "      <div",
      '        role="listbox"',
      '        aria-label={label ?? "Options"}',
      '        className="absolute max-h-60 overflow-y-auto overscroll-contain"',
      "      >",
      '        <div className="overflow-y-auto overscroll-contain" />',
      "      </div>",
      "    </div>",
      "  );",
      "}",
    ].join("\n");

    const violations = auditOverscrollSource("apps/web/src/islands/views/Rows.tsx", source);
    expect(violations.map((violation) => violation.line)).toEqual([8, 10]);
  });

  it("ignores prose in comments that merely mentions the class name", () => {
    const source = [
      "export function Documented() {",
      "  // Never add overscroll-contain here: it traps the wheel at the boundary.",
      '  return <div className="overflow-y-auto" />;',
      "}",
    ].join("\n");

    expect(auditOverscrollSource("apps/web/src/islands/views/Documented.tsx", source)).toEqual([]);
  });

  it("finds no unmarked nested vertical containment anywhere in apps/web/src", () => {
    const files = listSourceFiles(WEB_SRC_ROOT);
    expect(files.length).toBeGreaterThan(0);

    const violations = files.flatMap((file) =>
      auditOverscrollSource(relative(WORKSPACE_ROOT, file), readFileSync(file, "utf8")),
    );

    expect(violations.map(reportViolation).join("\n\n")).toBe("");
  });
});
