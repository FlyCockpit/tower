import type { MailFolderSummary, MailMessageView } from "@tower/contracts";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import {
  isMoveLikeMailPatch,
  keepsOpenSelectionWhenSearchStarts,
  MailView,
  mailSelectionContext,
  resolveMailActiveMessage,
  resolveMailShortcutTarget,
  snapshotForMessage,
} from "./MailView.tsx";

// The oRPC client is only touched from effects, which `renderToStaticMarkup`
// never runs — keep the module inert so no real network layer is built.
vi.mock("../lib/orpc-client.ts", () => ({
  towerRpc: {
    mail: {
      drafts: { list: () => Promise.resolve({ drafts: [] }) },
      messages: {
        get: () => Promise.resolve({ message: {} }),
        update: () => Promise.resolve({}),
        bulk: () => Promise.resolve({ processedIds: [], skippedIds: [] }),
      },
    },
  },
  getOrpcErrorMessage: (_err: unknown, fallback: string) => fallback,
}));

function makeMessage(overrides: Partial<MailMessageView> = {}): MailMessageView {
  return {
    id: "msg-1",
    mailboxId: "mb_primary",
    threadId: "thread-1",
    direction: "inbound",
    status: "received",
    folderId: null,
    fromName: "Ada Lovelace",
    fromAddress: "ada@example.com",
    to: ["me@example.com"],
    cc: [],
    subject: "Hello",
    snippet: "hello world",
    textBody: "hello world",
    hasRemoteImages: false,
    read: true,
    starred: false,
    answered: false,
    forwarded: false,
    labels: [],
    spamScore: 0,
    spamVerdict: "inbox",
    authSummary: { spf: "pass", dkim: "pass", dmarc: "pass" },
    attachments: [],
    receivedAt: "2026-01-01T10:00:00.000Z",
    ...overrides,
  };
}

function makeFolder(overrides: Partial<MailFolderSummary> = {}): MailFolderSummary {
  return {
    id: "inbox",
    name: "Inbox",
    kind: "system",
    unreadCount: 0,
    totalCount: 0,
    ...overrides,
  };
}

const folders: MailFolderSummary[] = [
  makeFolder(),
  makeFolder({ id: "archive", name: "Archive" }),
  makeFolder({ id: "custom-1", name: "Projects", kind: "custom" }),
];

function renderMailHtml(overrides: Partial<Parameters<typeof MailView>[0]> = {}) {
  return renderToStaticMarkup(
    <MailView
      folders={folders}
      messages={[]}
      activeFolder="inbox"
      onSelectFolder={() => {}}
      onOpenCompose={() => {}}
      onUpdateMessage={async () => {}}
      {...overrides}
    />,
  );
}

function readerHtml(html: string): string {
  const start = html.indexOf('aria-label="Message reader"');
  expect(start).toBeGreaterThanOrEqual(0);
  return html.slice(start);
}

function rowHtml(html: string): string {
  const start = html.indexOf('aria-label="Message list"');
  const end = html.indexOf('aria-label="Message reader"');
  expect(start).toBeGreaterThanOrEqual(0);
  expect(end).toBeGreaterThan(start);
  return html.slice(start, end);
}

describe("mailSelectionContext", () => {
  it("captures mailbox and folder as one synchronous guard", () => {
    expect(mailSelectionContext("mb_1", "inbox")).toBe("mb_1:inbox");
    expect(mailSelectionContext("mb_2", "inbox")).not.toBe(mailSelectionContext("mb_1", "inbox"));
    expect(mailSelectionContext("mb_1", "archive")).not.toBe(mailSelectionContext("mb_1", "inbox"));
  });
});

describe("resolveMailActiveMessage", () => {
  const alpha = makeMessage({ id: "a", subject: "Alpha" });
  const beta = makeMessage({ id: "b", subject: "Beta" });
  const gamma = makeMessage({ id: "c", subject: "Gamma" });
  const inboxContext = mailSelectionContext("mb_primary", "inbox");

  it("prefers the fresh copy from the current results", () => {
    const results = [gamma, alpha];
    expect(resolveMailActiveMessage(results, [alpha, beta, gamma], "a", inboxContext, null)).toBe(
      alpha,
    );
  });

  it("keeps the open message when a search excludes it but the page copy still exists", () => {
    const kept = snapshotForMessage(beta, inboxContext);
    expect(
      resolveMailActiveMessage([alpha, gamma], [alpha, beta, gamma], "b", inboxContext, kept),
    ).toBe(beta);
  });

  it("keeps the search-start saved message while selectedId is null (auto-opened)", () => {
    // Folder entry auto-shows the first message without a user pick, so
    // selectedId is null. When the user starts typing a search, the
    // search-start effect saves that shown copy; an excluding search must
    // keep it open instead of falling back to the first result.
    const kept = snapshotForMessage(alpha, inboxContext);
    expect(resolveMailActiveMessage([beta], [alpha, beta, gamma], null, inboxContext, kept)).toBe(
      alpha,
    );
    // Saved snapshot alone (left both lists): reader keeps reading position.
    expect(resolveMailActiveMessage([beta], [beta, gamma], null, inboxContext, kept)).toBe(alpha);
    // And when it IS in the results the fresh copy wins.
    expect(
      resolveMailActiveMessage([alpha, beta], [alpha, beta, gamma], null, inboxContext, kept),
    ).toBe(alpha);
  });

  it("keeps the open message from the saved snapshot when it left both lists", () => {
    const kept = snapshotForMessage(beta, inboxContext);
    expect(resolveMailActiveMessage([alpha], [alpha], "b", inboxContext, kept)).toBe(beta);
  });

  it("falls back to the first result after a folder or mailbox switch (context mismatch)", () => {
    const kept = snapshotForMessage(beta, mailSelectionContext("mb_other", "inbox"));
    expect(resolveMailActiveMessage([alpha], [alpha, beta], "b", inboxContext, kept)).toBe(alpha);
    const archiveContext = mailSelectionContext("mb_primary", "archive");
    expect(resolveMailActiveMessage([gamma], [beta, gamma], "b", archiveContext, kept)).toBe(gamma);
    // Same-context guard also holds with selectedId null: after a switch a
    // snapshot saved on the previous page must not resurrect its message
    // (the switch effect drops it; the guard covers the render in between).
    const staleKeep = snapshotForMessage(beta, inboxContext);
    expect(resolveMailActiveMessage([gamma], [beta, gamma], null, archiveContext, staleKeep)).toBe(
      gamma,
    );
  });

  it("falls back to the first result with no selection (delete/archive refresh)", () => {
    expect(resolveMailActiveMessage([beta, gamma], [beta, gamma], null, inboxContext, null)).toBe(
      beta,
    );
  });

  it("returns null for an empty list", () => {
    expect(resolveMailActiveMessage([], [], null, inboxContext, null)).toBeNull();
    expect(resolveMailActiveMessage([], [], "a", inboxContext, null)).toBeNull();
  });

  it("prefers the explicitly selected results copy even without a saved copy", () => {
    expect(resolveMailActiveMessage([alpha], [alpha], "a", inboxContext, null)).toBe(alpha);
  });
});

describe("resolveMailShortcutTarget", () => {
  const list = [makeMessage({ id: "a" }), makeMessage({ id: "b" }), makeMessage({ id: "c" })];

  it("starts at the first result when the open message is outside the results (J and K)", () => {
    expect(resolveMailShortcutTarget(list, "z", "next")).toBe(list[0]);
    expect(resolveMailShortcutTarget(list, "z", "prev")).toBe(list[0]);
    expect(resolveMailShortcutTarget(list, null, "next")).toBe(list[0]);
  });

  it("steps next and prev from the open message", () => {
    expect(resolveMailShortcutTarget(list, "a", "next")).toBe(list[1]);
    expect(resolveMailShortcutTarget(list, "b", "next")).toBe(list[2]);
    expect(resolveMailShortcutTarget(list, "b", "prev")).toBe(list[0]);
  });

  it("clamps at both ends of the list", () => {
    expect(resolveMailShortcutTarget(list, "c", "next")).toBe(list[2]);
    expect(resolveMailShortcutTarget(list, "a", "prev")).toBe(list[0]);
  });

  it("returns null when there are no results", () => {
    expect(resolveMailShortcutTarget([], "a", "next")).toBeNull();
  });
});

describe("isMoveLikeMailPatch", () => {
  it("flags archive, trash, spam and folder moves", () => {
    expect(isMoveLikeMailPatch({ status: "archived" })).toBe(true);
    expect(isMoveLikeMailPatch({ status: "trashed" })).toBe(true);
    expect(isMoveLikeMailPatch({ status: "spam" })).toBe(true);
    expect(isMoveLikeMailPatch({ status: "received", folderId: "custom-1" })).toBe(true);
    expect(isMoveLikeMailPatch({ status: "received", folderId: null })).toBe(true);
    expect(isMoveLikeMailPatch({ folderId: "custom-1" })).toBe(true);
  });

  it("flags snoozing but not read/star flags", () => {
    expect(isMoveLikeMailPatch({ snoozedUntil: "2026-01-02T10:00:00.000Z" })).toBe(true);
    expect(isMoveLikeMailPatch({ snoozedUntil: null })).toBe(true);
    expect(isMoveLikeMailPatch({ read: true })).toBe(false);
    expect(isMoveLikeMailPatch({ starred: true })).toBe(false);
  });
});

describe("snapshotForMessage", () => {
  const alpha = makeMessage({ id: "a", subject: "Alpha" });
  const inboxContext = mailSelectionContext("mb_primary", "inbox");

  it("tags the saved copy with the page it was saved on", () => {
    expect(snapshotForMessage(alpha, inboxContext)).toEqual({
      message: alpha,
      context: inboxContext,
    });
  });
});

describe("keepsOpenSelectionWhenSearchStarts", () => {
  it("saves only on the empty → non-empty transition", () => {
    expect(keepsOpenSelectionWhenSearchStarts("", "x")).toBe(true);
    expect(keepsOpenSelectionWhenSearchStarts("   ", "x")).toBe(true);
    expect(keepsOpenSelectionWhenSearchStarts("x", "xy")).toBe(false);
    expect(keepsOpenSelectionWhenSearchStarts("x", "")).toBe(false);
    expect(keepsOpenSelectionWhenSearchStarts("", "")).toBe(false);
  });
});

describe("MailView reader (open message while searching)", () => {
  const alpha = makeMessage({ id: "a", subject: "Alpha report" });
  const beta = makeMessage({ id: "b", subject: "Beta status" });
  const gamma = makeMessage({ id: "c", subject: "Gamma notes" });
  const page = [alpha, beta, gamma];

  it("opens the first message of a folder with no prior selection", () => {
    expect(readerHtml(renderMailHtml({ messages: page }))).toContain("Alpha report");
  });

  it("keeps the auto-opened message when a later search excludes it", () => {
    // Production path: folder entry auto-shows alpha with selectedId null.
    // When the user types the first search character, the search-start
    // effect saves exactly that shown copy (snapshotForMessage, gated by
    // keepsOpenSelectionWhenSearchStarts). A search narrowing results to
    // beta must not replace it. `searchResults` is internal state, so this
    // drives the same state machine through the exported pure helpers the
    // component uses.
    const inboxContext = mailSelectionContext("mb_primary", "inbox");
    expect(keepsOpenSelectionWhenSearchStarts("", "b")).toBe(true);
    const kept = snapshotForMessage(alpha, inboxContext);
    // Search excludes alpha; page copy still exists → alpha stays open.
    expect(resolveMailActiveMessage([beta], page, null, inboxContext, kept)).toBe(alpha);
    // Clearing the search puts alpha back in the results → still alpha.
    expect(resolveMailActiveMessage(page, page, null, inboxContext, kept)).toBe(alpha);
  });

  it("opens the message the user picked and highlights only its row", () => {
    const html = readerHtml(renderMailHtml({ messages: page, initialSelectedId: "b" }));
    expect(html).toContain("Beta status");
    expect(html).not.toContain("Alpha report");
    const rows = rowHtml(renderMailHtml({ messages: page, initialSelectedId: "b" }));
    expect(rows.match(/aria-label="Open message: Beta status"/g)?.length).toBe(1);
    expect(rows).toContain('aria-label="Open message: Alpha report"');
    expect(rows).toContain('aria-label="Open message: Gamma notes"');
    expect(rows.match(/bg-accent\/70/g)?.length).toBe(1);
  });

  it("keeps today's empty-folder behaviour when nothing is open", () => {
    const html = readerHtml(renderMailHtml({ messages: [] }));
    expect(html).toContain("Select a message to read");
  });

  it("lands on the first message of the new folder after a folder switch", () => {
    // Beta was picked on the inbox page; the archive page does not contain it,
    // so today's filtered[0] fallback must pick the new page's first message.
    const archived = [makeMessage({ id: "g", subject: "Gamma notes", status: "archived" })];
    const html = readerHtml(
      renderMailHtml({ messages: archived, activeFolder: "archive", initialSelectedId: "b" }),
    );
    expect(html).toContain("Gamma notes");
    expect(html).not.toContain("Beta status");
  });

  it("lands on the first message of the new mailbox after a mailbox switch", () => {
    // Cycle-3 P1 regression: a message picked/saved on mb_primary must never
    // be shown under mb_other's context. The context differs, so resolution
    // falls back to the new page's first result even when the old page's
    // copy is still in the `messages` prop during the switch refresh.
    const staleKeep = snapshotForMessage(alpha, mailSelectionContext("mb_primary", "inbox"));
    const otherPrimary = makeMessage({ id: "d", subject: "Delta mailbox", mailboxId: "mb_other" });
    const otherSecond = makeMessage({
      id: "e",
      subject: "Echo mailbox",
      mailboxId: "mb_other",
    });
    const otherContext = mailSelectionContext("mb_other", "inbox");
    expect(
      resolveMailActiveMessage(
        [otherPrimary, otherSecond],
        [alpha, otherPrimary],
        "a",
        otherContext,
        staleKeep,
      ),
    ).toBe(otherPrimary);
    expect(
      resolveMailActiveMessage(
        [otherPrimary, otherSecond],
        [otherPrimary, otherSecond],
        null,
        otherContext,
        staleKeep,
      ),
    ).toBe(otherPrimary);
  });

  it("lists every message of the folder in the list pane", () => {
    const html = rowHtml(renderMailHtml({ messages: page }));
    expect(html).toContain("Alpha report");
    expect(html).toContain("Beta status");
    expect(html).toContain("Gamma notes");
  });
});
