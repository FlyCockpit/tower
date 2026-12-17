import type { WorkspaceGroup } from "@tower/contracts";
import {
  Badge,
  Button,
  Card,
  Disclosure,
  EmptyState,
  Input,
  Modal,
  SectionHeader,
  Select,
  TabButton,
  Tabs,
  Textarea,
} from "@tower/ui";
import {
  AlertTriangle,
  Ban,
  BookUser,
  Building2,
  Check,
  Copy,
  Download,
  Edit3,
  Mail,
  Phone,
  Plus,
  RefreshCw,
  Search,
  Share2,
  ShieldCheck,
  Trash2,
  Upload,
  UserPlus,
  Users,
  X,
} from "lucide-react";
import {
  type ChangeEvent,
  type SyntheticEvent,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { getOrpcErrorMessage, towerRpc } from "../lib/orpc-client.ts";
import { PrincipalAutocomplete, type PrincipalOption } from "./PrincipalAutocomplete.tsx";

export interface ContactsViewProps {
  mailboxes?: Array<{ id: string; primaryAddress: string; displayName: string }>;
  onComposeTo?: (email: string) => void;
}

interface AddressBookItem {
  id: string;
  mailboxId: string | null;
  ownerUserId?: string;
  name: string;
  description: string;
  ctag?: string;
  cardCount?: number;
  createdAt?: string;
  updatedAt?: string;
}

interface ContactCardItem {
  id: string;
  addressBookId: string;
  uid: string;
  fullName: string;
  email: string;
  emails?: string[];
  phone: string;
  phones?: string[];
  organization: string;
  title?: string | null;
  rawVcard?: string;
  rawVCard?: string;
  etag?: string;
  updatedAt?: string;
}

interface AddressBookGrantItem {
  id: string;
  addressBookId: string;
  granteeType: "user" | "group";
  granteeId: string;
  permission: "read" | "write";
  grantedByUserId?: string;
  createdAt: string;
}

interface PersonalContactItem {
  id: string;
  email: string;
  displayName: string;
  source: "manual" | "collected";
  blocked: boolean;
  avatarUrl: string | null;
  notes: string;
  lastContactedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

interface DirectoryUserItem {
  id: string;
  email: string;
  displayName: string;
  avatarUrl: string | null;
  role: string;
  directoryFields?: Record<string, unknown> | null;
}

type ContactsTab = "books" | "personal" | "directory";
type PersonalFilter = "all" | "manual" | "collected" | "blocked";

function getInitials(name: string, fallback = "?"): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return fallback.slice(0, 2).toUpperCase();
  if (parts.length === 1) return (parts[0] ?? fallback).slice(0, 2).toUpperCase();
  return `${parts[0]?.[0] ?? ""}${parts[parts.length - 1]?.[0] ?? ""}`.toUpperCase();
}

function getCardEmails(card: ContactCardItem): string[] {
  if (Array.isArray(card.emails) && card.emails.length > 0) {
    return card.emails.filter(Boolean);
  }
  return card.email ? [card.email] : [];
}

function getCardPhones(card: ContactCardItem): string[] {
  if (Array.isArray(card.phones) && card.phones.length > 0) {
    return card.phones.filter(Boolean);
  }
  return card.phone ? [card.phone] : [];
}

function escapeVcardText(value: string): string {
  return value
    .replace(/\\/g, "\\\\")
    .replace(/\r?\n/g, "\\n")
    .replace(/;/g, "\\;")
    .replace(/,/g, "\\,");
}

function buildClientVcard4(card: ContactCardItem): string {
  const existing = (card.rawVCard ?? card.rawVcard ?? "").trim();
  if (existing.includes("BEGIN:VCARD")) {
    return existing.endsWith("\n") ? existing : `${existing}\r\n`;
  }

  const lines = [
    "BEGIN:VCARD",
    "VERSION:4.0",
    `UID:${escapeVcardText(card.uid || card.id)}`,
    `FN:${escapeVcardText(card.fullName)}`,
  ];

  if (card.organization?.trim()) {
    lines.push(`ORG:${escapeVcardText(card.organization.trim())}`);
  }
  if (card.title?.trim()) {
    lines.push(`TITLE:${escapeVcardText(card.title.trim())}`);
  }
  for (const email of getCardEmails(card)) {
    lines.push(`EMAIL;TYPE=work:${email.trim()}`);
  }
  for (const phone of getCardPhones(card)) {
    lines.push(`TEL;TYPE=cell:${phone.trim()}`);
  }
  lines.push("END:VCARD");
  return `${lines.join("\r\n")}\r\n`;
}

function formatRoleLabel(role: string): string {
  const known: Record<string, string> = {
    super_admin: "Super Admin",
    mail_admin: "Mail Admin",
    org_admin: "Org Admin",
    compliance_manager: "Compliance Manager",
    hold_manager: "Hold Manager",
    helpdesk: "Helpdesk",
    member: "Member",
    user: "Member",
  };
  if (known[role]) return known[role];
  return role
    .split(/[_\s-]+/)
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1).toLowerCase())
    .join(" ");
}

function formatFieldLabel(key: string): string {
  return key
    .replace(/([a-z])([A-Z])/g, "$1 $2")
    .split(/[_\s-]+/)
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1).toLowerCase())
    .join(" ");
}

function formatDirectoryEntries(
  fields: Record<string, unknown> | null | undefined,
): Array<{ label: string; value: string }> {
  if (!fields || typeof fields !== "object") return [];
  const entries: Array<{ label: string; value: string }> = [];
  for (const [key, raw] of Object.entries(fields)) {
    if (typeof raw === "string" && raw.trim().length > 0) {
      entries.push({ label: formatFieldLabel(key), value: raw.trim() });
    } else if (typeof raw === "number" || typeof raw === "boolean") {
      entries.push({ label: formatFieldLabel(key), value: String(raw) });
    }
  }
  return entries.slice(0, 4);
}

export function ContactsView({ mailboxes: _mailboxes = [], onComposeTo }: ContactsViewProps) {
  const [activeTab, setActiveTab] = useState<ContactsTab>("books");
  const [statusBanner, setStatusBanner] = useState<{
    tone: "success" | "error";
    message: string;
  } | null>(null);
  const [origin, setOrigin] = useState<string>("");
  const [copiedSyncUrl, setCopiedSyncUrl] = useState(false);

  // ---- Address Books (CardDAV) state ----
  const [books, setBooks] = useState<AddressBookItem[]>([]);
  const [booksLoading, setBooksLoading] = useState(true);
  const [booksInitialized, setBooksInitialized] = useState(false);
  const [booksLoadError, setBooksLoadError] = useState<string | null>(null);
  const [selectedBookId, setSelectedBookId] = useState<string | null>(null);
  const [cards, setCards] = useState<ContactCardItem[]>([]);
  const [cardsLoading, setCardsLoading] = useState(false);
  const [cardsLoadedBookId, setCardsLoadedBookId] = useState<string | null>(null);
  const [cardsLoadError, setCardsLoadError] = useState<string | null>(null);
  const cardsRequestSeqRef = useRef(0);
  const [cardQuery, setCardQuery] = useState("");
  const [importingVcf, setImportingVcf] = useState(false);
  const vcfInputRef = useRef<HTMLInputElement | null>(null);

  // Book Create / Rename / Delete modal state
  const [bookModalMode, setBookModalMode] = useState<"create" | "edit" | null>(null);
  const [editingBook, setEditingBook] = useState<AddressBookItem | null>(null);
  const [bookName, setBookName] = useState("");
  const [bookDescription, setBookDescription] = useState("");
  const [bookSaving, setBookSaving] = useState(false);
  const [bookError, setBookError] = useState<string | null>(null);
  const [deletingBook, setDeletingBook] = useState<AddressBookItem | null>(null);
  const [bookDeleting, setBookDeleting] = useState(false);

  // Address Book Sharing modal state
  const [shareBook, setShareBook] = useState<AddressBookItem | null>(null);
  const [bookGrants, setBookGrants] = useState<AddressBookGrantItem[]>([]);
  const [grantsLoading, setGrantsLoading] = useState(false);
  const [workspaceGroups, setWorkspaceGroups] = useState<WorkspaceGroup[]>([]);
  const [workspaceGroupsLoading, setWorkspaceGroupsLoading] = useState(false);
  const [grantType, setGrantType] = useState<"user" | "group">("user");
  const [grantTarget, setGrantTarget] = useState("");
  const [grantPermission, setGrantPermission] = useState<"read" | "write">("read");
  const [grantSaving, setGrantSaving] = useState(false);
  const [grantError, setGrantError] = useState<string | null>(null);
  const [confirmRevokeGrantId, setConfirmRevokeGrantId] = useState<string | null>(null);
  const [revokingGrantId, setRevokingGrantId] = useState<string | null>(null);

  // Card Create / Edit / Delete state
  const [cardModalMode, setCardModalMode] = useState<"create" | "edit" | null>(null);
  const [editingCard, setEditingCard] = useState<ContactCardItem | null>(null);
  const [cardFullName, setCardFullName] = useState("");
  const [cardEmailInput, setCardEmailInput] = useState("");
  const [cardPhoneInput, setCardPhoneInput] = useState("");
  const [cardOrg, setCardOrg] = useState("");
  const [cardTitle, setCardTitle] = useState("");
  const [cardSaving, setCardSaving] = useState(false);
  const [cardError, setCardError] = useState<string | null>(null);
  const [confirmDeleteCardId, setConfirmDeleteCardId] = useState<string | null>(null);
  const [deletingCardId, setDeletingCardId] = useState<string | null>(null);

  // ---- Personal Contacts state ----
  const [personalContacts, setPersonalContacts] = useState<PersonalContactItem[]>([]);
  const [personalLoading, setPersonalLoading] = useState(false);
  const [personalLoadError, setPersonalLoadError] = useState<string | null>(null);
  const [personalQuery, setPersonalQuery] = useState("");
  const [personalFilter, setPersonalFilter] = useState<PersonalFilter>("all");
  const [personalModalOpen, setPersonalModalOpen] = useState(false);
  const [editingPersonal, setEditingPersonal] = useState<PersonalContactItem | null>(null);
  const [personalEmail, setPersonalEmail] = useState("");
  const [personalName, setPersonalName] = useState("");
  const [personalNotes, setPersonalNotes] = useState("");
  const [personalSaving, setPersonalSaving] = useState(false);
  const [personalError, setPersonalError] = useState<string | null>(null);
  const [blockingEmail, setBlockingEmail] = useState<string | null>(null);
  const [blockInput, setBlockInput] = useState("");
  const [confirmDeletePersonalId, setConfirmDeletePersonalId] = useState<string | null>(null);
  const [deletingPersonalId, setDeletingPersonalId] = useState<string | null>(null);

  // ---- Org Directory state ----
  const [directoryUsers, setDirectoryUsers] = useState<DirectoryUserItem[]>([]);
  const [directoryLoading, setDirectoryLoading] = useState(false);
  const [directoryLoadError, setDirectoryLoadError] = useState<string | null>(null);
  const [directoryQuery, setDirectoryQuery] = useState("");

  useEffect(() => {
    if (typeof window !== "undefined" && window.location?.origin) {
      setOrigin(window.location.origin);
    }
  }, []);

  const directoryUserOptions = useMemo<PrincipalOption[]>(
    () =>
      directoryUsers.map((u) => ({
        id: u.id,
        label: u.displayName,
        secondary: u.email,
        keywords: u.role,
      })),
    [directoryUsers],
  );

  const workspaceGroupOptions = useMemo<PrincipalOption[]>(
    () =>
      workspaceGroups.map((group) => ({
        id: group.id,
        label: group.displayName,
        secondary: `${group.memberCount} ${group.memberCount === 1 ? "member" : "members"}`,
        keywords: group.description ?? undefined,
      })),
    [workspaceGroups],
  );

  const showBanner = useCallback((tone: "success" | "error", message: string) => {
    setStatusBanner({ tone, message });
  }, []);

  const selectedBook = books.find((b) => b.id === selectedBookId) ?? books[0] ?? null;

  const selectedBookSyncUrl = selectedBook ? `${origin}/dav/addressbooks/${selectedBook.id}` : "";

  const personalCounts = useMemo(() => {
    let saved = 0;
    let collected = 0;
    let blocked = 0;
    for (const c of personalContacts) {
      if (c.blocked) blocked += 1;
      if (c.source === "manual") saved += 1;
      else collected += 1;
    }
    return { all: personalContacts.length, saved, collected, blocked };
  }, [personalContacts]);

  const filteredPersonalContacts = useMemo(() => {
    if (personalFilter === "all") return personalContacts;
    if (personalFilter === "blocked") return personalContacts.filter((c) => c.blocked);
    if (personalFilter === "manual") {
      return personalContacts.filter((c) => c.source === "manual" && !c.blocked);
    }
    return personalContacts.filter((c) => c.source === "collected" && !c.blocked);
  }, [personalContacts, personalFilter]);

  // ---- Loaders ----
  const loadBooks = useCallback(async () => {
    setBooksLoading(true);
    setBooksLoadError(null);
    try {
      const data = await towerRpc.contacts.addressBooks.list();
      const list: AddressBookItem[] = Array.isArray(data.addressBooks)
        ? data.addressBooks.map((book) => {
            const record = book as unknown as Partial<AddressBookItem>;
            return {
              ...record,
              id: book.id,
              mailboxId: typeof record.mailboxId === "string" ? record.mailboxId : null,
              name: book.name,
              description: typeof book.description === "string" ? book.description : "",
              ctag: book.ctag,
            };
          })
        : [];
      setBooks(list);
      setSelectedBookId((prev) => {
        if (prev && list.some((b) => b.id === prev)) return prev;
        return list[0]?.id ?? null;
      });
    } catch (err) {
      setBooksLoadError(
        getOrpcErrorMessage(
          err,
          "Couldn't load address books. Check your connection and try again.",
        ),
      );
    } finally {
      setBooksLoading(false);
      setBooksInitialized(true);
    }
  }, []);

  const loadCards = useCallback(async (bookId: string, q: string) => {
    const reqSeq = ++cardsRequestSeqRef.current;
    setCardsLoading(true);
    setCardsLoadError(null);
    try {
      const trimmedQuery = q.trim();
      const data = await towerRpc.contacts.cards.list({
        bookId,
        ...(trimmedQuery ? { q: trimmedQuery } : {}),
      });
      if (reqSeq !== cardsRequestSeqRef.current) return;
      const list = Array.isArray(data.cards) ? (data.cards as unknown as ContactCardItem[]) : [];
      setCards(list);
    } catch (err) {
      if (reqSeq === cardsRequestSeqRef.current) {
        setCardsLoadError(
          getOrpcErrorMessage(
            err,
            "Couldn't load contact cards. Check your connection and try again.",
          ),
        );
      }
    } finally {
      if (reqSeq === cardsRequestSeqRef.current) {
        setCardsLoadedBookId(bookId);
        setCardsLoading(false);
      }
    }
  }, []);

  const loadPersonalContacts = useCallback(async (q: string) => {
    setPersonalLoading(true);
    setPersonalLoadError(null);
    try {
      const trimmed = q.trim();
      const data = await towerRpc.contacts.personal.list(trimmed ? { q: trimmed } : {});
      setPersonalContacts(
        Array.isArray(data.contacts) ? (data.contacts as unknown as PersonalContactItem[]) : [],
      );
    } catch (err) {
      setPersonalLoadError(
        getOrpcErrorMessage(
          err,
          "Couldn't load personal contacts. Check your connection and try again.",
        ),
      );
    } finally {
      setPersonalLoading(false);
    }
  }, []);

  const loadDirectory = useCallback(async (q: string) => {
    setDirectoryLoading(true);
    setDirectoryLoadError(null);
    try {
      const params = new URLSearchParams();
      if (q.trim()) params.set("q", q.trim());
      const queryStr = params.toString();
      const url = `/api/v1/directory${queryStr ? `?${queryStr}` : ""}`;
      const res = await fetch(url, { headers: { Accept: "application/json" } });
      const data = (await res.json().catch(() => null)) as {
        users?: DirectoryUserItem[];
        error?: string;
      } | null;
      if (!res.ok) {
        setDirectoryLoadError(
          data?.error ?? "Couldn't load the organization directory. Try again.",
        );
        return;
      }
      setDirectoryUsers(Array.isArray(data?.users) ? data.users : []);
    } catch {
      setDirectoryLoadError(
        "Couldn't load the organization directory. Check your connection and try again.",
      );
    } finally {
      setDirectoryLoading(false);
    }
  }, []);

  useEffect(() => {
    if (activeTab === "books") {
      void loadBooks();
    }
  }, [activeTab, loadBooks]);

  useEffect(() => {
    if (activeTab !== "books") return;
    const bookId = selectedBook?.id;
    setConfirmDeleteCardId(null);
    setCopiedSyncUrl(false);
    if (!bookId) {
      setCards([]);
      setCardsLoadedBookId(null);
      return;
    }
    if (!cardQuery.trim()) {
      void loadCards(bookId, "");
      return;
    }
    const timer = window.setTimeout(() => {
      void loadCards(bookId, cardQuery);
    }, 150);
    return () => window.clearTimeout(timer);
  }, [activeTab, selectedBook?.id, cardQuery, loadCards]);

  useEffect(() => {
    if (activeTab !== "personal") return;
    const timer = window.setTimeout(() => {
      void loadPersonalContacts(personalQuery);
    }, 150);
    return () => window.clearTimeout(timer);
  }, [activeTab, personalQuery, loadPersonalContacts]);

  useEffect(() => {
    if (activeTab !== "directory") return;
    const timer = window.setTimeout(() => {
      void loadDirectory(directoryQuery);
    }, 150);
    return () => window.clearTimeout(timer);
  }, [activeTab, directoryQuery, loadDirectory]);

  async function handleCopySyncUrl() {
    if (!selectedBookSyncUrl) return;
    try {
      if (!navigator.clipboard?.writeText) {
        throw new Error("Clipboard unavailable");
      }
      await navigator.clipboard.writeText(selectedBookSyncUrl);
      setCopiedSyncUrl(true);
      window.setTimeout(() => setCopiedSyncUrl(false), 2200);
    } catch {
      showBanner("error", "Couldn't copy sync URL. Copy it manually from the box.");
    }
  }

  // ---- Address Book CRUD ----
  function openCreateBookModal() {
    setEditingBook(null);
    setBookName("");
    setBookDescription("");
    setBookError(null);
    setBookModalMode("create");
  }

  function openEditBookModal(book: AddressBookItem) {
    setEditingBook(book);
    setBookName(book.name);
    setBookDescription(book.description ?? "");
    setBookError(null);
    setBookModalMode("edit");
  }

  async function handleBookSubmit(e: SyntheticEvent) {
    e.preventDefault();
    if (bookSaving) return;
    const trimmedName = bookName.trim();
    if (!trimmedName) {
      setBookError("Address book name is required.");
      return;
    }

    setBookSaving(true);
    setBookError(null);
    try {
      if (bookModalMode === "edit" && editingBook) {
        const data = await towerRpc.contacts.addressBooks.update({
          id: editingBook.id,
          name: trimmedName,
          description: bookDescription.trim(),
        });
        const rawBook = data.addressBook as unknown as Partial<AddressBookItem> | undefined;
        if (rawBook && typeof rawBook.id === "string" && rawBook.id.length > 0) {
          const updated: AddressBookItem = {
            ...editingBook,
            ...rawBook,
            id: rawBook.id,
            mailboxId:
              typeof rawBook.mailboxId === "string"
                ? rawBook.mailboxId
                : rawBook.mailboxId === null
                  ? null
                  : editingBook.mailboxId,
            name: typeof rawBook.name === "string" ? rawBook.name : trimmedName,
            description:
              typeof rawBook.description === "string"
                ? rawBook.description
                : bookDescription.trim(),
          };
          setBooks((prev) => prev.map((b) => (b.id === updated.id ? updated : b)));
        } else {
          await loadBooks();
        }
        setBookModalMode(null);
        showBanner("success", `Updated address book "${trimmedName}".`);
      } else {
        const data = await towerRpc.contacts.addressBooks.create({
          name: trimmedName,
          description: bookDescription.trim(),
        });
        const rawBook = data.addressBook as unknown as Partial<AddressBookItem> | undefined;
        if (rawBook && typeof rawBook.id === "string" && rawBook.id.length > 0) {
          const created: AddressBookItem = {
            ...rawBook,
            id: rawBook.id,
            mailboxId: typeof rawBook.mailboxId === "string" ? rawBook.mailboxId : null,
            name: typeof rawBook.name === "string" ? rawBook.name : trimmedName,
            description:
              typeof rawBook.description === "string"
                ? rawBook.description
                : bookDescription.trim(),
          };
          setBooks((prev) => [...prev, created]);
          setSelectedBookId(created.id);
        } else {
          await loadBooks();
        }
        setBookModalMode(null);
        showBanner("success", `Created address book "${trimmedName}".`);
      }
    } catch (err) {
      setBookError(
        getOrpcErrorMessage(
          err,
          bookModalMode === "edit"
            ? "Couldn't update address book."
            : "Couldn't create address book.",
        ),
      );
    } finally {
      setBookSaving(false);
    }
  }

  async function handleConfirmDeleteBook() {
    if (!deletingBook || bookDeleting) return;
    setBookDeleting(true);
    try {
      await towerRpc.contacts.addressBooks.delete({ id: deletingBook.id });
      const removed = deletingBook;
      setBooks((prev) => {
        const next = prev.filter((b) => b.id !== removed.id);
        setSelectedBookId((curr) => (curr === removed.id ? (next[0]?.id ?? null) : curr));
        return next;
      });
      setDeletingBook(null);
      showBanner("success", `Deleted address book "${removed.name}".`);
    } catch (err) {
      showBanner("error", getOrpcErrorMessage(err, "Couldn't delete address book."));
    } finally {
      setBookDeleting(false);
    }
  }

  // ---- Address Book Sharing Grants ----
  const loadBookGrants = useCallback(async (bookId: string) => {
    setGrantsLoading(true);
    setGrantError(null);
    try {
      const res = await fetch(`/api/v1/contacts/books/${encodeURIComponent(bookId)}/grants`, {
        headers: { Accept: "application/json" },
      });
      const data = (await res.json().catch(() => null)) as {
        grants?: AddressBookGrantItem[];
        error?: string;
      } | null;
      if (!res.ok) {
        setGrantError(data?.error ?? "Couldn't load sharing settings.");
        setBookGrants([]);
        return;
      }
      setBookGrants(Array.isArray(data?.grants) ? data.grants : []);
    } catch {
      setGrantError("Network error while loading sharing settings.");
    } finally {
      setGrantsLoading(false);
    }
  }, []);

  const loadWorkspaceGroups = useCallback(async () => {
    setWorkspaceGroupsLoading(true);
    try {
      const data = await towerRpc.groups.list();
      setWorkspaceGroups(Array.isArray(data.groups) ? data.groups : []);
    } catch {
      // Non-fatal: falls back to manual group ID input if unavailable
    } finally {
      setWorkspaceGroupsLoading(false);
    }
  }, []);

  function openShareBookModal(book: AddressBookItem) {
    setShareBook(book);
    setGrantType("user");
    setGrantTarget("");
    setGrantPermission("read");
    setGrantError(null);
    setConfirmRevokeGrantId(null);
    void loadBookGrants(book.id);
    void loadWorkspaceGroups();
    if (directoryUsers.length === 0) {
      void loadDirectory("");
    }
  }

  async function handleAddBookGrant(e: SyntheticEvent) {
    e.preventDefault();
    if (!shareBook || grantSaving) return;
    const granteeId = grantTarget.trim();
    if (!granteeId) {
      setGrantError("Select a person or group to share this address book with.");
      return;
    }

    setGrantSaving(true);
    setGrantError(null);
    try {
      const res = await fetch(`/api/v1/contacts/books/${encodeURIComponent(shareBook.id)}/grants`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          granteeType: grantType,
          granteeId,
          permission: grantPermission,
        }),
      });
      const data = (await res.json().catch(() => null)) as {
        grant?: AddressBookGrantItem;
        error?: string;
      } | null;
      if (!res.ok) {
        setGrantError(data?.error ?? "Couldn't share address book.");
        return;
      }
      setGrantTarget("");
      await loadBookGrants(shareBook.id);
      showBanner(
        "success",
        `Shared "${shareBook.name}" (${grantPermission === "write" ? "Can edit" : "View only"}).`,
      );
    } catch {
      setGrantError("Network error while saving sharing settings.");
    } finally {
      setGrantSaving(false);
    }
  }

  async function handleRevokeBookGrant(grantId: string) {
    if (!shareBook || revokingGrantId) return;
    setRevokingGrantId(grantId);
    setGrantError(null);
    try {
      const res = await fetch(
        `/api/v1/contacts/books/${encodeURIComponent(shareBook.id)}/grants/${encodeURIComponent(grantId)}`,
        { method: "DELETE" },
      );
      if (!res.ok) {
        const err = (await res.json().catch(() => null)) as { error?: string } | null;
        setGrantError(err?.error ?? "Couldn't revoke access.");
        return;
      }
      setConfirmRevokeGrantId(null);
      setBookGrants((prev) => prev.filter((g) => g.id !== grantId));
      showBanner("success", `Removed access on "${shareBook.name}".`);
    } catch {
      setGrantError("Network error while revoking access.");
    } finally {
      setRevokingGrantId(null);
    }
  }

  function handleExportCardVcf(card: ContactCardItem) {
    const vcardText = buildClientVcard4(card);
    const blob = new Blob([vcardText], { type: "text/vcard;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const safeName =
      card.fullName
        .trim()
        .replace(/[^a-zA-Z0-9_-]+/g, "-")
        .replace(/^-+|-+$/g, "") || card.id;
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `${safeName}.vcf`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  // ---- vCard CRUD ----
  function openCreateCardModal() {
    setEditingCard(null);
    setCardFullName("");
    setCardEmailInput("");
    setCardPhoneInput("");
    setCardOrg("");
    setCardTitle("");
    setCardError(null);
    setCardModalMode("create");
  }

  function openEditCardModal(card: ContactCardItem) {
    setEditingCard(card);
    setCardFullName(card.fullName);
    setCardEmailInput(getCardEmails(card)[0] ?? "");
    setCardPhoneInput(getCardPhones(card)[0] ?? "");
    setCardOrg(card.organization ?? "");
    setCardTitle(card.title ?? "");
    setCardError(null);
    setCardModalMode("edit");
  }

  async function handleCardSubmit(e: SyntheticEvent) {
    e.preventDefault();
    if (!selectedBook || cardSaving) return;

    const fullName = cardFullName.trim();
    if (!fullName) {
      setCardError("Full name is required.");
      return;
    }

    const trimmedEmail = cardEmailInput.trim();
    if (trimmedEmail && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmedEmail)) {
      setCardError(`Invalid email address: ${trimmedEmail}`);
      return;
    }

    const trimmedPhone = cardPhoneInput.trim();
    const trimmedOrg = cardOrg.trim();
    const trimmedTitle = cardTitle.trim();

    setCardSaving(true);
    setCardError(null);
    try {
      const isEdit = cardModalMode === "edit" && editingCard;

      if (isEdit) {
        await towerRpc.contacts.cards.update({
          bookId: selectedBook.id,
          cardId: editingCard.id,
          fullName,
          email: trimmedEmail,
          phone: trimmedPhone,
          organization: trimmedOrg,
          title: trimmedTitle,
        });
      } else {
        await towerRpc.contacts.cards.create({
          bookId: selectedBook.id,
          fullName,
          ...(trimmedEmail ? { email: trimmedEmail } : {}),
          ...(trimmedPhone ? { phone: trimmedPhone } : {}),
          ...(trimmedOrg ? { organization: trimmedOrg } : {}),
          ...(trimmedTitle ? { title: trimmedTitle } : {}),
        });
      }
      setCardModalMode(null);
      await loadCards(selectedBook.id, cardQuery);
      showBanner(
        "success",
        isEdit ? `Updated "${fullName}".` : `Added "${fullName}" to ${selectedBook.name}.`,
      );
    } catch (err) {
      setCardError(getOrpcErrorMessage(err, "Couldn't save contact card."));
    } finally {
      setCardSaving(false);
    }
  }

  async function handleDeleteCard(card: ContactCardItem) {
    if (!selectedBook || deletingCardId) return;
    setDeletingCardId(card.id);
    try {
      await towerRpc.contacts.cards.delete({
        bookId: selectedBook.id,
        cardId: card.id,
      });
      setConfirmDeleteCardId(null);
      setCards((prev) => prev.filter((c) => c.id !== card.id));
      showBanner("success", `Removed "${card.fullName}".`);
    } catch (err) {
      showBanner("error", getOrpcErrorMessage(err, "Couldn't delete contact card."));
    } finally {
      setDeletingCardId(null);
    }
  }

  async function handleVcfFileChange(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file || !selectedBook) return;

    setImportingVcf(true);
    try {
      const vcfText = await file.text();
      const res = await fetch(
        `/api/v1/contacts/books/${encodeURIComponent(selectedBook.id)}/import-vcf`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ vcf: vcfText }),
        },
      );
      const data = (await res.json().catch(() => null)) as {
        imported?: number;
        skipped?: number;
        errors?: string[];
        error?: string;
      } | null;
      if (!res.ok) {
        showBanner("error", data?.error ?? "Failed to import .vcf file.");
        return;
      }
      const imported = data?.imported ?? 0;
      const skipped = data?.skipped ?? 0;
      await loadCards(selectedBook.id, cardQuery);
      showBanner(
        imported > 0 ? "success" : "error",
        imported > 0
          ? `Imported ${imported} contact${imported === 1 ? "" : "s"}${skipped > 0 ? ` (${skipped} skipped)` : ""}.`
          : (data?.errors?.[0] ?? "No valid contacts found in file."),
      );
    } catch {
      showBanner("error", "Couldn't read or upload .vcf file.");
    } finally {
      setImportingVcf(false);
    }
  }

  // ---- Personal Contacts CRUD & Blocklist ----
  function openPersonalModal(contact?: PersonalContactItem) {
    setEditingPersonal(contact ?? null);
    setPersonalEmail(contact?.email ?? "");
    setPersonalName(contact?.displayName ?? "");
    setPersonalNotes(contact?.notes ?? "");
    setPersonalError(null);
    setPersonalModalOpen(true);
  }

  async function handlePersonalSubmit(e: SyntheticEvent) {
    e.preventDefault();
    if (personalSaving) return;
    const email = personalEmail.trim().toLowerCase();
    const displayName = personalName.trim() || email;
    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      setPersonalError("Please enter a valid email address.");
      return;
    }

    setPersonalSaving(true);
    setPersonalError(null);
    try {
      const res = await fetch("/api/v1/contacts/personal", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email,
          displayName,
          notes: personalNotes.trim(),
        }),
      });
      const data = (await res.json().catch(() => null)) as {
        contact?: PersonalContactItem;
        error?: string;
      } | null;
      if (!res.ok) {
        setPersonalError(data?.error ?? "Couldn't save contact.");
        return;
      }
      setPersonalModalOpen(false);
      await loadPersonalContacts(personalQuery);
      showBanner(
        "success",
        editingPersonal ? `Updated contact ${displayName}.` : `Saved contact ${displayName}.`,
      );
    } catch {
      setPersonalError("Network error while saving contact.");
    } finally {
      setPersonalSaving(false);
    }
  }

  async function handleDeletePersonal(contact: PersonalContactItem) {
    if (deletingPersonalId) return;
    setDeletingPersonalId(contact.id);
    try {
      const res = await fetch(`/api/v1/contacts/personal/${encodeURIComponent(contact.id)}`, {
        method: "DELETE",
      });
      if (!res.ok) {
        const err = (await res.json().catch(() => null)) as { error?: string } | null;
        showBanner("error", err?.error ?? "Couldn't delete contact.");
        return;
      }
      setConfirmDeletePersonalId(null);
      setPersonalContacts((prev) => prev.filter((c) => c.id !== contact.id));
      showBanner("success", `Deleted ${contact.displayName || contact.email}.`);
    } catch {
      showBanner("error", "Network error while deleting contact.");
    } finally {
      setDeletingPersonalId(null);
    }
  }

  async function handleToggleBlock(email: string, currentlyBlocked: boolean) {
    const normalized = email.trim().toLowerCase();
    if (!normalized) return;
    setBlockingEmail(normalized);
    try {
      const res = currentlyBlocked
        ? await fetch(`/api/v1/contacts/block/${encodeURIComponent(normalized)}`, {
            method: "DELETE",
          })
        : await fetch("/api/v1/contacts/block", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ addressOrDomain: normalized, email: normalized }),
          });
      const data = (await res.json().catch(() => null)) as { error?: string } | null;
      if (!res.ok) {
        showBanner("error", data?.error ?? "Couldn't update sender block status.");
        return;
      }
      await loadPersonalContacts(personalQuery);
      showBanner(
        "success",
        currentlyBlocked ? `Unblocked ${normalized}.` : `Blocked sender ${normalized}.`,
      );
    } catch {
      showBanner("error", "Network error while updating block status.");
    } finally {
      setBlockingEmail(null);
    }
  }

  async function handleQuickBlockSubmit(e: SyntheticEvent) {
    e.preventDefault();
    const target = blockInput.trim().toLowerCase();
    if (!target) return;
    await handleToggleBlock(target, false);
    setBlockInput("");
  }

  const showBooksSkeleton = !booksInitialized || (booksLoading && books.length === 0);
  const showCardsSkeleton =
    selectedBook !== null &&
    (cardsLoadedBookId !== selectedBook.id || (cardsLoading && cards.length === 0));

  return (
    <div className="min-w-0 space-y-5">
      <SectionHeader
        icon={
          <img
            src="/logos/contacts.webp"
            alt=""
            width={44}
            height={44}
            className="size-11 shrink-0 object-contain"
          />
        }
        title="Contacts & Address Books"
        description="Manage synced CardDAV address books, personal contacts and blocked senders, and your workspace directory."
        actions={
          <Tabs label="Contacts sections">
            <TabButton
              active={activeTab === "books"}
              onClick={() => setActiveTab("books")}
              className="gap-1.5 px-2.5 text-xs sm:gap-2 sm:px-3.5 sm:text-sm"
            >
              <BookUser className="size-3.5 sm:size-4" aria-hidden="true" />
              <span>Address Books</span>
            </TabButton>
            <TabButton
              active={activeTab === "personal"}
              onClick={() => setActiveTab("personal")}
              className="gap-1.5 px-2.5 text-xs sm:gap-2 sm:px-3.5 sm:text-sm"
            >
              <Users className="size-3.5 sm:size-4" aria-hidden="true" />
              <span>Personal</span>
            </TabButton>
            <TabButton
              active={activeTab === "directory"}
              onClick={() => setActiveTab("directory")}
              className="gap-1.5 px-2.5 text-xs sm:gap-2 sm:px-3.5 sm:text-sm"
            >
              <Building2 className="size-3.5 sm:size-4" aria-hidden="true" />
              <span>Directory</span>
            </TabButton>
          </Tabs>
        }
      />

      {statusBanner && (
        <div
          role={statusBanner.tone === "error" ? "alert" : "status"}
          className={
            statusBanner.tone === "error"
              ? "flex flex-wrap items-center justify-between gap-2 rounded-lg border border-destructive/30 bg-destructive/10 px-3.5 py-2.5 text-xs font-medium text-destructive"
              : "flex flex-wrap items-center justify-between gap-2 rounded-lg border border-state-success/30 bg-state-success-bg px-3.5 py-2.5 text-xs font-medium text-foreground"
          }
        >
          <span className="flex items-center gap-2">
            {statusBanner.tone === "success" ? (
              <Check className="size-4 shrink-0 text-state-success" aria-hidden="true" />
            ) : (
              <AlertTriangle className="size-4 shrink-0 text-destructive" aria-hidden="true" />
            )}
            <span>{statusBanner.message}</span>
          </span>
          <Button
            variant="ghost"
            size="icon-touch"
            aria-label="Dismiss message"
            title="Dismiss message"
            onClick={() => setStatusBanner(null)}
            className="-me-1.5"
          >
            <X className="size-4" aria-hidden="true" />
          </Button>
        </div>
      )}

      {/* TAB 1: CardDAV Address Books */}
      {activeTab === "books" && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-[300px_minmax(0,1fr)]">
          {/* Books Sidebar */}
          <Card className="flex min-w-0 flex-col gap-3 p-4 lg:min-h-[380px]">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-foreground">Address Books</h3>
              <Button
                variant="primary"
                size="sm"
                className="min-h-11"
                onClick={openCreateBookModal}
              >
                <Plus className="size-4" aria-hidden="true" />
                <span>New Book</span>
              </Button>
            </div>

            {booksLoadError && (
              <div
                role="alert"
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs font-medium text-destructive"
              >
                <span>{booksLoadError}</span>
                <Button
                  variant="outline"
                  size="sm"
                  className="min-h-11"
                  onClick={() => void loadBooks()}
                >
                  <RefreshCw className="size-3.5" aria-hidden="true" />
                  <span>Retry</span>
                </Button>
              </div>
            )}

            {showBooksSkeleton ? (
              <div className="space-y-1.5" role="status" aria-label="Loading address books">
                {["book-sk-1", "book-sk-2", "book-sk-3"].map((skKey) => (
                  <div
                    key={skKey}
                    className="flex min-h-[58px] items-center gap-2 rounded-lg border border-border/60 p-2.5"
                  >
                    <div className="min-w-0 flex-1 space-y-2">
                      <div className="h-3.5 w-2/3 animate-pulse rounded bg-muted" />
                      <div className="h-3 w-1/2 animate-pulse rounded bg-muted" />
                    </div>
                  </div>
                ))}
                <span className="sr-only">Loading address books…</span>
              </div>
            ) : books.length === 0 ? (
              <EmptyState
                illustration="/logos/contacts.webp"
                title="No address books"
                description="Create an address book to organize contacts and sync with Apple Contacts, Thunderbird, or DAVx5."
                action={
                  <Button variant="primary" size="touch" onClick={openCreateBookModal}>
                    <Plus className="size-4" aria-hidden="true" />
                    <span>Create Address Book</span>
                  </Button>
                }
              />
            ) : (
              <div className="space-y-1.5">
                {books.map((book) => {
                  const isSelected = selectedBook?.id === book.id;
                  return (
                    <div
                      key={book.id}
                      className={`flex items-start gap-1 rounded-lg border p-1.5 transition-colors duration-150 ${
                        isSelected
                          ? "border-primary/35 bg-accent/50"
                          : "border-transparent hover:border-border hover:bg-muted/40"
                      }`}
                    >
                      <button
                        type="button"
                        onClick={() => setSelectedBookId(book.id)}
                        className="flex min-h-11 min-w-0 flex-1 cursor-pointer flex-col items-start justify-center px-2 py-1 text-start"
                      >
                        <span className="line-clamp-2 w-full text-sm leading-snug font-medium text-foreground">
                          {book.name}
                        </span>
                        {book.description && (
                          <span className="mt-0.5 line-clamp-1 w-full text-xs text-muted-foreground">
                            {book.description}
                          </span>
                        )}
                      </button>
                      <div className="flex shrink-0 items-center gap-1.5">
                        <Button
                          variant="ghost"
                          size="icon-touch"
                          aria-label={`Rename ${book.name}`}
                          title={`Rename ${book.name}`}
                          onClick={() => openEditBookModal(book)}
                        >
                          <Edit3 className="size-4" aria-hidden="true" />
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon-touch"
                          aria-label={`Delete ${book.name}`}
                          title={`Delete ${book.name}`}
                          onClick={() => setDeletingBook(book)}
                        >
                          <Trash2 className="size-4 text-destructive" aria-hidden="true" />
                        </Button>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </Card>

          {/* Selected Book Cards Pane */}
          <Card className="flex min-h-[280px] min-w-0 flex-col space-y-4 p-4 lg:min-h-[380px]">
            {showBooksSkeleton ? (
              <div
                className="flex flex-1 flex-col space-y-4"
                role="status"
                aria-label="Loading address book"
              >
                <div className="flex flex-wrap items-start justify-between gap-3 border-b border-border pb-3">
                  <div className="min-w-0 space-y-2">
                    <div className="flex items-center gap-2">
                      <div className="h-5 w-36 animate-pulse rounded bg-muted" />
                      <div className="h-5 w-16 animate-pulse rounded bg-muted" />
                    </div>
                    <div className="h-3.5 w-52 animate-pulse rounded bg-muted" />
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <div className="h-11 w-20 animate-pulse rounded-lg bg-muted" />
                    <div className="h-11 w-28 animate-pulse rounded-lg bg-muted" />
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <div className="h-11 min-w-0 flex-1 animate-pulse rounded-lg bg-muted" />
                  <div className="h-11 w-11 shrink-0 animate-pulse rounded-lg bg-muted" />
                </div>
                <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                  {["init-card-sk-1", "init-card-sk-2"].map((skKey) => (
                    <div
                      key={skKey}
                      className="flex flex-col justify-between gap-3 rounded-xl border border-border bg-background/60 p-3.5"
                    >
                      <div className="flex items-start gap-3">
                        <div className="size-10 shrink-0 animate-pulse rounded-lg bg-muted" />
                        <div className="min-w-0 flex-1 space-y-2">
                          <div className="h-4 w-1/2 animate-pulse rounded bg-muted" />
                          <div className="h-3 w-2/3 animate-pulse rounded bg-muted" />
                          <div className="h-3 w-1/3 animate-pulse rounded bg-muted" />
                        </div>
                      </div>
                      <div className="flex justify-end gap-2 border-t border-border pt-2.5">
                        <div className="h-9 w-20 animate-pulse rounded bg-muted" />
                        <div className="h-9 w-16 animate-pulse rounded bg-muted" />
                      </div>
                    </div>
                  ))}
                </div>
                <span className="sr-only">Loading address book…</span>
              </div>
            ) : !selectedBook ? (
              <EmptyState
                illustration="/logos/contacts.webp"
                title="Select an address book"
                description="Choose an address book on the left or create a new one to view and manage contacts."
              />
            ) : (
              <>
                <div className="flex flex-wrap items-start justify-between gap-3 border-b border-border pb-3">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="truncate text-base font-semibold text-foreground">
                        {selectedBook.name}
                      </h3>
                      <Badge tone="neutral">
                        {showCardsSkeleton
                          ? "…"
                          : `${cards.length} ${cards.length === 1 ? "card" : "cards"}`}
                      </Badge>
                    </div>
                    <p className="mt-0.5 text-xs text-muted-foreground">
                      {selectedBook.description || "Synced CardDAV address book"}
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      variant="outline"
                      size="touch"
                      onClick={() => openShareBookModal(selectedBook)}
                    >
                      <Share2 className="size-4" aria-hidden="true" />
                      <span>Share</span>
                    </Button>
                    <Button variant="primary" size="touch" onClick={openCreateCardModal}>
                      <UserPlus className="size-4" aria-hidden="true" />
                      <span>New Card</span>
                    </Button>
                  </div>
                </div>

                {/* Collapsible CardDAV Sync & vCard Import/Export */}
                <Disclosure
                  label="CardDAV sync & vCard import/export"
                  summary="Apple Contacts, Thunderbird, DAVx5"
                  contentClassName="space-y-3"
                >
                  <div className="space-y-1.5">
                    <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
                      <code className="min-w-0 flex-1 truncate rounded-md border border-border bg-background px-2.5 py-2 font-mono text-xs text-foreground">
                        {selectedBookSyncUrl}
                      </code>
                      <Button
                        variant="outline"
                        size="sm"
                        className="min-h-11 shrink-0"
                        onClick={() => void handleCopySyncUrl()}
                      >
                        {copiedSyncUrl ? (
                          <>
                            <Check className="size-3.5 text-state-success" aria-hidden="true" />
                            <span>Copied Sync URL</span>
                          </>
                        ) : (
                          <>
                            <Copy className="size-3.5" aria-hidden="true" />
                            <span>Copy Sync URL</span>
                          </>
                        )}
                      </Button>
                    </div>
                    <p className="text-xs text-muted-foreground">
                      Paste this CardDAV URL into Apple Contacts, Thunderbird, or DAVx5 to sync this
                      address book.
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2 border-t border-border/70 pt-3">
                    <input
                      ref={vcfInputRef}
                      type="file"
                      accept=".vcf,text/vcard"
                      hidden
                      aria-hidden="true"
                      tabIndex={-1}
                      onChange={(e) => void handleVcfFileChange(e)}
                    />
                    <Button
                      variant="outline"
                      size="touch"
                      disabled={importingVcf}
                      onClick={() => vcfInputRef.current?.click()}
                    >
                      <Upload className="size-4" aria-hidden="true" />
                      <span>{importingVcf ? "Importing…" : "Import .vcf"}</span>
                    </Button>
                    <a
                      href={`/dav/addressbooks/${encodeURIComponent(selectedBook.id)}`}
                      download={`${selectedBook.name.replace(/[^a-zA-Z0-9_-]+/g, "-") || selectedBook.id}.vcf`}
                      className="inline-flex min-h-11 items-center justify-center gap-2 rounded-lg border border-border bg-card px-3.5 text-sm font-medium text-foreground transition-colors duration-150 hover:bg-accent"
                    >
                      <Download className="size-4" aria-hidden="true" />
                      <span>Export .vcf</span>
                    </a>
                  </div>
                </Disclosure>

                {/* Search cards */}
                <div className="flex items-center gap-2">
                  <div className="relative min-w-0 flex-1">
                    <Search
                      className="pointer-events-none absolute start-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground"
                      aria-hidden="true"
                    />
                    <Input
                      value={cardQuery}
                      onChange={(e) => setCardQuery(e.target.value)}
                      placeholder="Search contacts by name, email, phone, or organization…"
                      aria-label="Search contacts"
                      className="ps-9"
                    />
                  </div>
                  <Button
                    variant="outline"
                    size="icon-touch"
                    aria-label="Refresh contact cards"
                    title="Refresh contact cards"
                    onClick={() => void loadCards(selectedBook.id, cardQuery)}
                  >
                    <RefreshCw className="size-4" aria-hidden="true" />
                  </Button>
                </div>

                {cardsLoadError && (
                  <div
                    role="alert"
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-destructive/30 bg-destructive/10 px-3.5 py-2.5 text-xs font-medium text-destructive"
                  >
                    <span className="flex items-center gap-2">
                      <AlertTriangle className="size-4 shrink-0" aria-hidden="true" />
                      <span>{cardsLoadError}</span>
                    </span>
                    <Button
                      variant="outline"
                      size="sm"
                      className="min-h-11"
                      onClick={() => void loadCards(selectedBook.id, cardQuery)}
                    >
                      <RefreshCw className="size-3.5" aria-hidden="true" />
                      <span>Retry</span>
                    </Button>
                  </div>
                )}

                {showCardsSkeleton ? (
                  <div
                    className="grid grid-cols-1 gap-3 md:grid-cols-2"
                    role="status"
                    aria-label="Loading contact cards"
                  >
                    {["card-sk-1", "card-sk-2"].map((skKey) => (
                      <div
                        key={skKey}
                        className="flex flex-col justify-between gap-3 rounded-xl border border-border bg-background/60 p-3.5"
                      >
                        <div className="flex items-start gap-3">
                          <div className="size-10 shrink-0 animate-pulse rounded-lg bg-muted" />
                          <div className="min-w-0 flex-1 space-y-2">
                            <div className="h-4 w-1/2 animate-pulse rounded bg-muted" />
                            <div className="h-3 w-2/3 animate-pulse rounded bg-muted" />
                            <div className="h-3 w-1/3 animate-pulse rounded bg-muted" />
                          </div>
                        </div>
                        <div className="flex justify-end gap-2 border-t border-border pt-2.5">
                          <div className="h-9 w-20 animate-pulse rounded bg-muted" />
                          <div className="h-9 w-16 animate-pulse rounded bg-muted" />
                        </div>
                      </div>
                    ))}
                    <span className="sr-only">Loading contact cards…</span>
                  </div>
                ) : cards.length === 0 ? (
                  <EmptyState
                    icon={<UserPlus className="size-5" />}
                    illustration={cardQuery.trim() ? undefined : "/logos/contacts.webp"}
                    title={cardQuery.trim() ? "No matching contact cards" : "Address book is empty"}
                    description={
                      cardQuery.trim()
                        ? `No contacts in "${selectedBook.name}" match "${cardQuery.trim()}".`
                        : "Add a contact card manually or import a .vcf file under CardDAV sync & import/export above."
                    }
                    action={
                      cardQuery.trim() ? (
                        <Button variant="outline" size="touch" onClick={() => setCardQuery("")}>
                          <span>Clear search</span>
                        </Button>
                      ) : (
                        <Button variant="primary" size="touch" onClick={openCreateCardModal}>
                          <UserPlus className="size-4" aria-hidden="true" />
                          <span>Add Contact Card</span>
                        </Button>
                      )
                    }
                  />
                ) : (
                  <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                    {cards.map((card) => {
                      const emails = getCardEmails(card);
                      const phones = getCardPhones(card);
                      const primaryEmail = emails[0] ?? "";
                      const isConfirmingDelete = confirmDeleteCardId === card.id;
                      const isDeleting = deletingCardId === card.id;
                      return (
                        <div
                          key={card.id}
                          className="flex flex-col justify-between gap-3 rounded-xl border border-border bg-background/60 p-3.5"
                        >
                          <div className="flex items-start gap-3">
                            <div className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-accent text-xs font-semibold text-primary">
                              {getInitials(card.fullName, primaryEmail || "C")}
                            </div>
                            <div className="min-w-0 flex-1">
                              <h4 className="truncate text-sm font-semibold text-foreground">
                                {card.fullName}
                              </h4>
                              {card.title?.trim() && (
                                <p className="truncate text-xs font-medium text-muted-foreground">
                                  {card.title.trim()}
                                </p>
                              )}
                              {card.organization?.trim() && (
                                <p className="mt-0.5 flex items-center gap-1.5 truncate text-xs text-muted-foreground">
                                  <Building2
                                    className="size-3.5 shrink-0 text-muted-foreground"
                                    aria-hidden="true"
                                  />
                                  <span className="truncate">{card.organization.trim()}</span>
                                </p>
                              )}
                              {emails.length > 0 && (
                                <div className="mt-1.5 space-y-0.5">
                                  {emails.map((addr) => (
                                    <p
                                      key={addr}
                                      className="flex items-center gap-1.5 truncate text-xs text-foreground"
                                    >
                                      <Mail
                                        className="size-3.5 shrink-0 text-muted-foreground"
                                        aria-hidden="true"
                                      />
                                      <span className="truncate">{addr}</span>
                                    </p>
                                  ))}
                                </div>
                              )}
                              {phones.length > 0 && (
                                <div className="mt-1 space-y-0.5">
                                  {phones.map((num) => (
                                    <p
                                      key={num}
                                      className="flex items-center gap-1.5 truncate text-xs text-muted-foreground"
                                    >
                                      <Phone className="size-3.5 shrink-0" aria-hidden="true" />
                                      <span className="truncate">{num}</span>
                                    </p>
                                  ))}
                                </div>
                              )}
                            </div>
                          </div>

                          <div
                            aria-live="polite"
                            className="flex flex-wrap items-center justify-end gap-1.5 border-t border-border pt-2.5"
                          >
                            {isConfirmingDelete ? (
                              <>
                                <span className="me-auto text-xs font-medium text-destructive">
                                  Delete card?
                                </span>
                                <Button
                                  variant="outline"
                                  size="sm"
                                  className="min-h-11"
                                  disabled={isDeleting}
                                  onClick={() => setConfirmDeleteCardId(null)}
                                >
                                  Cancel
                                </Button>
                                <Button
                                  variant="destructive"
                                  size="sm"
                                  className="min-h-11"
                                  disabled={isDeleting}
                                  onClick={() => void handleDeleteCard(card)}
                                >
                                  <Trash2 className="size-3.5" aria-hidden="true" />
                                  <span>{isDeleting ? "Deleting…" : "Confirm Delete"}</span>
                                </Button>
                              </>
                            ) : (
                              <>
                                {primaryEmail && onComposeTo && (
                                  <Button
                                    variant="outline"
                                    size="sm"
                                    className="min-h-11"
                                    aria-label={`Email ${card.fullName}`}
                                    onClick={() => onComposeTo(primaryEmail)}
                                  >
                                    <Mail className="size-3.5" aria-hidden="true" />
                                    <span>Email</span>
                                  </Button>
                                )}
                                <Button
                                  variant="ghost"
                                  size="sm"
                                  className="min-h-11"
                                  aria-label={`Edit ${card.fullName}`}
                                  onClick={() => openEditCardModal(card)}
                                >
                                  <Edit3 className="size-3.5" aria-hidden="true" />
                                  <span>Edit</span>
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="sm"
                                  className="min-h-11 text-destructive"
                                  aria-label={`Delete ${card.fullName}`}
                                  onClick={() => setConfirmDeleteCardId(card.id)}
                                >
                                  <Trash2 className="size-3.5" aria-hidden="true" />
                                  <span>Delete</span>
                                </Button>
                              </>
                            )}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </>
            )}
          </Card>
        </div>
      )}

      {/* TAB 2: Recent / Personal Contacts */}
      {activeTab === "personal" && (
        <div className="space-y-4">
          <Card className="space-y-3 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="relative min-w-0 flex-1 sm:max-w-md">
                <Search
                  className="pointer-events-none absolute start-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground"
                  aria-hidden="true"
                />
                <Input
                  value={personalQuery}
                  onChange={(e) => setPersonalQuery(e.target.value)}
                  placeholder="Search personal & recent contacts…"
                  aria-label="Search personal contacts"
                  className="ps-9"
                />
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <Button
                  variant="outline"
                  size="icon-touch"
                  aria-label="Refresh personal contacts"
                  title="Refresh personal contacts"
                  onClick={() => void loadPersonalContacts(personalQuery)}
                >
                  <RefreshCw className="size-4" aria-hidden="true" />
                </Button>
                <Button variant="primary" size="touch" onClick={() => openPersonalModal()}>
                  <UserPlus className="size-4" aria-hidden="true" />
                  <span>Add Contact</span>
                </Button>
              </div>
            </div>

            {/* Layer 1 Filter Pills */}
            <fieldset className="flex flex-wrap items-center gap-1.5 border-0 p-0">
              <legend className="sr-only">Filter personal contacts</legend>
              {(
                [
                  { id: "all", label: `All (${personalCounts.all})` },
                  { id: "manual", label: `Saved (${personalCounts.saved})` },
                  { id: "collected", label: `Auto-collected (${personalCounts.collected})` },
                  { id: "blocked", label: `Blocked (${personalCounts.blocked})` },
                ] as const
              ).map((pill) => {
                const active = personalFilter === pill.id;
                return (
                  <Button
                    key={pill.id}
                    variant={active ? "primary" : "outline"}
                    size="sm"
                    className="min-h-11"
                    aria-pressed={active}
                    onClick={() => setPersonalFilter(pill.id)}
                  >
                    <span>{pill.label}</span>
                  </Button>
                );
              })}
            </fieldset>

            {/* Collapsible Block an Email Address / Domain */}
            <Disclosure
              label="Block an email address"
              summary={
                personalCounts.blocked > 0
                  ? `${personalCounts.blocked} blocked`
                  : "Manage blocklist"
              }
            >
              <form
                onSubmit={handleQuickBlockSubmit}
                className="flex flex-col gap-2.5 sm:flex-row sm:items-end"
              >
                <Input
                  label="Email address or domain"
                  value={blockInput}
                  onChange={(e) => setBlockInput(e.target.value)}
                  placeholder="e.g. spam@example.com or spam.example"
                  hint="Blocks future mail from this address or entire domain. You can unblock anytime."
                  containerClassName="min-w-0 flex-1"
                />
                <Button
                  type="submit"
                  variant="outline"
                  size="touch"
                  className="shrink-0 sm:mb-5"
                  disabled={!blockInput.trim() || blockingEmail !== null}
                >
                  <Ban className="size-4 text-destructive" aria-hidden="true" />
                  <span>Block Sender</span>
                </Button>
              </form>
            </Disclosure>
          </Card>

          {personalLoadError && (
            <div
              role="alert"
              className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-destructive/30 bg-destructive/10 px-3.5 py-2.5 text-xs font-medium text-destructive"
            >
              <span className="flex items-center gap-2">
                <AlertTriangle className="size-4 shrink-0" aria-hidden="true" />
                <span>{personalLoadError}</span>
              </span>
              <Button
                variant="outline"
                size="sm"
                className="min-h-11"
                onClick={() => void loadPersonalContacts(personalQuery)}
              >
                <RefreshCw className="size-3.5" aria-hidden="true" />
                <span>Retry</span>
              </Button>
            </div>
          )}

          {personalLoading && personalContacts.length === 0 ? (
            <div
              className="grid grid-cols-1 gap-3 md:grid-cols-2"
              role="status"
              aria-label="Loading personal contacts"
            >
              {["personal-sk-1", "personal-sk-2"].map((skKey) => (
                <Card key={skKey} className="space-y-3 p-4">
                  <div className="flex items-start gap-3">
                    <div className="size-10 shrink-0 animate-pulse rounded-lg bg-muted" />
                    <div className="min-w-0 flex-1 space-y-2">
                      <div className="h-4 w-1/2 animate-pulse rounded bg-muted" />
                      <div className="h-3 w-2/3 animate-pulse rounded bg-muted" />
                    </div>
                  </div>
                </Card>
              ))}
              <span className="sr-only">Loading personal contacts…</span>
            </div>
          ) : filteredPersonalContacts.length === 0 ? (
            <EmptyState
              icon={<Users className="size-5" />}
              illustration={
                personalQuery.trim() || (personalFilter !== "all" && personalContacts.length > 0)
                  ? undefined
                  : "/logos/contacts.webp"
              }
              title={
                personalQuery.trim()
                  ? "No matching personal contacts"
                  : personalFilter !== "all" && personalContacts.length > 0
                    ? "No contacts in this filter"
                    : "No personal contacts yet"
              }
              description={
                personalQuery.trim()
                  ? `No personal or blocked contacts match "${personalQuery.trim()}".`
                  : personalFilter !== "all" && personalContacts.length > 0
                    ? "Switch back to All to view your other personal contacts."
                    : "Contacts you email are collected here automatically for mail autocomplete. You can also add contacts or manage blocked senders."
              }
              action={
                personalQuery.trim() ? (
                  <Button variant="outline" size="touch" onClick={() => setPersonalQuery("")}>
                    <span>Clear search</span>
                  </Button>
                ) : personalFilter !== "all" && personalContacts.length > 0 ? (
                  <Button variant="outline" size="touch" onClick={() => setPersonalFilter("all")}>
                    <span>Show all</span>
                  </Button>
                ) : (
                  <Button variant="primary" size="touch" onClick={() => openPersonalModal()}>
                    <UserPlus className="size-4" aria-hidden="true" />
                    <span>Add Contact</span>
                  </Button>
                )
              }
            />
          ) : (
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              {filteredPersonalContacts.map((contact) => {
                const isBusy = blockingEmail === contact.email.toLowerCase();
                const isConfirmingDelete = confirmDeletePersonalId === contact.id;
                const isDeleting = deletingPersonalId === contact.id;
                const headingText = contact.displayName?.trim() || contact.email;
                const showSecondaryEmail =
                  headingText.toLowerCase() !== contact.email.trim().toLowerCase();
                return (
                  <Card key={contact.id} className="flex flex-col justify-between gap-3 p-4">
                    <div className="flex items-start gap-3">
                      <div className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-accent text-xs font-semibold text-primary">
                        {getInitials(headingText, "C")}
                      </div>
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <h4 className="truncate text-sm font-semibold text-foreground">
                            {headingText}
                          </h4>
                          {contact.blocked ? (
                            <Badge tone="destructive">Blocked</Badge>
                          ) : (
                            <Badge tone={contact.source === "manual" ? "info" : "neutral"}>
                              {contact.source === "manual" ? "Saved" : "Auto-collected"}
                            </Badge>
                          )}
                        </div>
                        {showSecondaryEmail && (
                          <p className="mt-0.5 truncate text-xs text-muted-foreground">
                            {contact.email}
                          </p>
                        )}
                        {contact.notes && (
                          <p className="mt-1 break-words text-xs text-muted-foreground">
                            {contact.notes}
                          </p>
                        )}
                      </div>
                    </div>

                    <div
                      aria-live="polite"
                      className="flex flex-wrap items-center justify-end gap-1.5 border-t border-border pt-2.5"
                    >
                      {isConfirmingDelete ? (
                        <>
                          <span className="me-auto text-xs font-medium text-destructive">
                            Delete contact?
                          </span>
                          <Button
                            variant="outline"
                            size="sm"
                            className="min-h-11"
                            disabled={isDeleting}
                            onClick={() => setConfirmDeletePersonalId(null)}
                          >
                            Cancel
                          </Button>
                          <Button
                            variant="destructive"
                            size="sm"
                            className="min-h-11"
                            disabled={isDeleting}
                            onClick={() => void handleDeletePersonal(contact)}
                          >
                            <Trash2 className="size-3.5" aria-hidden="true" />
                            <span>{isDeleting ? "Deleting…" : "Confirm Delete"}</span>
                          </Button>
                        </>
                      ) : (
                        <>
                          {!contact.blocked && (
                            <Button
                              variant="outline"
                              size="sm"
                              className="min-h-11"
                              aria-label={`Email ${headingText}`}
                              onClick={() => onComposeTo?.(contact.email)}
                            >
                              <Mail className="size-3.5" aria-hidden="true" />
                              <span>Email</span>
                            </Button>
                          )}
                          <Button
                            variant="ghost"
                            size="sm"
                            className="min-h-11"
                            aria-label={`Edit ${headingText}`}
                            onClick={() => openPersonalModal(contact)}
                          >
                            <Edit3 className="size-3.5" aria-hidden="true" />
                            <span>Edit</span>
                          </Button>
                          <Button
                            variant={contact.blocked ? "outline" : "ghost"}
                            size="sm"
                            className="min-h-11"
                            disabled={isBusy}
                            aria-label={
                              contact.blocked
                                ? `Unblock ${contact.email}`
                                : `Block ${contact.email}`
                            }
                            onClick={() => void handleToggleBlock(contact.email, contact.blocked)}
                          >
                            {contact.blocked ? (
                              <>
                                <ShieldCheck
                                  className="size-3.5 text-state-success"
                                  aria-hidden="true"
                                />
                                <span>{isBusy ? "Unblocking…" : "Unblock"}</span>
                              </>
                            ) : (
                              <>
                                <Ban className="size-3.5 text-destructive" aria-hidden="true" />
                                <span>{isBusy ? "Blocking…" : "Block"}</span>
                              </>
                            )}
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            className="min-h-11 text-destructive"
                            aria-label={`Delete ${headingText}`}
                            onClick={() => setConfirmDeletePersonalId(contact.id)}
                          >
                            <Trash2 className="size-3.5" aria-hidden="true" />
                            <span>Delete</span>
                          </Button>
                        </>
                      )}
                    </div>
                  </Card>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* TAB 3: Directory */}
      {activeTab === "directory" && (
        <div className="space-y-4">
          <Card className="flex flex-wrap items-center gap-2 p-4">
            <div className="relative min-w-0 flex-1">
              <Search
                className="pointer-events-none absolute start-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground"
                aria-hidden="true"
              />
              <Input
                value={directoryQuery}
                onChange={(e) => setDirectoryQuery(e.target.value)}
                placeholder="Search organization members by name or email…"
                aria-label="Search organization directory"
                className="ps-9"
              />
            </div>
            <Button
              variant="outline"
              size="icon-touch"
              aria-label="Refresh organization directory"
              title="Refresh organization directory"
              onClick={() => void loadDirectory(directoryQuery)}
            >
              <RefreshCw className="size-4" aria-hidden="true" />
            </Button>
          </Card>

          {directoryLoadError && (
            <div
              role="alert"
              className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-destructive/30 bg-destructive/10 px-3.5 py-2.5 text-xs font-medium text-destructive"
            >
              <span className="flex items-center gap-2">
                <AlertTriangle className="size-4 shrink-0" aria-hidden="true" />
                <span>{directoryLoadError}</span>
              </span>
              <Button
                variant="outline"
                size="sm"
                className="min-h-11"
                onClick={() => void loadDirectory(directoryQuery)}
              >
                <RefreshCw className="size-3.5" aria-hidden="true" />
                <span>Retry</span>
              </Button>
            </div>
          )}

          {directoryLoading && directoryUsers.length === 0 ? (
            <div
              className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3"
              role="status"
              aria-label="Loading organization directory"
            >
              {["dir-sk-1", "dir-sk-2", "dir-sk-3"].map((skKey) => (
                <Card key={skKey} className="space-y-3 p-4">
                  <div className="flex items-start gap-3">
                    <div className="size-10 shrink-0 animate-pulse rounded-lg bg-muted" />
                    <div className="min-w-0 flex-1 space-y-2">
                      <div className="h-4 w-1/2 animate-pulse rounded bg-muted" />
                      <div className="h-3 w-2/3 animate-pulse rounded bg-muted" />
                    </div>
                  </div>
                </Card>
              ))}
              <span className="sr-only">Loading organization directory…</span>
            </div>
          ) : directoryUsers.length === 0 ? (
            <EmptyState
              icon={<Building2 className="size-5" />}
              illustration={directoryQuery.trim() ? undefined : "/logos/contacts.webp"}
              title={
                directoryQuery.trim()
                  ? "No matching directory members"
                  : "No organization members yet"
              }
              description={
                directoryQuery.trim()
                  ? `No organization members match "${directoryQuery.trim()}".`
                  : "Active teammates in your workspace will appear here once they join."
              }
              action={
                directoryQuery.trim() ? (
                  <Button variant="outline" size="touch" onClick={() => setDirectoryQuery("")}>
                    <span>Clear search</span>
                  </Button>
                ) : undefined
              }
            />
          ) : (
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
              {directoryUsers.map((member) => {
                const extraFields = formatDirectoryEntries(member.directoryFields);
                return (
                  <Card key={member.id} className="flex flex-col justify-between gap-3 p-4">
                    <div className="flex items-start gap-3">
                      <div className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-accent text-xs font-semibold text-primary">
                        {getInitials(member.displayName, member.email)}
                      </div>
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <h4 className="truncate text-sm font-semibold text-foreground">
                            {member.displayName}
                          </h4>
                          <Badge tone="neutral">{formatRoleLabel(member.role)}</Badge>
                        </div>
                        <p className="mt-0.5 truncate text-xs text-muted-foreground">
                          {member.email}
                        </p>
                        {extraFields.length > 0 && (
                          <div className="mt-2 flex flex-wrap gap-1.5">
                            {extraFields.map((f) => (
                              <Badge key={f.label} tone="info">
                                {f.label}: {f.value}
                              </Badge>
                            ))}
                          </div>
                        )}
                      </div>
                    </div>
                    <div className="flex justify-end border-t border-border pt-2.5">
                      <Button
                        variant="outline"
                        size="touch"
                        aria-label={`Email ${member.displayName}`}
                        onClick={() => onComposeTo?.(member.email)}
                      >
                        <Mail className="size-4" aria-hidden="true" />
                        <span>Email</span>
                      </Button>
                    </div>
                  </Card>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* Create / Rename Address Book Modal */}
      <Modal
        open={bookModalMode !== null}
        onClose={() => setBookModalMode(null)}
        title={bookModalMode === "edit" ? "Edit Address Book" : "Create Address Book"}
        description="Address books sync with desktop and mobile CardDAV contact apps."
        size="sm"
        footer={
          <>
            <Button
              variant="outline"
              size="touch"
              onClick={() => setBookModalMode(null)}
              disabled={bookSaving}
            >
              Cancel
            </Button>
            <Button
              type="submit"
              form="address-book-form"
              variant="primary"
              size="touch"
              disabled={bookSaving}
            >
              <span>
                {bookSaving ? "Saving…" : bookModalMode === "edit" ? "Save Changes" : "Create Book"}
              </span>
            </Button>
          </>
        }
      >
        <form id="address-book-form" onSubmit={handleBookSubmit} className="space-y-3">
          {bookError && (
            <div
              role="alert"
              className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs font-medium text-destructive"
            >
              {bookError}
            </div>
          )}
          <Input
            label="Address book name"
            required
            placeholder="e.g. Vendors & Partners"
            value={bookName}
            onChange={(e) => setBookName(e.target.value)}
          />
          <Textarea
            label="Description"
            rows={2}
            placeholder="Optional description…"
            value={bookDescription}
            onChange={(e) => setBookDescription(e.target.value)}
          />
        </form>
      </Modal>

      {/* Delete Address Book Confirmation Modal */}
      <Modal
        open={deletingBook !== null}
        onClose={() => {
          if (!bookDeleting) setDeletingBook(null);
        }}
        title={deletingBook ? `Delete "${deletingBook.name}"?` : "Delete Address Book?"}
        size="sm"
        footer={
          <>
            <Button
              variant="outline"
              size="touch"
              onClick={() => setDeletingBook(null)}
              disabled={bookDeleting}
            >
              Cancel
            </Button>
            <Button
              variant="destructive"
              size="touch"
              disabled={bookDeleting}
              onClick={() => void handleConfirmDeleteBook()}
            >
              <Trash2 className="size-4" aria-hidden="true" />
              <span>{bookDeleting ? "Deleting…" : "Delete Address Book"}</span>
            </Button>
          </>
        }
      >
        <p className="text-sm text-muted-foreground">
          This permanently deletes this address book and all contact cards inside it from Tower and
          synced CardDAV devices. This can&apos;t be undone.
        </p>
      </Modal>

      {/* Create / Edit Contact Card Modal (preserves E2E Scenario 8 selectors) */}
      <Modal
        open={cardModalMode !== null}
        onClose={() => setCardModalMode(null)}
        title={cardModalMode === "edit" ? "Edit Contact Card" : "New Contact Card"}
        description="Saved in this address book and synced automatically to connected CardDAV apps."
        size="md"
        footer={
          <div className="flex w-full flex-wrap items-center justify-between gap-2">
            <div>
              {cardModalMode === "edit" && editingCard && (
                <Button
                  variant="outline"
                  size="touch"
                  disabled={cardSaving}
                  onClick={() => handleExportCardVcf(editingCard)}
                >
                  <Download className="size-4" aria-hidden="true" />
                  <span>Export .vcf</span>
                </Button>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button
                variant="outline"
                size="touch"
                onClick={() => setCardModalMode(null)}
                disabled={cardSaving}
              >
                Cancel
              </Button>
              <Button
                type="submit"
                form="vcard-form"
                variant="primary"
                size="touch"
                disabled={cardSaving}
              >
                <span>
                  {cardSaving ? "Saving…" : cardModalMode === "edit" ? "Save Card" : "Add Card"}
                </span>
              </Button>
            </div>
          </div>
        }
      >
        <form id="vcard-form" onSubmit={handleCardSubmit} className="space-y-3">
          {cardError && (
            <div
              role="alert"
              className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs font-medium text-destructive"
            >
              {cardError}
            </div>
          )}
          <Input
            label="Full name"
            required
            placeholder="Elena Vance"
            value={cardFullName}
            onChange={(e) => setCardFullName(e.target.value)}
          />
          <Input
            label="Email address"
            type="email"
            placeholder="elena@northstar-ops.io"
            value={cardEmailInput}
            onChange={(e) => setCardEmailInput(e.target.value)}
          />
          <Input
            label="Phone number"
            type="tel"
            placeholder="+1 555-0192"
            value={cardPhoneInput}
            onChange={(e) => setCardPhoneInput(e.target.value)}
          />
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Input
              label="Organization"
              placeholder="Northstar Ops"
              value={cardOrg}
              onChange={(e) => setCardOrg(e.target.value)}
            />
            <Input
              label="Job title"
              placeholder="VP of Operations"
              value={cardTitle}
              onChange={(e) => setCardTitle(e.target.value)}
            />
          </div>
        </form>
      </Modal>

      {/* Add / Edit Personal Contact Modal */}
      <Modal
        open={personalModalOpen}
        onClose={() => setPersonalModalOpen(false)}
        title={editingPersonal ? "Edit Personal Contact" : "Add Personal Contact"}
        description="Personal contacts power mail autocomplete and sender preferences."
        size="sm"
        footer={
          <>
            <Button
              variant="outline"
              size="touch"
              onClick={() => setPersonalModalOpen(false)}
              disabled={personalSaving}
            >
              Cancel
            </Button>
            <Button
              type="submit"
              form="personal-contact-form"
              variant="primary"
              size="touch"
              disabled={personalSaving}
            >
              <span>{personalSaving ? "Saving…" : "Save Contact"}</span>
            </Button>
          </>
        }
      >
        <form id="personal-contact-form" onSubmit={handlePersonalSubmit} className="space-y-3">
          {personalError && (
            <div
              role="alert"
              className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs font-medium text-destructive"
            >
              {personalError}
            </div>
          )}
          <Input
            label="Email address"
            type="email"
            required
            disabled={Boolean(editingPersonal)}
            hint={
              editingPersonal
                ? "Email addresses can't be changed. Add a new contact to use a different address."
                : undefined
            }
            placeholder="alex@example.com"
            value={personalEmail}
            onChange={(e) => setPersonalEmail(e.target.value)}
          />
          <Input
            label="Display name"
            placeholder="Alex Rivera"
            value={personalName}
            onChange={(e) => setPersonalName(e.target.value)}
          />
          <Textarea
            label="Notes"
            rows={3}
            placeholder="Optional context or relationship notes…"
            value={personalNotes}
            onChange={(e) => setPersonalNotes(e.target.value)}
          />
        </form>
      </Modal>

      {/* Address Book Sharing Modal */}
      <Modal
        open={shareBook !== null}
        onClose={() => {
          setShareBook(null);
          setConfirmRevokeGrantId(null);
        }}
        title={shareBook ? `Share "${shareBook.name}"` : "Share Address Book"}
        description="Share this address book with another workspace person or group."
        size="md"
        footer={
          <Button
            variant="outline"
            size="touch"
            onClick={() => {
              setShareBook(null);
              setConfirmRevokeGrantId(null);
            }}
          >
            Close
          </Button>
        }
      >
        {shareBook && (
          <div className="space-y-4">
            {grantError && (
              <div
                role="alert"
                className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs font-medium text-destructive"
              >
                {grantError}
              </div>
            )}

            <form
              onSubmit={handleAddBookGrant}
              className="space-y-3 rounded-lg border border-border bg-muted/30 p-3"
            >
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                <Select
                  label="Share with"
                  value={grantType}
                  onChange={(e) => {
                    setGrantType(e.target.value as "user" | "group");
                    setGrantTarget("");
                  }}
                >
                  <option value="user">User</option>
                  <option value="group">Group</option>
                </Select>
                <Select
                  label="Access level"
                  value={grantPermission}
                  onChange={(e) => setGrantPermission(e.target.value as "read" | "write")}
                >
                  <option value="read">View only</option>
                  <option value="write">Can edit</option>
                </Select>
              </div>

              {grantType === "user" ? (
                <PrincipalAutocomplete
                  label="Workspace user"
                  placeholder="Search users by name or email…"
                  options={directoryUserOptions}
                  value={grantTarget}
                  onChange={setGrantTarget}
                  loading={directoryLoading}
                  emptyMessage="No matching workspace users."
                  required
                />
              ) : (
                <PrincipalAutocomplete
                  label="Workspace group"
                  placeholder="Search groups by name…"
                  options={workspaceGroupOptions}
                  value={grantTarget}
                  onChange={setGrantTarget}
                  loading={workspaceGroupsLoading}
                  emptyMessage="No matching workspace groups."
                  required
                />
              )}

              <div className="flex justify-end">
                <Button type="submit" variant="primary" size="touch" disabled={grantSaving}>
                  <Share2 className="size-4" aria-hidden="true" />
                  <span>{grantSaving ? "Sharing…" : "Share Address Book"}</span>
                </Button>
              </div>
            </form>

            <div className="space-y-2">
              <h4 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                People &amp; groups with access
              </h4>
              {grantsLoading ? (
                <p className="text-xs text-muted-foreground" role="status">
                  Loading access list…
                </p>
              ) : bookGrants.length === 0 ? (
                <p className="text-xs text-muted-foreground">Not shared with anyone yet.</p>
              ) : (
                <div className="space-y-2">
                  {bookGrants.map((grant) => {
                    const matchedUser =
                      grant.granteeType === "user"
                        ? directoryUsers.find((u) => u.id === grant.granteeId)
                        : undefined;
                    const matchedGroup =
                      grant.granteeType === "group"
                        ? workspaceGroups.find((g) => g.id === grant.granteeId)
                        : undefined;
                    const isConfirmingRevoke = confirmRevokeGrantId === grant.id;
                    const isRevoking = revokingGrantId === grant.id;
                    return (
                      <div
                        key={grant.id}
                        aria-live="polite"
                        className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-background px-3 py-2"
                      >
                        <div className="flex min-w-0 flex-wrap items-center gap-2 text-xs">
                          <Badge tone="neutral">
                            {grant.granteeType === "group" ? "Group" : "User"}
                          </Badge>
                          <span className="truncate font-medium text-foreground">
                            {matchedUser
                              ? `${matchedUser.displayName} (${matchedUser.email})`
                              : matchedGroup
                                ? `${matchedGroup.displayName} (${matchedGroup.memberCount} ${matchedGroup.memberCount === 1 ? "member" : "members"})`
                                : grant.granteeId}
                          </span>
                          <Badge tone={grant.permission === "write" ? "primary" : "info"}>
                            {grant.permission === "write" ? "Can edit" : "View only"}
                          </Badge>
                        </div>
                        {isConfirmingRevoke ? (
                          <div className="flex flex-wrap items-center gap-1.5">
                            <Button
                              variant="outline"
                              size="sm"
                              className="min-h-11"
                              disabled={isRevoking}
                              onClick={() => setConfirmRevokeGrantId(null)}
                            >
                              Cancel
                            </Button>
                            <Button
                              variant="destructive"
                              size="sm"
                              className="min-h-11"
                              disabled={isRevoking}
                              onClick={() => void handleRevokeBookGrant(grant.id)}
                            >
                              <Trash2 className="size-3.5" aria-hidden="true" />
                              <span>{isRevoking ? "Revoking…" : "Confirm Revoke"}</span>
                            </Button>
                          </div>
                        ) : (
                          <Button
                            variant="ghost"
                            size="sm"
                            className="min-h-11 text-destructive"
                            disabled={isRevoking}
                            onClick={() => setConfirmRevokeGrantId(grant.id)}
                          >
                            <Trash2 className="size-3.5" aria-hidden="true" />
                            <span>Revoke</span>
                          </Button>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
}

export default ContactsView;
