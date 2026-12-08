import type { FileSharePublicMetadataView } from "@tower/contracts";
import { Badge, Button, Card, cn, Disclosure } from "@tower/ui";
import {
  Check,
  Clock,
  Copy,
  Download,
  Eye,
  EyeOff,
  FileText,
  HardDrive,
  Lock,
  Moon,
  RefreshCw,
  Sun,
  XCircle,
} from "lucide-react";
import { type SyntheticEvent, useEffect, useState } from "react";

export interface ShareDownloadViewProps {
  token: string;
  appName?: string;
}

type ShareLoadState =
  | { status: "loading" }
  | { status: "ready"; share: FileSharePublicMetadataView }
  | {
      status: "unavailable";
      kind: "expired" | "revoked" | "not_found" | "error";
      message: string;
    };

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(0)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function formatExpiration(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(date);
}

export function ShareDownloadView({ token, appName = "Cockpit Tower" }: ShareDownloadViewProps) {
  const [dark, setDark] = useState(false);
  const [loadState, setLoadState] = useState<ShareLoadState>(() =>
    token.trim().length > 0
      ? { status: "loading" }
      : {
          status: "unavailable",
          kind: "not_found",
          message: "This shared file link is invalid or incomplete.",
        },
  );
  const [passcode, setPasscode] = useState("");
  const [showPasscode, setShowPasscode] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const [downloadError, setDownloadError] = useState<string | null>(null);
  const [copiedChecksum, setCopiedChecksum] = useState(false);
  const [reloadNonce, setReloadNonce] = useState(0);

  useEffect(() => {
    setDark(document.documentElement.classList.contains("dark"));
  }, []);

  useEffect(() => {
    const trimmed = token.trim();
    if (!trimmed) {
      setLoadState({
        status: "unavailable",
        kind: "not_found",
        message: "This shared file link is invalid or incomplete.",
      });
      return;
    }

    let cancelled = false;
    setLoadState({ status: "loading" });

    async function fetchMetadata() {
      try {
        const res = await fetch(`/api/v1/shares/public/${encodeURIComponent(trimmed)}`, {
          headers: { Accept: "application/json" },
        });
        if (cancelled) return;

        if (res.status === 410) {
          const data = (await res.json().catch(() => null)) as {
            error?: string;
            status?: "expired" | "revoked";
          } | null;
          setLoadState({
            status: "unavailable",
            kind: data?.status === "revoked" ? "revoked" : "expired",
            message:
              data?.error ??
              (data?.status === "revoked"
                ? "This download link was expired by the sender."
                : "This download link has expired."),
          });
          return;
        }

        if (res.status === 404 || res.status === 400) {
          const data = (await res.json().catch(() => null)) as { error?: string } | null;
          setLoadState({
            status: "unavailable",
            kind: "not_found",
            message: data?.error ?? "This shared file could not be found.",
          });
          return;
        }

        if (!res.ok) {
          const data = (await res.json().catch(() => null)) as { error?: string } | null;
          setLoadState({
            status: "unavailable",
            kind: "error",
            message: data?.error ?? "Unable to load file details right now.",
          });
          return;
        }

        const data = (await res.json().catch(() => null)) as {
          share?: FileSharePublicMetadataView;
        } | null;
        if (!data?.share || typeof data.share.filename !== "string") {
          setLoadState({
            status: "unavailable",
            kind: "not_found",
            message: "This shared file could not be found.",
          });
          return;
        }

        setLoadState({ status: "ready", share: data.share });
      } catch {
        if (!cancelled) {
          setLoadState({
            status: "unavailable",
            kind: "error",
            message: "Unable to reach the server. Check your connection and try again.",
          });
        }
      }
    }

    void fetchMetadata();
    return () => {
      cancelled = true;
    };
  }, [token, reloadNonce]);

  function toggleTheme() {
    const next = !dark;
    setDark(next);
    document.documentElement.classList.toggle("dark", next);
    localStorage.setItem("tower-theme", next ? "dark" : "light");
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute("content", next ? "#0e131a" : "#ffffff");
  }

  async function handleCopyChecksum(sha256: string) {
    try {
      await navigator.clipboard.writeText(sha256);
      setCopiedChecksum(true);
      window.setTimeout(() => setCopiedChecksum(false), 2000);
    } catch {
      // Clipboard API may be blocked in restricted contexts; user can still select the checksum.
    }
  }

  async function handlePasscodeDownload(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    if (loadState.status !== "ready" || downloading) return;

    const trimmedPasscode = passcode.trim();
    if (!trimmedPasscode) {
      setDownloadError("Enter the passcode to download this file.");
      return;
    }

    setDownloading(true);
    setDownloadError(null);

    try {
      const res = await fetch(
        `/api/v1/shares/public/${encodeURIComponent(token.trim())}/download`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ passcode: trimmedPasscode }),
        },
      );

      if (res.status === 403 || res.status === 401) {
        const data = (await res.json().catch(() => null)) as { error?: string } | null;
        setDownloadError(data?.error ?? "Incorrect passcode");
        return;
      }

      if (res.status === 410 || res.status === 404) {
        const data = (await res.json().catch(() => null)) as {
          error?: string;
          status?: "expired" | "revoked";
        } | null;
        setLoadState({
          status: "unavailable",
          kind:
            data?.status === "revoked" ? "revoked" : res.status === 410 ? "expired" : "not_found",
          message: data?.error ?? "This file is no longer available and has been removed.",
        });
        return;
      }

      if (!res.ok) {
        const data = (await res.json().catch(() => null)) as { error?: string } | null;
        setDownloadError(data?.error ?? "Unable to download this file right now.");
        return;
      }

      const blob = await res.blob();
      const objectUrl = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = objectUrl;
      anchor.download = loadState.share.filename;
      anchor.rel = "noopener noreferrer";
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      window.setTimeout(() => URL.revokeObjectURL(objectUrl), 10_000);
    } catch {
      setDownloadError("Network error while downloading. Please try again.");
    } finally {
      setDownloading(false);
    }
  }

  const directDownloadHref = `/api/v1/shares/public/${encodeURIComponent(token.trim())}/download`;

  return (
    <div className="flex min-h-full flex-col justify-between bg-muted/25 px-4 py-6 sm:px-6 lg:px-8 dark:bg-background">
      {/* Top minimal header */}
      <header className="mx-auto flex w-full max-w-lg items-center justify-between gap-3">
        <a
          href="/"
          className="inline-flex min-h-11 items-center gap-2.5 rounded-lg text-sm font-semibold text-foreground no-underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
        >
          <img
            src="/logos/tower.webp"
            alt=""
            width={36}
            height={36}
            className="size-9 shrink-0 object-contain"
          />
          <span className="truncate">{appName}</span>
        </a>
        <Button
          variant="ghost"
          size="icon-touch"
          aria-label={dark ? "Switch to light mode" : "Switch to dark mode"}
          title={dark ? "Switch to light mode" : "Switch to dark mode"}
          onClick={toggleTheme}
        >
          {dark ? (
            <Sun className="size-4" aria-hidden="true" />
          ) : (
            <Moon className="size-4" aria-hidden="true" />
          )}
        </Button>
      </header>

      {/* Centered Download Card */}
      <div className="mx-auto my-6 w-full max-w-lg">
        <Card className="p-5 shadow-xs sm:p-7 dark:shadow-none">
          {loadState.status === "loading" ? (
            <div
              role="status"
              className="space-y-5 animate-pulse motion-reduce:animate-none"
              aria-busy="true"
              aria-label="Loading shared file details"
            >
              <div className="flex items-center gap-2">
                <div className="h-5 w-24 rounded-md bg-muted" />
              </div>
              <div className="space-y-2">
                <div className="h-6 w-3/4 rounded bg-muted" />
                <div className="h-4 w-1/2 rounded bg-muted" />
              </div>
              <div className="space-y-3 rounded-xl border border-border bg-muted/35 p-4">
                <div className="h-4 w-32 rounded bg-muted" />
                <div className="h-4 w-48 rounded bg-muted" />
                <div className="h-4 w-44 rounded bg-muted" />
              </div>
              <div className="h-11 w-full rounded-lg bg-muted" />
            </div>
          ) : loadState.status === "unavailable" ? (
            <div
              role={
                loadState.kind === "expired" || loadState.kind === "revoked" ? "status" : "alert"
              }
              className="space-y-4 py-2 text-center"
            >
              <div
                className={cn(
                  "mx-auto flex size-12 items-center justify-center rounded-xl",
                  loadState.kind === "expired" || loadState.kind === "revoked"
                    ? "bg-state-warning-bg text-state-warning"
                    : "bg-destructive/10 text-destructive",
                )}
              >
                {loadState.kind === "expired" ? (
                  <Clock className="size-6" aria-hidden="true" />
                ) : (
                  <XCircle className="size-6" aria-hidden="true" />
                )}
              </div>
              <div className="space-y-1.5">
                <h1 className="text-xl font-semibold tracking-tight text-foreground">
                  {loadState.kind === "revoked"
                    ? "Download link expired by sender"
                    : loadState.kind === "expired"
                      ? "Download link expired"
                      : loadState.kind === "not_found"
                        ? "Shared file not found"
                        : "Unable to load shared file"}
                </h1>
                <p className="text-sm font-medium text-foreground">{loadState.message}</p>
                <p className="text-xs text-muted-foreground">
                  {loadState.kind === "expired" || loadState.kind === "revoked"
                    ? "This file is no longer available and has been removed from storage. Ask the sender to share a new link if you still need it."
                    : loadState.kind === "error"
                      ? "Check your connection and try loading this shared file again."
                      : "Verify that you copied the full link from your email, or ask the sender for a new download link."}
                </p>
              </div>
              {loadState.kind === "error" ? (
                <div className="pt-1">
                  <Button
                    variant="primary"
                    size="touch"
                    className="w-full"
                    onClick={() => setReloadNonce((n) => n + 1)}
                  >
                    <RefreshCw className="size-4" aria-hidden="true" />
                    <span>Try Again</span>
                  </Button>
                </div>
              ) : null}
            </div>
          ) : (
            <div className="space-y-5">
              {/* File Heading + Badges */}
              <div className="space-y-2.5">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone="primary">
                    <FileText className="size-3.5" aria-hidden="true" />
                    <span>Shared Attachment</span>
                  </Badge>
                  {loadState.share.hasPasscode ? (
                    <Badge tone="warning">
                      <Lock className="size-3.5" aria-hidden="true" />
                      <span>Passcode protected</span>
                    </Badge>
                  ) : null}
                </div>

                <h1 className="break-words text-xl font-semibold tracking-tight text-foreground">
                  {loadState.share.filename}
                </h1>
              </div>

              {/* File Metadata Summary */}
              <div className="space-y-3 rounded-xl border border-border bg-muted/35 p-4 text-sm">
                <div className="flex items-start gap-3">
                  <HardDrive className="mt-0.5 size-4 shrink-0 text-primary" aria-hidden="true" />
                  <div className="min-w-0 flex-1">
                    <p className="font-medium text-foreground tabular-nums">
                      {formatBytes(loadState.share.sizeBytes)}
                    </p>
                    <p className="break-all text-xs text-muted-foreground">
                      {loadState.share.mimeType}
                    </p>
                  </div>
                </div>

                <div className="flex items-start gap-3">
                  <Clock className="mt-0.5 size-4 shrink-0 text-primary" aria-hidden="true" />
                  <div className="min-w-0 flex-1">
                    <p className="font-medium text-foreground tabular-nums">
                      {loadState.share.expiresAt
                        ? `Expires ${formatExpiration(loadState.share.expiresAt)}`
                        : "Never expires"}
                    </p>
                    <p className="text-xs text-muted-foreground">
                      Hosted via Cockpit Tower Mail Drop
                    </p>
                  </div>
                </div>

                {/* Collapsible SHA-256 integrity verification */}
                <Disclosure
                  label="File verification (SHA-256)"
                  className="bg-background/60"
                  contentClassName="space-y-2.5"
                >
                  <code className="block break-all select-all rounded-md border border-border/70 bg-card px-2.5 py-2 font-mono text-xs text-foreground">
                    {loadState.share.sha256}
                  </code>
                  <div className="flex items-center justify-end">
                    <Button
                      type="button"
                      variant="outline"
                      size="touch"
                      aria-label={
                        copiedChecksum ? "SHA-256 checksum copied" : "Copy SHA-256 checksum"
                      }
                      title={copiedChecksum ? "Copied" : "Copy SHA-256 checksum"}
                      onClick={() => void handleCopyChecksum(loadState.share.sha256)}
                    >
                      {copiedChecksum ? (
                        <>
                          <Check className="size-4 text-state-success" aria-hidden="true" />
                          <span>Copied</span>
                        </>
                      ) : (
                        <>
                          <Copy className="size-4" aria-hidden="true" />
                          <span>Copy checksum</span>
                        </>
                      )}
                    </Button>
                    <span className="sr-only" aria-live="polite">
                      {copiedChecksum ? "SHA-256 checksum copied to clipboard." : ""}
                    </span>
                  </div>
                </Disclosure>
              </div>

              {/* Download Control */}
              {loadState.share.hasPasscode ? (
                <form onSubmit={handlePasscodeDownload} className="space-y-3" noValidate>
                  <div className="space-y-1.5">
                    <label
                      htmlFor="share-passcode"
                      className="block text-xs font-medium text-foreground"
                    >
                      Passcode
                    </label>
                    <div className="relative flex items-center">
                      <input
                        id="share-passcode"
                        type={showPasscode ? "text" : "password"}
                        value={passcode}
                        onChange={(e) => {
                          setPasscode(e.target.value);
                          if (downloadError) setDownloadError(null);
                        }}
                        placeholder="Enter passcode to unlock download"
                        autoComplete="off"
                        aria-invalid={downloadError ? true : undefined}
                        aria-describedby={
                          downloadError ? "share-passcode-error" : "share-passcode-hint"
                        }
                        disabled={downloading}
                        className={cn(
                          "min-h-11 w-full rounded-lg border border-input bg-background pe-12 ps-3 text-base text-foreground placeholder:text-muted-foreground transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring disabled:cursor-not-allowed disabled:opacity-50 md:text-sm",
                          downloadError && "border-destructive focus-visible:outline-destructive",
                        )}
                      />
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon-touch"
                        aria-label={showPasscode ? "Hide passcode" : "Show passcode"}
                        title={showPasscode ? "Hide passcode" : "Show passcode"}
                        className="absolute end-0 min-h-11 min-w-11 text-muted-foreground"
                        onClick={() => setShowPasscode((v) => !v)}
                      >
                        {showPasscode ? (
                          <EyeOff className="size-4" aria-hidden="true" />
                        ) : (
                          <Eye className="size-4" aria-hidden="true" />
                        )}
                      </Button>
                    </div>
                    {downloadError ? (
                      <p
                        id="share-passcode-error"
                        role="alert"
                        className="text-xs font-medium text-destructive"
                      >
                        {downloadError}
                      </p>
                    ) : (
                      <p id="share-passcode-hint" className="text-xs text-muted-foreground">
                        Enter the passcode shared by the sender.
                      </p>
                    )}
                  </div>
                  <Button
                    type="submit"
                    variant="primary"
                    size="touch"
                    disabled={downloading}
                    className="w-full"
                  >
                    <Download className="size-4" aria-hidden="true" />
                    <span>{downloading ? "Downloading…" : "Download File"}</span>
                  </Button>
                </form>
              ) : (
                <a
                  href={directDownloadHref}
                  download={loadState.share.filename}
                  className="inline-flex min-h-11 w-full items-center justify-center gap-2 rounded-lg bg-primary px-4 text-sm font-medium text-primary-foreground no-underline shadow-xs transition-opacity duration-150 hover:opacity-92 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring dark:shadow-none"
                >
                  <Download className="size-4" aria-hidden="true" />
                  <span>Download File</span>
                </a>
              )}
            </div>
          )}
        </Card>
      </div>

      {/* Footer */}
      <footer className="mx-auto w-full max-w-lg text-center text-xs text-muted-foreground">
        <p>Direct download · Files save to your device without requiring an account.</p>
      </footer>
    </div>
  );
}

export default ShareDownloadView;
