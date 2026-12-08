import type { FileShareView } from "@tower/contracts";
import { Badge, Button, Card, cn, EmptyState } from "@tower/ui";
import {
  AlertCircle,
  Clock,
  Download,
  FileText,
  HardDrive,
  Link2,
  Lock,
  RefreshCw,
  Trash2,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";

export interface SharedLinksViewProps {
  onNotify?: (message: string, tone?: "success" | "error" | "info" | "warning") => void;
}

type ShareFilter = "all" | "active" | "inactive";

interface SharesListResponse {
  shares?: FileShareView[];
  totalActiveBytes?: number;
  error?: string;
}

interface RevokeShareResponse {
  ok?: boolean;
  reclaimedBytes?: number;
  share?: FileShareView | null;
  error?: string;
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(0)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function formatDateTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(date);
}

function formatExpiryMeta(share: FileShareView): string {
  if (share.status === "revoked" && share.revokedAt) {
    return `Revoked ${formatDateTime(share.revokedAt)}`;
  }
  if (share.status === "expired" && share.expiresAt) {
    return `Expired ${formatDateTime(share.expiresAt)}`;
  }
  if (share.expiresAt) {
    return `Expires ${formatDateTime(share.expiresAt)}`;
  }
  return "Never expires";
}

function getStatusBadge(status: FileShareView["status"]): {
  label: string;
  tone: "success" | "neutral" | "warning";
} {
  if (status === "active") return { label: "Active", tone: "success" };
  if (status === "revoked") return { label: "Revoked", tone: "warning" };
  return { label: "Expired", tone: "neutral" };
}

export function SharedLinksView({ onNotify }: SharedLinksViewProps) {
  const [shares, setShares] = useState<FileShareView[]>([]);
  const [totalActiveBytes, setTotalActiveBytes] = useState(0);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState<ShareFilter>("all");
  const [confirmingId, setConfirmingId] = useState<string | null>(null);
  const [revokingId, setRevokingId] = useState<string | null>(null);

  const loadShares = useCallback(async (isRefresh = false) => {
    if (isRefresh) {
      setRefreshing(true);
    } else {
      setLoading(true);
    }
    setError(null);

    try {
      const res = await fetch("/api/v1/shares", {
        headers: { Accept: "application/json" },
      });
      const data = (await res.json().catch(() => null)) as SharesListResponse | null;
      if (!res.ok) {
        setError(data?.error ?? "Unable to load shared links right now.");
        return;
      }
      setShares(Array.isArray(data?.shares) ? data.shares : []);
      setTotalActiveBytes(
        typeof data?.totalActiveBytes === "number" && Number.isFinite(data.totalActiveBytes)
          ? data.totalActiveBytes
          : 0,
      );
    } catch {
      setError("Network error while loading shared links. Check your connection and try again.");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void loadShares(false);
  }, [loadShares]);

  const activeCount = useMemo(
    () => shares.filter((share) => share.status === "active").length,
    [shares],
  );
  const inactiveCount = useMemo(
    () => shares.filter((share) => share.status !== "active").length,
    [shares],
  );

  const filteredShares = useMemo(() => {
    if (filter === "active") {
      return shares.filter((share) => share.status === "active");
    }
    if (filter === "inactive") {
      return shares.filter((share) => share.status !== "active");
    }
    return shares;
  }, [shares, filter]);

  async function handleRevokeShare(share: FileShareView) {
    if (revokingId) return;
    setRevokingId(share.id);

    try {
      const res = await fetch(`/api/v1/shares/${encodeURIComponent(share.id)}`, {
        method: "DELETE",
        headers: { Accept: "application/json" },
      });
      const data = (await res.json().catch(() => null)) as RevokeShareResponse | null;
      if (!res.ok) {
        onNotify?.(data?.error ?? `Could not expire "${share.filename}".`, "error");
        return;
      }

      const reclaimedBytes =
        typeof data?.reclaimedBytes === "number" && Number.isFinite(data.reclaimedBytes)
          ? data.reclaimedBytes
          : 0;
      const now = new Date().toISOString();
      const updatedShare: FileShareView = data?.share ?? {
        ...share,
        status: "revoked",
        revokedAt: share.revokedAt ?? now,
        r2DeletedAt: share.r2DeletedAt ?? now,
      };

      setShares((prev) => prev.map((item) => (item.id === share.id ? updatedShare : item)));
      setTotalActiveBytes((prev) => Math.max(0, prev - reclaimedBytes));
      setConfirmingId(null);

      onNotify?.(
        reclaimedBytes > 0
          ? `Link expired and ${formatBytes(reclaimedBytes)} freed from cloud storage.`
          : "Link expired; stored file was already removed.",
        "success",
      );
    } catch {
      onNotify?.("Network error while expiring link. Please try again.", "error");
    } finally {
      setRevokingId(null);
    }
  }

  return (
    <div className="space-y-5">
      {/* Summary & Storage Accounting */}
      <Card className="p-4 sm:p-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0 flex-1 space-y-1.5">
            <div className="flex items-start gap-2">
              <HardDrive className="mt-0.5 size-4 shrink-0 text-primary" aria-hidden="true" />
              <h3 className="text-sm font-semibold text-foreground">
                Mail Drop Shared Attachment Links
              </h3>
            </div>
            <p className="text-sm font-medium text-foreground tabular-nums">
              {loading ? (
                <span className="inline-block h-4 w-56 rounded bg-muted align-middle animate-pulse motion-reduce:animate-none" />
              ) : (
                <>
                  {activeCount} active {activeCount === 1 ? "link" : "links"} ·{" "}
                  {formatBytes(totalActiveBytes)} in cloud storage
                </>
              )}
            </p>
            <p className="text-xs text-muted-foreground">
              Expiring a link immediately stops downloads and permanently deletes the stored file
              from cloud storage to free up space.
            </p>
          </div>
          <Button
            variant="outline"
            size="touch"
            disabled={loading || refreshing}
            onClick={() => void loadShares(true)}
          >
            <RefreshCw className={cn("size-4", refreshing && "animate-spin")} aria-hidden="true" />
            <span>{refreshing ? "Refreshing…" : "Refresh"}</span>
          </Button>
        </div>

        {/* Filter Pills */}
        <fieldset className="mt-4 flex flex-wrap items-center gap-2 border-t border-border pt-4">
          <legend className="sr-only">Filter shared links</legend>
          {(
            [
              { id: "all", label: "All", count: shares.length },
              { id: "active", label: "Active", count: activeCount },
              { id: "inactive", label: "Expired / Revoked", count: inactiveCount },
            ] as const
          ).map((pill) => {
            const selected = filter === pill.id;
            return (
              <button
                key={pill.id}
                type="button"
                aria-pressed={selected}
                onClick={() => setFilter(pill.id)}
                className={cn(
                  "inline-flex min-h-11 cursor-pointer items-center gap-2 rounded-lg border px-3.5 text-sm font-medium transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring",
                  selected
                    ? "border-primary/30 bg-accent text-primary"
                    : "border-border bg-background text-muted-foreground hover:bg-muted/50 hover:text-foreground",
                )}
              >
                <span>{pill.label}</span>
                <span
                  className={cn(
                    "rounded-md px-1.5 py-0.5 text-xs tabular-nums",
                    selected ? "bg-primary/15 text-primary" : "bg-muted text-muted-foreground",
                  )}
                >
                  {pill.count}
                </span>
              </button>
            );
          })}
        </fieldset>
      </Card>

      {/* Error State */}
      {error ? (
        <Card className="border-destructive/30 bg-destructive/5 p-4" role="alert">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex min-w-0 items-start gap-2.5 text-sm text-destructive">
              <AlertCircle className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
              <span className="break-words">{error}</span>
            </div>
            <Button variant="outline" size="touch" onClick={() => void loadShares(true)}>
              Try again
            </Button>
          </div>
        </Card>
      ) : null}

      {/* Loading Skeletons */}
      {loading ? (
        <div role="status" className="space-y-3" aria-busy="true" aria-label="Loading shared links">
          {[0, 1, 2].map((idx) => (
            <Card key={idx} className="p-4">
              <div className="flex flex-wrap items-start justify-between gap-3 animate-pulse motion-reduce:animate-none">
                <div className="flex min-w-0 flex-1 items-start gap-3">
                  <div className="size-10 shrink-0 rounded-lg bg-muted" />
                  <div className="min-w-0 flex-1 space-y-2">
                    <div className="h-4 w-48 max-w-full rounded bg-muted" />
                    <div className="h-3 w-36 max-w-full rounded bg-muted" />
                    <div className="h-3 w-64 max-w-full rounded bg-muted" />
                  </div>
                </div>
                <div className="h-11 w-40 rounded-lg bg-muted" />
              </div>
            </Card>
          ))}
        </div>
      ) : shares.length === 0 && !error ? (
        <EmptyState
          icon={<Link2 className="size-5" aria-hidden="true" />}
          title="No shared attachment links yet"
          description="Large email attachments over 10 MB uploaded as expiring Mail Drop download links appear here. You can track downloads and delete stored files at any time."
        />
      ) : filteredShares.length === 0 && !error ? (
        <EmptyState
          icon={<Link2 className="size-5" aria-hidden="true" />}
          title="No links in this view"
          description="No shared attachment links match the selected filter."
          action={
            <Button variant="outline" size="touch" onClick={() => setFilter("all")}>
              Show all links
            </Button>
          }
        />
      ) : (
        <div className="space-y-3">
          {filteredShares.map((share) => {
            const statusMeta = getStatusBadge(share.status);
            const isConfirming = confirmingId === share.id;
            const isRevoking = revokingId === share.id;
            const canExpire = share.status === "active";

            return (
              <Card key={share.id} className="p-4">
                <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                  <div className="flex min-w-0 flex-1 items-start gap-3">
                    <div className="mt-0.5 flex size-10 shrink-0 items-center justify-center rounded-lg border border-border bg-muted/40 text-primary">
                      <FileText className="size-4" aria-hidden="true" />
                    </div>
                    <div className="min-w-0 flex-1 space-y-1.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <h4 className="min-w-0 break-words text-sm font-semibold text-foreground">
                          {share.filename}
                        </h4>
                        <Badge tone={statusMeta.tone}>{statusMeta.label}</Badge>
                        {share.hasPasscode ? (
                          <Badge tone="primary">
                            <Lock className="size-3" aria-hidden="true" />
                            <span>Passcode protected</span>
                          </Badge>
                        ) : null}
                        {share.r2DeletedAt ? <Badge tone="neutral">File deleted</Badge> : null}
                      </div>

                      <p className="break-all text-xs text-muted-foreground tabular-nums">
                        {formatBytes(share.sizeBytes)} · {share.mimeType}
                      </p>

                      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground tabular-nums">
                        <span>Created {formatDateTime(share.createdAt)}</span>
                        <span className="inline-flex items-center gap-1">
                          <Clock className="size-3 shrink-0" aria-hidden="true" />
                          <span>{formatExpiryMeta(share)}</span>
                        </span>
                        <span className="inline-flex items-center gap-1">
                          <Download className="size-3 shrink-0" aria-hidden="true" />
                          <span>
                            {share.downloadCount}{" "}
                            {share.downloadCount === 1 ? "download" : "downloads"}
                          </span>
                        </span>
                      </div>
                    </div>
                  </div>

                  {canExpire ? (
                    <div className="flex shrink-0 flex-wrap items-center gap-2 sm:justify-end">
                      {isConfirming ? (
                        <>
                          <Button
                            variant="outline"
                            size="touch"
                            disabled={isRevoking}
                            onClick={() => setConfirmingId(null)}
                          >
                            Cancel
                          </Button>
                          <Button
                            variant="destructive"
                            size="touch"
                            disabled={isRevoking}
                            onClick={() => void handleRevokeShare(share)}
                          >
                            <Trash2 className="size-4" aria-hidden="true" />
                            <span>{isRevoking ? "Deleting…" : "Confirm Expire & Delete"}</span>
                          </Button>
                        </>
                      ) : (
                        <Button
                          variant="outline"
                          size="touch"
                          disabled={revokingId !== null}
                          onClick={() => setConfirmingId(share.id)}
                          className="border-destructive/35 text-destructive hover:bg-destructive/10"
                        >
                          <Trash2 className="size-4" aria-hidden="true" />
                          <span>Expire &amp; Delete File</span>
                        </Button>
                      )}
                    </div>
                  ) : null}
                </div>
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
}

export default SharedLinksView;
