import type { ChatAttachmentView } from "@tower/contracts";
import { Button, cn, Modal } from "@tower/ui";
import { AlertCircle, Download, FileText, Film, Loader2, Music, RotateCw, X } from "lucide-react";

export interface StagedChatAttachment {
  localId: string;
  file: File;
  filename: string;
  sizeBytes: number;
  previewUrl: string | null;
  status: "uploading" | "ready" | "error";
  error?: string;
  attachment?: ChatAttachmentView;
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const kb = bytes / 1024;
  if (kb < 1024) {
    return `${kb >= 10 ? Math.round(kb) : kb.toFixed(1)} KB`;
  }
  const mb = kb / 1024;
  return `${mb >= 100 ? Math.round(mb) : mb.toFixed(1)} MB`;
}

export async function probeImageDimensions(
  file: File,
): Promise<{ width: number; height: number } | null> {
  if (typeof window === "undefined") return null;
  if (!file.type.startsWith("image/") || file.type === "image/svg+xml") {
    return null;
  }

  if (typeof createImageBitmap === "function") {
    let bitmap: ImageBitmap | null = null;
    try {
      bitmap = await createImageBitmap(file);
      const width = Math.round(bitmap.width);
      const height = Math.round(bitmap.height);
      if (Number.isFinite(width) && Number.isFinite(height) && width > 0 && height > 0) {
        return { width, height };
      }
      return null;
    } catch {
      // Fall through to HTMLImageElement probe
    } finally {
      bitmap?.close();
    }
  }

  if (typeof Image === "undefined" || typeof URL === "undefined") return null;

  return new Promise((resolve) => {
    const objectUrl = URL.createObjectURL(file);
    const img = new Image();
    const finish = (dims: { width: number; height: number } | null) => {
      URL.revokeObjectURL(objectUrl);
      resolve(dims);
    };
    img.onload = () => {
      const width = Math.round(img.naturalWidth);
      const height = Math.round(img.naturalHeight);
      if (Number.isFinite(width) && Number.isFinite(height) && width > 0 && height > 0) {
        finish({ width, height });
      } else {
        finish(null);
      }
    };
    img.onerror = () => finish(null);
    img.src = objectUrl;
  });
}

function formatMimeLabel(mimeType: string): string {
  const lower = mimeType.trim().toLowerCase();
  if (!lower) return "";
  if (lower === "application/pdf") return "PDF";
  if (lower.includes("wordprocessingml") || lower === "application/msword") return "Word document";
  if (lower.includes("spreadsheetml") || lower === "application/vnd.ms-excel") return "Spreadsheet";
  if (lower.includes("presentationml") || lower === "application/vnd.ms-powerpoint") {
    return "Presentation";
  }
  if (lower === "text/csv") return "CSV";
  if (lower === "application/json") return "JSON";
  if (lower === "text/markdown") return "Markdown";
  if (lower === "text/plain") return "Text";
  if (
    lower === "application/zip" ||
    lower === "application/gzip" ||
    lower === "application/x-tar" ||
    lower === "application/x-7z-compressed"
  ) {
    return "Archive";
  }
  const subtype = lower.split("/")[1]?.split(";")[0]?.replace(/^x-/, "") ?? "";
  if (!subtype || subtype.length > 18) return "File";
  return subtype.toUpperCase();
}

function getStagedMediaIcon(mimeType: string) {
  if (mimeType.startsWith("video/")) {
    return <Film className="size-4 text-muted-foreground" aria-hidden="true" />;
  }
  if (mimeType.startsWith("audio/")) {
    return <Music className="size-4 text-muted-foreground" aria-hidden="true" />;
  }
  return <FileText className="size-4 text-muted-foreground" aria-hidden="true" />;
}

export interface StagedAttachmentTrayProps {
  items: StagedChatAttachment[];
  onRemove: (localId: string) => void;
  onRetry?: (localId: string) => void;
}

export function StagedAttachmentTray({ items, onRemove, onRetry }: StagedAttachmentTrayProps) {
  if (items.length === 0) return null;

  return (
    <ul aria-label="Staged attachments" className="mb-2 flex flex-wrap items-stretch gap-2">
      {items.map((item) => {
        const isError = item.status === "error";
        const isUploading = item.status === "uploading";
        return (
          <li
            key={item.localId}
            className={cn(
              "flex max-w-full items-center gap-2 rounded-lg border px-2 py-1.5 text-xs sm:max-w-xs",
              isError
                ? "border-destructive/40 bg-destructive/10 text-destructive"
                : "border-border bg-muted/40 text-foreground",
            )}
          >
            {item.previewUrl ? (
              <div className="relative size-10 shrink-0 overflow-hidden rounded-md border border-border bg-muted">
                <img
                  src={item.previewUrl}
                  alt={item.filename}
                  className={cn("size-full object-cover", isUploading && "opacity-55")}
                />
                {isUploading && (
                  <div className="absolute inset-0 flex items-center justify-center bg-black/25">
                    <Loader2
                      className="size-4 animate-spin text-white motion-reduce:animate-none"
                      aria-hidden="true"
                    />
                  </div>
                )}
              </div>
            ) : (
              <div className="flex size-10 shrink-0 items-center justify-center rounded-md border border-border bg-background">
                {isUploading ? (
                  <Loader2
                    className="size-4 animate-spin text-primary motion-reduce:animate-none"
                    aria-hidden="true"
                  />
                ) : isError ? (
                  <AlertCircle className="size-4 text-destructive" aria-hidden="true" />
                ) : (
                  getStagedMediaIcon(item.file.type)
                )}
              </div>
            )}

            <div className="min-w-0 flex-1">
              <p className="truncate font-medium">{item.filename}</p>
              <p className="truncate text-[11px] tabular-nums text-muted-foreground">
                {isUploading
                  ? `Uploading · ${formatBytes(item.sizeBytes)}`
                  : isError
                    ? item.error || "Upload failed"
                    : formatBytes(item.sizeBytes)}
              </p>
            </div>

            {isError && onRetry && (
              <button
                type="button"
                aria-label={`Retry uploading ${item.filename}`}
                title={`Retry uploading ${item.filename}`}
                onClick={() => onRetry(item.localId)}
                className="inline-flex min-h-11 min-w-11 shrink-0 cursor-pointer items-center justify-center rounded-md text-destructive transition-colors duration-150 hover:bg-destructive/15 focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-ring sm:min-h-8 sm:min-w-8"
              >
                <RotateCw className="size-3.5" aria-hidden="true" />
              </button>
            )}

            <button
              type="button"
              aria-label={`Remove ${item.filename}`}
              title={`Remove ${item.filename}`}
              onClick={() => onRemove(item.localId)}
              className="inline-flex min-h-11 min-w-11 shrink-0 cursor-pointer items-center justify-center rounded-md text-muted-foreground transition-colors duration-150 hover:bg-muted hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-ring sm:min-h-8 sm:min-w-8"
            >
              <X className="size-3.5" aria-hidden="true" />
            </button>
          </li>
        );
      })}
    </ul>
  );
}

function getDownloadUrl(url: string): string {
  return url.includes("?") ? `${url}&download=1` : `${url}?download=1`;
}

export interface MessageAttachmentsProps {
  attachments: ChatAttachmentView[];
  onOpenLightbox: (attachment: ChatAttachmentView) => void;
}

export function MessageAttachments({ attachments, onOpenLightbox }: MessageAttachmentsProps) {
  if (!attachments || attachments.length === 0) return null;

  return (
    <div className="mt-2 flex flex-col gap-2">
      {attachments.map((att) => {
        const downloadUrl = getDownloadUrl(att.url);

        if (att.kind === "image") {
          return (
            <div key={att.id} className="w-fit max-w-full">
              <button
                type="button"
                onClick={() => onOpenLightbox(att)}
                title={`${att.filename} · ${formatBytes(att.sizeBytes)}`}
                aria-label={`Preview ${att.filename}`}
                className="group/img block max-w-full cursor-pointer overflow-hidden rounded-lg border border-border bg-muted/30 text-start transition-opacity duration-150 hover:opacity-95 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
              >
                <img
                  src={att.url}
                  alt={att.filename}
                  loading="lazy"
                  width={att.width ?? undefined}
                  height={att.height ?? undefined}
                  className="max-h-80 max-w-full object-contain"
                />
              </button>
            </div>
          );
        }

        if (att.kind === "video") {
          return (
            <div key={att.id} className="w-fit max-w-full space-y-1">
              <video
                controls
                playsInline
                preload="metadata"
                src={att.url}
                className="max-h-80 max-w-full rounded-lg border border-border bg-black/90"
              >
                <track kind="captions" />
              </video>
              <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                <span className="max-w-xs truncate font-medium text-foreground">
                  {att.filename}
                </span>
                <span className="tabular-nums">{formatBytes(att.sizeBytes)}</span>
                <a
                  href={downloadUrl}
                  download={att.filename}
                  className="inline-flex min-h-11 items-center gap-1 rounded-md px-2 font-medium text-primary no-underline transition-colors duration-150 hover:bg-accent sm:min-h-8"
                >
                  <Download className="size-3.5" aria-hidden="true" />
                  <span>Download</span>
                </a>
              </div>
            </div>
          );
        }

        if (att.kind === "audio") {
          return (
            <div
              key={att.id}
              className="w-full max-w-md space-y-2 rounded-lg border border-border bg-muted/30 p-2.5"
            >
              <div className="flex items-center justify-between gap-2 text-xs">
                <div className="flex min-w-0 items-center gap-2">
                  <Music className="size-4 shrink-0 text-primary" aria-hidden="true" />
                  <span className="truncate font-medium text-foreground">{att.filename}</span>
                </div>
                <span className="shrink-0 tabular-nums text-muted-foreground">
                  {formatBytes(att.sizeBytes)}
                </span>
              </div>
              <audio controls preload="metadata" src={att.url} className="w-full">
                <track kind="captions" />
              </audio>
              <div className="flex justify-end">
                <a
                  href={downloadUrl}
                  download={att.filename}
                  className="inline-flex min-h-11 items-center gap-1 rounded-md px-2 text-xs font-medium text-primary no-underline transition-colors duration-150 hover:bg-accent sm:min-h-8"
                >
                  <Download className="size-3.5" aria-hidden="true" />
                  <span>Download</span>
                </a>
              </div>
            </div>
          );
        }

        return (
          <div
            key={att.id}
            className="flex w-full max-w-md items-center justify-between gap-3 rounded-lg border border-border bg-muted/30 px-3 py-2"
          >
            <div className="flex min-w-0 items-center gap-2.5">
              <div className="flex size-9 shrink-0 items-center justify-center rounded-md border border-border bg-background text-muted-foreground">
                <FileText className="size-4" aria-hidden="true" />
              </div>
              <div className="min-w-0">
                <p className="truncate text-sm font-medium text-foreground">{att.filename}</p>
                <p className="truncate text-xs tabular-nums text-muted-foreground">
                  {formatBytes(att.sizeBytes)}
                  {att.mimeType ? ` · ${formatMimeLabel(att.mimeType)}` : ""}
                </p>
              </div>
            </div>
            <a
              href={downloadUrl}
              download={att.filename}
              className="inline-flex min-h-11 shrink-0 items-center gap-1.5 rounded-lg border border-border bg-card px-2.5 text-xs font-medium text-foreground no-underline transition-colors duration-150 hover:bg-accent sm:min-h-9"
            >
              <Download className="size-3.5" aria-hidden="true" />
              <span>Download</span>
            </a>
          </div>
        );
      })}
    </div>
  );
}

export interface ChatImageLightboxProps {
  attachment: ChatAttachmentView | null;
  onClose: () => void;
}

export function ChatImageLightbox({ attachment, onClose }: ChatImageLightboxProps) {
  const description = attachment
    ? [
        attachment.width && attachment.height ? `${attachment.width} × ${attachment.height}` : null,
        formatBytes(attachment.sizeBytes),
      ]
        .filter(Boolean)
        .join(" · ")
    : undefined;

  return (
    <Modal
      open={attachment !== null}
      onClose={onClose}
      title={attachment?.filename ?? "Image preview"}
      description={description}
      size="lg"
      maxWidth="max-w-4xl"
      footer={
        attachment ? (
          <>
            <Button variant="outline" size="touch" onClick={onClose}>
              Close
            </Button>
            <a
              href={getDownloadUrl(attachment.url)}
              download={attachment.filename}
              className="inline-flex min-h-11 shrink-0 items-center justify-center gap-2 rounded-lg bg-primary px-3.5 text-sm font-medium text-primary-foreground no-underline shadow-2xs transition-opacity duration-150 hover:opacity-92 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring dark:shadow-none"
            >
              <Download className="size-4" aria-hidden="true" />
              <span>Download</span>
            </a>
          </>
        ) : null
      }
    >
      {attachment && (
        <div className="flex flex-col items-center justify-center">
          <img
            src={attachment.url}
            alt={attachment.filename}
            width={attachment.width ?? undefined}
            height={attachment.height ?? undefined}
            className="max-h-[68svh] max-w-full rounded-lg border border-border bg-muted/20 object-contain"
          />
        </div>
      )}
    </Modal>
  );
}
