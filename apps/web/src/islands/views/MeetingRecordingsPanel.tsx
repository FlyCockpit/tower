import { Download, FileText, RefreshCw, Sparkles } from "lucide-react";

export interface MeetingRecordingItem {
  id: string;
  meetingId: string;
  providerRecordingId?: string | null;
  status: string;
  sizeBytes?: number | null;
  durationSeconds?: number | null;
  mimeType?: string | null;
  hasDownload?: boolean;
  transcriptStatus?: string | null;
  hasTranscript?: boolean;
  transcriptLanguage?: string | null;
  transcriptError?: string | null;
  startedAt?: string | null;
  endedAt?: string | null;
  createdAt?: string | null;
}

export type MeetingRecordingsPanelTone = "app" | "theater";

/**
 * The recordings list is rendered both inside the light/dark workspace shell
 * (`tone="app"`, theme tokens) and inside the always-dark theater drawer
 * (`tone="theater"`, hardcoded dark surfaces) — the theater must stay dark even
 * when the app theme is light.
 */
const PANEL_TONES: Record<
  MeetingRecordingsPanelTone,
  {
    root: string;
    title: string;
    icon: string;
    alert: string;
    skeletonRow: string;
    skeletonBar: string;
    empty: string;
    row: string;
    meta: string;
    errorText: string;
    download: string;
    refresh: string;
    actionOutline: string;
    actionPrimary: string;
  }
> = {
  app: {
    root: "space-y-2.5 border-t border-border bg-muted/25 px-4 py-3",
    title: "text-xs font-semibold text-foreground",
    icon: "text-primary",
    alert:
      "rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs font-medium text-destructive",
    skeletonRow:
      "flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-card px-3 py-2.5",
    skeletonBar: "bg-muted",
    empty: "text-xs text-muted-foreground",
    row: "flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-card px-3 py-2.5",
    meta: "text-xs tabular-nums text-muted-foreground",
    errorText: "text-xs text-destructive",
    download:
      "border-border bg-background text-foreground hover:bg-muted focus-visible:outline-ring",
    refresh: "text-foreground hover:bg-accent focus-visible:outline-ring disabled:opacity-50",
    actionOutline:
      "border-border bg-card text-foreground hover:bg-accent focus-visible:outline-ring",
    actionPrimary: "bg-primary text-primary-foreground hover:opacity-92 focus-visible:outline-ring",
  },
  theater: {
    root: "space-y-2.5 border-t border-[#1d2530] bg-[#0e141d] px-3 py-3",
    title: "text-xs font-semibold text-[#e7eefb]",
    icon: "text-[#9fc0ff]",
    alert:
      "rounded-lg border border-[#7f2d34] bg-[#2a1216] px-3 py-2 text-xs font-medium text-[#ff9aa2]",
    skeletonRow:
      "flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#1d2530] bg-[#0b1119] px-3 py-2.5",
    skeletonBar: "bg-white/10",
    empty: "text-xs text-[#8ba0bd]",
    row: "flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#1d2530] bg-[#0b1119] px-3 py-2.5",
    meta: "text-xs tabular-nums text-[#8ba0bd]",
    errorText: "text-xs text-[#ff9aa2]",
    download:
      "border-[#2b3644] bg-[#0e141d] text-[#e7eefb] hover:bg-white/10 focus-visible:outline-[#5b8cff]",
    refresh: "text-[#dbe6f5] hover:bg-white/10 focus-visible:outline-[#5b8cff] disabled:opacity-50",
    actionOutline:
      "border-[#2b3644] bg-[#0e141d] text-[#c6d5ea] hover:bg-white/10 focus-visible:outline-[#5b8cff]",
    actionPrimary:
      "bg-[#2f6bff] text-white hover:bg-[#2559d6] focus-visible:outline-[#9fc0ff] disabled:opacity-60",
  },
};

type ChipTone = "neutral" | "success" | "warning" | "destructive" | "info";

/** Tone-keyed status chips — raw spans so the dark room never gets theme chips. */
const CHIPS: Record<MeetingRecordingsPanelTone, Record<ChipTone, string>> = {
  app: {
    neutral: "border-border bg-muted text-muted-foreground",
    success: "border-state-success/25 bg-state-success-bg text-state-success",
    warning: "border-state-warning/25 bg-state-warning-bg text-state-warning",
    destructive: "border-destructive/25 bg-destructive/12 text-destructive",
    info: "border-state-info/25 bg-state-info-bg text-state-info",
  },
  theater: {
    neutral: "border-[#2b3644] bg-[#0e141d] text-[#9fb0c9]",
    success: "border-[#1f5f39] bg-[#0f2018] text-[#4ade80]",
    warning: "border-[#7a5c14] bg-[#1e1706] text-[#e8c76a]",
    destructive: "border-[#7f2d34] bg-[#2a1216] text-[#ff9aa2]",
    info: "border-[#274b7a] bg-[#0d1a2a] text-[#9fc0ff]",
  },
};

const CHIP =
  "inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs font-medium leading-tight tabular-nums";
const PANEL_BUTTON =
  "inline-flex min-h-11 shrink-0 cursor-pointer items-center justify-center gap-1.5 rounded-lg px-2.5 text-xs font-medium transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 disabled:cursor-not-allowed motion-reduce:transition-none";

function chipToneForStatus(status: string): ChipTone {
  if (status === "ready") return "success";
  if (status === "recording" || status === "failed") return "destructive";
  return "warning";
}

function chipToneForTranscript(status: string): ChipTone {
  if (status === "ready") return "info";
  if (status === "failed") return "destructive";
  return "warning";
}

export interface MeetingRecordingsPanelProps {
  /** Room the panel belongs to — the download route is scoped by it. */
  roomId: string;
  items: MeetingRecordingItem[];
  loading: boolean;
  error: string | null;
  onRefresh: () => void;
  onOpenTranscript: (recordingId: string) => void;
  onTranscribe: (recordingId: string) => void;
  transcribingId: string | null;
  /**
   * Workspace-level gate for the Transcribe action (opt-in Whisper
   * transcription enabled globally *and* an AI binding present).
   */
  canTranscribe?: boolean;
  tone?: MeetingRecordingsPanelTone;
}

export function formatRecordingDuration(seconds?: number | null): string {
  if (typeof seconds !== "number" || !Number.isFinite(seconds) || seconds <= 0) {
    return "—";
  }
  const total = Math.round(seconds);
  const hrs = Math.floor(total / 3600);
  const mins = Math.floor((total % 3600) / 60);
  const secs = total % 60;
  if (hrs > 0) return `${hrs}h ${mins}m ${secs}s`;
  if (mins > 0) return `${mins}m ${secs}s`;
  return `${secs}s`;
}

export function formatRecordingBytes(bytes?: number | null): string {
  if (typeof bytes !== "number" || !Number.isFinite(bytes) || bytes <= 0) {
    return "—";
  }
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function formatStatusLabel(status: string): string {
  switch (status.toLowerCase()) {
    case "ready":
      return "Ready";
    case "recording":
      return "Recording";
    case "processing":
      return "Processing";
    case "queued":
      return "Queued";
    case "pending":
      return "Pending";
    case "failed":
      return "Failed";
    default:
      return status.charAt(0).toUpperCase() + status.slice(1);
  }
}

/**
 * Recordings & Transcripts list for a meeting room. Shared by the workspace
 * room-list cards and the theater drawer so both render identical rows,
 * download links and transcript/transcribe actions.
 */
export function MeetingRecordingsPanel({
  roomId,
  items,
  loading,
  error,
  onRefresh,
  onOpenTranscript,
  onTranscribe,
  transcribingId,
  canTranscribe = false,
  tone = "app",
}: MeetingRecordingsPanelProps) {
  const styles = PANEL_TONES[tone];
  const chips = CHIPS[tone];

  return (
    <div className={styles.root} data-recordings-panel={tone}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className={`flex items-center gap-2 ${styles.title}`}>
          <FileText className={`size-3.5 ${styles.icon}`} aria-hidden="true" />
          <span>Recordings &amp; Transcripts</span>
          {items.length > 0 && (
            <span className={`${CHIP} ${chips.neutral}`} data-recordings-count>
              {items.length}
            </span>
          )}
        </div>
        <button
          type="button"
          data-recordings-refresh
          disabled={loading}
          onClick={onRefresh}
          className={`${PANEL_BUTTON} ${styles.refresh}`}
        >
          <RefreshCw className="size-3.5" aria-hidden="true" />
          <span>{loading ? "Refreshing…" : "Refresh"}</span>
        </button>
      </div>

      {error && (
        <div role="alert" className={styles.alert}>
          {error}
        </div>
      )}

      {loading && items.length === 0 ? (
        <div role="status" className="space-y-2">
          <span className="sr-only">Loading recordings…</span>
          {[0, 1].map((idx) => (
            <div key={idx} aria-hidden="true" className={styles.skeletonRow}>
              <div className="min-w-0 flex-1 space-y-2">
                <div
                  className={`h-4 w-28 animate-pulse rounded motion-reduce:animate-none ${styles.skeletonBar}`}
                />
                <div
                  className={`h-3 w-48 max-w-full animate-pulse rounded motion-reduce:animate-none ${styles.skeletonBar}`}
                />
              </div>
              <div
                className={`h-11 w-28 animate-pulse rounded-lg motion-reduce:animate-none ${styles.skeletonBar}`}
              />
            </div>
          ))}
        </div>
      ) : items.length === 0 ? (
        <p className={styles.empty}>
          No recordings saved for this meeting yet. Start recording during a live call to save a
          copy here.
        </p>
      ) : (
        <div className="space-y-2">
          {items.map((rec) => {
            const statusTone = chipToneForStatus(rec.status);
            const canDownload = rec.status === "ready" || Boolean(rec.hasDownload);
            const canViewTranscript = rec.transcriptStatus === "ready";
            const showTranscribe =
              canTranscribe && rec.status === "ready" && rec.transcriptStatus !== "ready";
            const isTranscribing = transcribingId === rec.id;

            return (
              <div key={rec.id} className={styles.row} data-recording-row={rec.id}>
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className={`${CHIP} ${chips[statusTone]}`}>
                      {formatStatusLabel(rec.status)}
                    </span>
                    {rec.transcriptStatus && rec.transcriptStatus !== "disabled" && (
                      <span
                        className={`${CHIP} ${chips[chipToneForTranscript(rec.transcriptStatus)]}`}
                      >
                        Transcript: {formatStatusLabel(rec.transcriptStatus)}
                      </span>
                    )}
                    {rec.transcriptLanguage && (
                      <span className={`${CHIP} ${chips.neutral}`}>{rec.transcriptLanguage}</span>
                    )}
                  </div>
                  <p className={styles.meta}>
                    Duration: {formatRecordingDuration(rec.durationSeconds)} · Size:{" "}
                    {formatRecordingBytes(rec.sizeBytes)}
                    {rec.startedAt
                      ? ` · ${new Date(rec.startedAt).toLocaleString([], {
                          month: "short",
                          day: "numeric",
                          hour: "numeric",
                          minute: "2-digit",
                        })}`
                      : ""}
                  </p>
                  {rec.transcriptStatus === "failed" && rec.transcriptError && (
                    <p className={styles.errorText}>{rec.transcriptError}</p>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  {canDownload && (
                    <a
                      href={`/api/v1/meetings/${encodeURIComponent(roomId)}/recordings/${encodeURIComponent(rec.id)}/download`}
                      download
                      data-recording-download
                      className={`${PANEL_BUTTON} border ${styles.download}`}
                    >
                      <Download className="size-3.5" aria-hidden="true" />
                      <span>Download</span>
                    </a>
                  )}
                  {canViewTranscript && (
                    <button
                      type="button"
                      data-recording-open-transcript
                      onClick={() => onOpenTranscript(rec.id)}
                      className={`${PANEL_BUTTON} border ${styles.actionOutline}`}
                    >
                      <FileText className="size-3.5" aria-hidden="true" />
                      <span>View Transcript</span>
                    </button>
                  )}
                  {showTranscribe && (
                    <button
                      type="button"
                      data-recording-transcribe
                      disabled={Boolean(transcribingId)}
                      onClick={() => onTranscribe(rec.id)}
                      className={`${PANEL_BUTTON} ${styles.actionPrimary}`}
                    >
                      <Sparkles className="size-3.5" aria-hidden="true" />
                      <span>{isTranscribing ? "Transcribing…" : "Transcribe Recording"}</span>
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
