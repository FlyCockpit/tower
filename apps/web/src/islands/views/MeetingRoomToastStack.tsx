import { X } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";

export interface MeetingToast {
  id: string;
  message: string;
  tone?: "info" | "error";
}

export interface MeetingRoomToastStackProps {
  toasts: MeetingToast[];
  onDismiss?: (id: string) => void;
  /** Auto-dismiss delay in milliseconds. */
  durationMs?: number;
}

const TOAST_TONES: Record<NonNullable<MeetingToast["tone"]>, string> = {
  info: "border-[#26313f] bg-[#131a24] text-[#e7eefb]",
  error: "border-[#7f2d34] bg-[#2a1216] text-[#ffd8dc]",
};

/**
 * Floating, auto-dismissing toasts for transient meeting events (guest admitted,
 * participant removed, recording toggled, ...). Absolutely positioned inside the
 * theater shell so appearing/disappearing toasts never reflow the stage.
 */
export function MeetingRoomToastStack({
  toasts,
  onDismiss,
  durationMs = 5000,
}: MeetingRoomToastStackProps) {
  const [dismissed, setDismissed] = useState<Set<string>>(() => new Set());
  const onDismissRef = useRef(onDismiss);
  onDismissRef.current = onDismiss;

  const dismiss = useCallback((id: string) => {
    setDismissed((prev) => {
      if (prev.has(id)) return prev;
      const next = new Set(prev);
      next.add(id);
      return next;
    });
    onDismissRef.current?.(id);
  }, []);

  const visibleIds = toasts.filter((t) => !dismissed.has(t.id)).map((t) => t.id);
  const visibleKey = visibleIds.join("|");

  useEffect(() => {
    if (!visibleKey) return;
    const timers = visibleKey
      .split("|")
      .map((id) => window.setTimeout(() => dismiss(id), durationMs));
    return () => {
      for (const timer of timers) window.clearTimeout(timer);
    };
  }, [visibleKey, durationMs, dismiss]);

  const visible = toasts.filter((t) => !dismissed.has(t.id));

  return (
    <div
      aria-live="polite"
      aria-atomic="false"
      data-meeting-toasts
      className="pointer-events-none flex max-w-full flex-col-reverse items-start gap-2 px-3 sm:px-4"
    >
      {visible.map((toast) => (
        <div
          key={toast.id}
          data-meeting-toast
          className={`pointer-events-auto flex max-w-full items-start gap-2 rounded-2xl border px-3.5 py-2 text-xs font-medium shadow-lg shadow-black/40 ${
            TOAST_TONES[toast.tone ?? "info"]
          }`}
        >
          <span className="min-w-0 line-clamp-3 break-words">{toast.message}</span>
          <button
            type="button"
            onClick={() => dismiss(toast.id)}
            aria-label={`Dismiss notification: ${toast.message}`}
            className="flex size-11 shrink-0 items-center justify-center rounded-full text-[#9fb0c9] transition-colors duration-150 hover:bg-white/10 hover:text-white focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#5b8cff] motion-reduce:transition-none"
          >
            <X className="size-3.5" aria-hidden="true" />
          </button>
        </div>
      ))}
    </div>
  );
}
