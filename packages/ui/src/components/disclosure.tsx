import { ChevronDown } from "lucide-react";
import { type ReactNode, useId, useState } from "react";
import { cn } from "../lib/utils.ts";

export interface DisclosureProps {
  /** Predictive label naming the hidden options (e.g. "Repeat, timezone & privacy"). */
  label: string;
  /** Optional compact summary of active or defaulted settings shown beside the label. */
  summary?: ReactNode;
  /** Controlled open state. */
  open?: boolean;
  /** Uncontrolled initial open state (defaults to false). */
  defaultOpen?: boolean;
  /** Callback when toggled. */
  onOpenChange?: (open: boolean) => void;
  children: ReactNode;
  className?: string;
  contentClassName?: string;
}

export function Disclosure({
  label,
  summary,
  open: controlledOpen,
  defaultOpen = false,
  onOpenChange,
  children,
  className,
  contentClassName,
}: DisclosureProps) {
  const [uncontrolledOpen, setUncontrolledOpen] = useState(defaultOpen);
  const isControlled = controlledOpen !== undefined;
  const isOpen = isControlled ? controlledOpen : uncontrolledOpen;
  const contentId = useId();

  function handleToggle() {
    const next = !isOpen;
    if (!isControlled) {
      setUncontrolledOpen(next);
    }
    onOpenChange?.(next);
  }

  return (
    <div
      data-slot="disclosure"
      data-state={isOpen ? "open" : "closed"}
      className={cn("rounded-lg border border-border bg-muted/25", className)}
    >
      <button
        type="button"
        aria-expanded={isOpen}
        aria-controls={contentId}
        onClick={handleToggle}
        className="flex min-h-11 w-full cursor-pointer items-center justify-between gap-2 rounded-lg px-3 py-2 text-start text-xs font-medium text-foreground transition-colors duration-150 hover:bg-muted/60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
      >
        <span className="flex min-w-0 flex-1 flex-wrap items-center gap-x-2 gap-y-0.5">
          <span>{label}</span>
          {summary ? (
            <span className="truncate font-normal text-muted-foreground">{summary}</span>
          ) : null}
        </span>
        <ChevronDown
          className={cn(
            "size-4 shrink-0 text-muted-foreground transition-transform duration-150 motion-reduce:transition-none",
            isOpen && "rotate-180",
          )}
          aria-hidden="true"
        />
      </button>
      {isOpen ? (
        <div id={contentId} className={cn("border-t border-border/80 px-3 py-3", contentClassName)}>
          {children}
        </div>
      ) : null}
    </div>
  );
}
