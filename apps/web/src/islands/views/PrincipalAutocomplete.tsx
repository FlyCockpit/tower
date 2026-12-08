import { Badge, cn } from "@tower/ui";
import { Check, Search, X } from "lucide-react";
import { useEffect, useId, useMemo, useRef, useState } from "react";

export interface PrincipalOption {
  id: string;
  label: string;
  secondary?: string;
  badge?: string;
  keywords?: string;
}

export interface PrincipalAutocompleteProps {
  label?: string;
  ariaLabel?: string;
  placeholder?: string;
  options: PrincipalOption[];
  value: string;
  onChange: (id: string) => void;
  disabled?: boolean;
  loading?: boolean;
  required?: boolean;
  emptyMessage?: string;
  className?: string;
}

function formatOptionSummary(opt: PrincipalOption): string {
  return opt.secondary ? `${opt.label} (${opt.secondary})` : opt.label;
}

export function PrincipalAutocomplete({
  label,
  ariaLabel,
  placeholder = "Search by name or email…",
  options,
  value,
  onChange,
  disabled = false,
  loading = false,
  required = false,
  emptyMessage = "No matching entries found.",
  className,
}: PrincipalAutocompleteProps) {
  const inputId = useId();
  const listboxId = useId();
  const containerRef = useRef<HTMLDivElement>(null);

  const selectedOption = useMemo(
    () => options.find((opt) => opt.id === value) ?? null,
    [options, value],
  );

  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState(() =>
    selectedOption ? formatOptionSummary(selectedOption) : value,
  );
  const [activeIndex, setActiveIndex] = useState(0);

  // Sync displayed text whenever controlled `value` or resolved option updates externally
  useEffect(() => {
    if (!open) {
      setQuery(selectedOption ? formatOptionSummary(selectedOption) : value);
    }
  }, [open, selectedOption, value]);

  // Close dropdown on outside pointer click
  useEffect(() => {
    if (!open) return;
    const handlePointerDown = (event: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    };
    document.addEventListener("mousedown", handlePointerDown);
    return () => document.removeEventListener("mousedown", handlePointerDown);
  }, [open]);

  const filtered = useMemo(() => {
    const selectedText = selectedOption ? formatOptionSummary(selectedOption) : "";
    const trimmed = query.trim().toLowerCase();
    // If input currently shows the already-selected label verbatim, show all options so user can switch easily
    if (!trimmed || (selectedOption && query === selectedText)) {
      return options.slice(0, 50);
    }
    return options
      .filter((opt) => {
        const haystack = [
          opt.label,
          opt.secondary ?? "",
          opt.badge ?? "",
          opt.keywords ?? "",
          opt.id,
        ]
          .join(" ")
          .toLowerCase();
        return haystack.includes(trimmed);
      })
      .slice(0, 50);
  }, [options, query, selectedOption]);

  useEffect(() => {
    setActiveIndex(0);
  }, [filtered.length, query]);

  function selectOption(opt: PrincipalOption) {
    onChange(opt.id);
    setQuery(formatOptionSummary(opt));
    setOpen(false);
  }

  function handleClear() {
    onChange("");
    setQuery("");
    setOpen(true);
  }

  return (
    <div
      ref={containerRef}
      className={cn("relative min-w-0", label ? "space-y-1.5" : "", className)}
    >
      {label ? (
        <label htmlFor={inputId} className="block text-xs font-medium text-foreground">
          {label}
        </label>
      ) : null}

      <div className="relative flex items-center">
        <Search
          className="pointer-events-none absolute left-3 size-4 text-muted-foreground"
          aria-hidden="true"
        />
        <input
          id={inputId}
          type="text"
          role="combobox"
          aria-label={!label ? (ariaLabel ?? placeholder) : undefined}
          aria-expanded={open}
          aria-controls={listboxId}
          aria-autocomplete="list"
          aria-activedescendant={
            open && filtered[activeIndex] ? `${listboxId}-opt-${activeIndex}` : undefined
          }
          autoComplete="off"
          disabled={disabled}
          required={required}
          value={query}
          placeholder={loading ? "Loading…" : placeholder}
          onFocus={() => {
            if (!disabled) setOpen(true);
          }}
          onChange={(e) => {
            const nextText = e.target.value;
            setQuery(nextText);
            setOpen(true);
            const normalized = nextText.trim().toLowerCase();
            if (!normalized) {
              if (value) onChange("");
              return;
            }
            // Auto-resolve if the user pasted an exact email or exact ID
            const exact = options.find(
              (opt) =>
                opt.id.toLowerCase() === normalized ||
                (opt.secondary && opt.secondary.toLowerCase() === normalized),
            );
            if (exact) {
              onChange(exact.id);
            } else if (value) {
              onChange("");
            }
          }}
          onKeyDown={(e) => {
            if (e.key === "ArrowDown") {
              e.preventDefault();
              setOpen(true);
              setActiveIndex((idx) => (filtered.length > 0 ? (idx + 1) % filtered.length : 0));
            } else if (e.key === "ArrowUp") {
              e.preventDefault();
              setOpen(true);
              setActiveIndex((idx) =>
                filtered.length > 0 ? (idx - 1 + filtered.length) % filtered.length : 0,
              );
            } else if (e.key === "Enter" && open && filtered[activeIndex]) {
              e.preventDefault();
              selectOption(filtered[activeIndex]);
            } else if (e.key === "Escape" && open) {
              e.preventDefault();
              setOpen(false);
            }
          }}
          className="min-h-11 w-full rounded-lg border border-input bg-background py-2 pr-11 pl-9 text-base text-foreground placeholder:text-muted-foreground transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring disabled:cursor-not-allowed disabled:opacity-50 md:text-sm"
        />
        {(query || value) && !disabled ? (
          <button
            type="button"
            aria-label="Clear selection"
            title="Clear selection"
            onMouseDown={(e) => {
              e.preventDefault();
              handleClear();
            }}
            onClick={handleClear}
            className="absolute right-0 inline-flex min-h-11 min-w-11 cursor-pointer items-center justify-center rounded-lg text-muted-foreground transition-colors duration-150 hover:bg-accent hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
          >
            <X className="size-4" aria-hidden="true" />
          </button>
        ) : null}
      </div>

      {open ? (
        <div
          id={listboxId}
          role="listbox"
          aria-label={label ?? ariaLabel ?? "Matching principals"}
          className="absolute right-0 left-0 z-30 mt-1 max-h-60 overflow-y-auto overscroll-contain rounded-xl border border-border bg-card p-1 shadow-lg"
        >
          {loading && options.length === 0 ? (
            <p className="px-3 py-2.5 text-xs text-muted-foreground">Loading options…</p>
          ) : filtered.length === 0 ? (
            <p className="px-3 py-2.5 text-xs text-muted-foreground">{emptyMessage}</p>
          ) : (
            filtered.map((opt, idx) => {
              const isSelected = opt.id === value;
              const isHighlighted = idx === activeIndex;
              return (
                <button
                  key={opt.id}
                  id={`${listboxId}-opt-${idx}`}
                  type="button"
                  role="option"
                  aria-selected={isSelected}
                  onMouseEnter={() => setActiveIndex(idx)}
                  onMouseDown={(e) => {
                    e.preventDefault();
                    selectOption(opt);
                  }}
                  className={cn(
                    "flex min-h-11 w-full cursor-pointer items-center justify-between gap-2 rounded-lg px-2.5 py-2 text-left text-xs transition-colors duration-100",
                    isHighlighted
                      ? "bg-accent text-foreground"
                      : "text-foreground hover:bg-accent/70",
                  )}
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1.5">
                      <span className="truncate font-medium">{opt.label}</span>
                      {opt.badge ? (
                        <Badge tone="neutral" className="shrink-0">
                          {opt.badge}
                        </Badge>
                      ) : null}
                    </div>
                    {opt.secondary ? (
                      <p className="truncate text-[11px] text-muted-foreground">{opt.secondary}</p>
                    ) : null}
                  </div>
                  {isSelected ? (
                    <Check className="size-4 shrink-0 text-primary" aria-hidden="true" />
                  ) : null}
                </button>
              );
            })
          )}
        </div>
      ) : null}
    </div>
  );
}
