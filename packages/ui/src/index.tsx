import {
  type ButtonHTMLAttributes,
  type HTMLAttributes,
  type InputHTMLAttributes,
  type ReactNode,
  type SelectHTMLAttributes,
  type TextareaHTMLAttributes,
  useEffect,
  useId,
  useRef,
} from "react";
import { cn } from "./lib/utils.ts";

export { Badge, type BadgeProps, badgeVariants } from "./components/badge.tsx";
export { Button, type ButtonProps, buttonVariants } from "./components/button.tsx";
export { Disclosure, type DisclosureProps } from "./components/disclosure.tsx";
export {
  Drawer,
  DrawerClose,
  DrawerContent,
  DrawerDescription,
  DrawerFooter,
  DrawerHeader,
  DrawerOverlay,
  DrawerPortal,
  DrawerTitle,
  DrawerTrigger,
} from "./components/drawer.tsx";
export { Modal, type ModalProps } from "./components/modal.tsx";
export {
  Popover,
  PopoverPopup,
  PopoverPortal,
  PopoverPositioner,
  PopoverTrigger,
} from "./components/popover.tsx";
export { Switch, type SwitchProps } from "./components/switch.tsx";
export { Toaster, type ToasterProps, towerToast } from "./components/toaster.tsx";
export { type ClassValue, cn } from "./lib/utils.ts";

export function Card({
  className,
  children,
  ...props
}: HTMLAttributes<HTMLDivElement> & { children: ReactNode }) {
  return (
    <div
      data-slot="card"
      className={cn(
        "rounded-xl border border-border bg-card text-card-foreground shadow-2xs dark:shadow-none",
        className,
      )}
      {...props}
    >
      {children}
    </div>
  );
}

export interface InputProps extends InputHTMLAttributes<HTMLInputElement> {
  label?: string;
  hint?: string;
  error?: string;
  containerClassName?: string;
}

export function Input({
  label,
  hint,
  error,
  id,
  className,
  containerClassName,
  ...props
}: InputProps) {
  const generatedId = useId();
  const inputId = id ?? generatedId;
  const hintId = hint ? `${inputId}-hint` : undefined;
  const errorId = error ? `${inputId}-error` : undefined;
  const describedBy = [errorId, hintId].filter(Boolean).join(" ") || undefined;

  const field = (
    <input
      id={inputId}
      aria-invalid={error ? true : undefined}
      aria-describedby={describedBy}
      className={cn(
        "min-h-11 w-full rounded-lg border border-input bg-background px-3 text-base text-foreground placeholder:text-muted-foreground transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring disabled:cursor-not-allowed disabled:opacity-50 md:text-sm",
        error && "border-destructive focus-visible:outline-destructive",
        className,
      )}
      {...props}
    />
  );

  if (!label && !hint && !error) {
    return field;
  }

  return (
    <div className={cn("space-y-1.5", containerClassName)}>
      {label ? (
        <label htmlFor={inputId} className="block text-xs font-medium text-foreground">
          {label}
        </label>
      ) : null}
      {field}
      {hint && !error ? (
        <p id={hintId} className="text-xs text-muted-foreground">
          {hint}
        </p>
      ) : null}
      {error ? (
        <p id={errorId} role="alert" className="text-xs font-medium text-destructive">
          {error}
        </p>
      ) : null}
    </div>
  );
}

export interface TextareaProps extends TextareaHTMLAttributes<HTMLTextAreaElement> {
  label?: string;
  hint?: string;
  error?: string;
  containerClassName?: string;
}

export function Textarea({
  label,
  hint,
  error,
  id,
  className,
  containerClassName,
  ...props
}: TextareaProps) {
  const generatedId = useId();
  const textareaId = id ?? generatedId;
  const hintId = hint ? `${textareaId}-hint` : undefined;
  const errorId = error ? `${textareaId}-error` : undefined;
  const describedBy = [errorId, hintId].filter(Boolean).join(" ") || undefined;

  const field = (
    <textarea
      id={textareaId}
      aria-invalid={error ? true : undefined}
      aria-describedby={describedBy}
      className={cn(
        "min-h-24 w-full rounded-lg border border-input bg-background px-3 py-2.5 text-base text-foreground placeholder:text-muted-foreground transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring disabled:cursor-not-allowed disabled:opacity-50 md:text-sm",
        error && "border-destructive focus-visible:outline-destructive",
        className,
      )}
      {...props}
    />
  );

  if (!label && !hint && !error) {
    return field;
  }

  return (
    <div className={cn("space-y-1.5", containerClassName)}>
      {label ? (
        <label htmlFor={textareaId} className="block text-xs font-medium text-foreground">
          {label}
        </label>
      ) : null}
      {field}
      {hint && !error ? (
        <p id={hintId} className="text-xs text-muted-foreground">
          {hint}
        </p>
      ) : null}
      {error ? (
        <p id={errorId} role="alert" className="text-xs font-medium text-destructive">
          {error}
        </p>
      ) : null}
    </div>
  );
}

export interface SelectProps extends SelectHTMLAttributes<HTMLSelectElement> {
  label?: string;
  hint?: string;
  error?: string;
  containerClassName?: string;
}

export function Select({
  label,
  hint,
  error,
  id,
  className,
  containerClassName,
  children,
  ...props
}: SelectProps) {
  const generatedId = useId();
  const selectId = id ?? generatedId;
  const hintId = hint ? `${selectId}-hint` : undefined;
  const errorId = error ? `${selectId}-error` : undefined;
  const describedBy = [errorId, hintId].filter(Boolean).join(" ") || undefined;

  const field = (
    <select
      id={selectId}
      aria-invalid={error ? true : undefined}
      aria-describedby={describedBy}
      className={cn(
        "min-h-11 w-full rounded-lg border border-input bg-background px-3 text-base text-foreground transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring disabled:cursor-not-allowed disabled:opacity-50 md:text-sm",
        error && "border-destructive focus-visible:outline-destructive",
        className,
      )}
      {...props}
    >
      {children}
    </select>
  );

  if (!label && !hint && !error) {
    return field;
  }

  return (
    <div className={cn("space-y-1.5", containerClassName)}>
      {label ? (
        <label htmlFor={selectId} className="block text-xs font-medium text-foreground">
          {label}
        </label>
      ) : null}
      {field}
      {hint && !error ? (
        <p id={hintId} className="text-xs text-muted-foreground">
          {hint}
        </p>
      ) : null}
      {error ? (
        <p id={errorId} role="alert" className="text-xs font-medium text-destructive">
          {error}
        </p>
      ) : null}
    </div>
  );
}

export interface TabsProps extends HTMLAttributes<HTMLDivElement> {
  label?: string;
  children: ReactNode;
}

export function Tabs({ label, className, children, ...props }: TabsProps) {
  const listRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const parent = listRef.current;
    if (!parent || parent.scrollWidth <= parent.clientWidth) return;
    const active = parent.querySelector<HTMLElement>('[role="tab"][aria-selected="true"]');
    if (!active) return;
    const elLeft = active.offsetLeft;
    const elRight = elLeft + active.offsetWidth;
    const viewLeft = parent.scrollLeft;
    const viewRight = viewLeft + parent.clientWidth;
    if (elLeft < viewLeft || elRight > viewRight) {
      parent.scrollLeft = Math.max(
        0,
        elLeft - Math.floor((parent.clientWidth - active.offsetWidth) / 2),
      );
    }
  });

  return (
    <div
      ref={listRef}
      role="tablist"
      aria-label={label}
      className={cn(
        "relative inline-flex max-w-full flex-nowrap items-center gap-1 overflow-x-auto rounded-xl border border-border bg-muted/60 p-1 [scrollbar-width:none] [&::-webkit-scrollbar]:hidden",
        className,
      )}
      {...props}
    >
      {children}
    </div>
  );
}

export interface TabButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  active: boolean;
}

export function TabButton({ active, className, type = "button", ...props }: TabButtonProps) {
  return (
    <button
      type={type}
      role="tab"
      aria-selected={active}
      className={cn(
        "inline-flex min-h-11 shrink-0 cursor-pointer items-center justify-center gap-2 whitespace-nowrap rounded-lg px-3.5 text-sm font-medium transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring disabled:pointer-events-none disabled:opacity-50",
        active
          ? "bg-card text-foreground shadow-xs ring-1 ring-border"
          : "text-muted-foreground hover:bg-background/60 hover:text-foreground",
        className,
      )}
      {...props}
    />
  );
}

export interface EmptyStateProps {
  icon?: ReactNode;
  /** Image URL of a full-colour illustration, shown instead of `icon` without the tinted box. */
  illustration?: string;
  title: string;
  description?: string;
  action?: ReactNode;
  className?: string;
}

export function EmptyState({
  icon,
  illustration,
  title,
  description,
  action,
  className,
}: EmptyStateProps) {
  return (
    <div
      className={cn(
        "flex flex-col items-center justify-center rounded-xl border border-dashed border-border bg-muted/30 px-6 py-10 text-center",
        className,
      )}
    >
      {illustration ? (
        <img
          src={illustration}
          alt=""
          width={56}
          height={56}
          className="mb-3 size-14 object-contain opacity-90"
        />
      ) : icon ? (
        <div className="mb-3 flex size-11 items-center justify-center rounded-xl bg-accent text-primary ring-1 ring-primary/20">
          {icon}
        </div>
      ) : null}
      <h3 className="text-sm font-semibold text-foreground">{title}</h3>
      {description ? (
        <p className="mt-1 max-w-md text-xs text-muted-foreground">{description}</p>
      ) : null}
      {action ? <div className="mt-4">{action}</div> : null}
    </div>
  );
}

export interface SectionHeaderProps {
  title: string;
  description?: string;
  badge?: ReactNode;
  actions?: ReactNode;
  icon?: ReactNode;
  className?: string;
}

export function SectionHeader({
  title,
  description,
  badge,
  actions,
  icon,
  className,
}: SectionHeaderProps) {
  return (
    <div
      className={cn(
        "flex flex-col gap-3 lg:flex-row lg:flex-wrap lg:items-start lg:justify-between",
        className,
      )}
    >
      <div className="min-w-[min(100%,18rem)] flex-1">
        <div className="flex flex-wrap items-center gap-2">
          {icon ? (
            <span className="inline-flex shrink-0 text-primary" aria-hidden="true">
              {icon}
            </span>
          ) : null}
          <h2 className="text-balance text-lg font-semibold tracking-tight text-foreground">
            {title}
          </h2>
          {badge}
        </div>
        {description ? <p className="mt-1 text-sm text-muted-foreground">{description}</p> : null}
      </div>
      {actions ? (
        <div className="flex min-w-0 max-w-full flex-wrap items-center gap-2">{actions}</div>
      ) : null}
    </div>
  );
}
