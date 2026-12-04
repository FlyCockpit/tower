import { cva } from "class-variance-authority";
import type { ComponentProps } from "react";
import { cn } from "../lib/utils.ts";

export const badgeVariants = cva(
  "inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs font-medium leading-tight tabular-nums",
  {
    variants: {
      tone: {
        neutral: "bg-muted text-muted-foreground border-border",
        primary: "bg-accent text-primary border-primary/25",
        success: "bg-state-success-bg text-state-success border-state-success/25",
        warning: "bg-state-warning-bg text-state-warning border-state-warning/25",
        info: "bg-state-info-bg text-state-info border-state-info/25",
        destructive: "bg-destructive/12 text-destructive border-destructive/25",
      },
    },
    defaultVariants: {
      tone: "neutral",
    },
  },
);

export interface BadgeProps extends ComponentProps<"span"> {
  tone?: "neutral" | "primary" | "success" | "warning" | "info" | "destructive";
}

export function Badge({ tone = "neutral", className, ...props }: BadgeProps) {
  return <span data-slot="badge" className={cn(badgeVariants({ tone }), className)} {...props} />;
}
