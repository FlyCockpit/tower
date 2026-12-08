import { cva } from "class-variance-authority";
import type { ComponentProps } from "react";
import { cn } from "../lib/utils.ts";

export const buttonVariants = cva(
  "inline-flex shrink-0 cursor-pointer items-center justify-center gap-2 font-medium transition-[color,background-color,border-color,opacity,transform] duration-150 active:scale-[0.98] focus-visible:relative focus-visible:z-10 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring disabled:pointer-events-none disabled:opacity-50",
  {
    variants: {
      variant: {
        primary: "bg-primary text-primary-foreground hover:opacity-92 shadow-2xs dark:shadow-none",
        secondary: "bg-secondary text-secondary-foreground hover:bg-accent",
        ghost: "bg-transparent text-foreground hover:bg-accent hover:text-accent-foreground",
        outline:
          "border border-border bg-card text-foreground shadow-2xs hover:bg-accent hover:border-foreground/15 dark:shadow-none",
        destructive: "bg-destructive text-white hover:opacity-92",
      },
      size: {
        sm: "h-8 px-2.5 text-xs rounded-md",
        md: "h-9 px-3.5 text-sm rounded-lg",
        touch: "min-h-11 px-3.5 text-sm rounded-lg",
        "icon-touch": "min-h-11 min-w-11 p-0 rounded-lg",
      },
    },
    defaultVariants: {
      variant: "secondary",
      size: "md",
    },
  },
);

export interface ButtonProps extends ComponentProps<"button"> {
  variant?: "primary" | "secondary" | "ghost" | "outline" | "destructive";
  size?: "sm" | "md" | "touch" | "icon-touch";
}

export function Button({
  variant = "secondary",
  size = "md",
  className,
  type = "button",
  ...props
}: ButtonProps) {
  return (
    <button
      data-slot="button"
      type={type}
      className={cn(buttonVariants({ variant, size }), className)}
      {...props}
    />
  );
}
