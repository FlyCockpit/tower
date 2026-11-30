import { type ReactElement, useEffect, useState } from "react";
import { Toaster as SileoToaster, sileo } from "sileo";

export interface ToasterProps {
  position?:
    | "top-left"
    | "top-center"
    | "top-right"
    | "bottom-left"
    | "bottom-center"
    | "bottom-right";
  offset?:
    | number
    | string
    | {
        top?: number | string;
        right?: number | string;
        bottom?: number | string;
        left?: number | string;
      };
}

// No `theme` prop: sileo's built-in themes invert the page. Tower paints the
// toast surface from `--popover` / `--popover-foreground` in globals.css so
// Light and `.dark` stay in sync with WCAG AA contrast and zero JS theme state.
export function Toaster({
  position = "bottom-center",
  offset,
}: ToasterProps = {}): ReactElement | null {
  const [mounted, setMounted] = useState(false);

  useEffect(() => {
    setMounted(true);
  }, []);

  if (!mounted) {
    return null;
  }

  return <SileoToaster position={position} offset={offset} />;
}

export const towerToast: {
  success(title: string, description?: string): void;
  error(title: string, description?: string): void;
  info(title: string, description?: string): void;
  warning(title: string, description?: string): void;
} = {
  success(title, description) {
    if (typeof window === "undefined") return;
    sileo.success(description === undefined ? { title } : { title, description });
  },
  error(title, description) {
    if (typeof window === "undefined") return;
    sileo.error(description === undefined ? { title } : { title, description });
  },
  info(title, description) {
    if (typeof window === "undefined") return;
    sileo.info(description === undefined ? { title } : { title, description });
  },
  warning(title, description) {
    if (typeof window === "undefined") return;
    sileo.warning(description === undefined ? { title } : { title, description });
  },
};
