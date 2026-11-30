import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import {
  badgeVariants,
  buttonVariants,
  cn,
  Drawer,
  DrawerContent,
  DrawerDescription,
  DrawerHeader,
  DrawerTitle,
  Modal,
  Toaster,
  type ToasterProps,
  towerToast,
} from "./index.tsx";

describe("@tower/ui shadcn & FlyCockpit stack", () => {
  it("merges and deduplicates conflicting Tailwind classes via cn", () => {
    expect(cn("px-2 py-1", "px-4")).toBe("py-1 px-4");
    expect(cn("bg-secondary text-sm", false && "bg-destructive", "bg-primary text-xs")).toBe(
      "bg-primary text-xs",
    );
    expect(cn(["rounded-md", "border"], { "border-destructive": true, hidden: false })).toBe(
      "rounded-md border border-destructive",
    );
  });

  it("produces expected classes from buttonVariants", () => {
    const defaultClasses = buttonVariants();
    expect(defaultClasses).toContain("bg-secondary");
    expect(defaultClasses).toContain("h-9");
    expect(defaultClasses).not.toContain(["transition", "all"].join("-"));

    const primaryTouch = buttonVariants({ variant: "primary", size: "touch" });
    expect(primaryTouch).toContain("bg-primary");
    expect(primaryTouch).toContain("text-primary-foreground");
    expect(primaryTouch).toContain("min-h-11");

    const destructiveIcon = buttonVariants({ variant: "destructive", size: "icon-touch" });
    expect(destructiveIcon).toContain("bg-destructive");
    expect(destructiveIcon).toContain("min-h-11");
    expect(destructiveIcon).toContain("min-w-11");

    expect(cn(buttonVariants({ variant: "outline", size: "sm" }), "px-6")).toContain("px-6");
    expect(cn(buttonVariants({ variant: "outline", size: "sm" }), "px-6")).not.toContain("px-2.5");
  });

  it("produces expected classes from badgeVariants", () => {
    expect(badgeVariants()).toContain("bg-muted");
    expect(badgeVariants({ tone: "primary" })).toContain("text-primary");
    expect(badgeVariants({ tone: "success" })).toContain("text-state-success");
    expect(badgeVariants({ tone: "warning" })).toContain("text-state-warning");
    expect(badgeVariants({ tone: "info" })).toContain("text-state-info");
    expect(badgeVariants({ tone: "destructive" })).toContain("text-destructive");
  });

  it("safely no-ops towerToast and returns null from Toaster during SSR", () => {
    expect(typeof window).toBe("undefined");
    expect(() => towerToast.success("Saved")).not.toThrow();
    expect(() => towerToast.error("Failed", "Please retry")).not.toThrow();
    expect(() => towerToast.info("Synced", "Mailbox updated")).not.toThrow();
    expect(() => towerToast.warning("Rate limited")).not.toThrow();

    expect(renderToStaticMarkup(createElement(Toaster))).toBe("");
    expect(
      renderToStaticMarkup(
        createElement<ToasterProps>(Toaster, {
          position: "top-right",
          offset: { top: 16, right: 16 },
        }),
      ),
    ).toBe("");
  });

  it("keeps Modal SSR-safe and exports Vaul Drawer primitives", () => {
    expect(
      renderToStaticMarkup(
        createElement(Modal, {
          open: true,
          onClose: () => {},
          title: "Confirm action",
          maxWidth: "max-w-xl",
          children: createElement("p", null, "Modal body"),
        }),
      ),
    ).toBe("");

    expect(typeof Drawer).toBe("function");
    expect(typeof DrawerContent).toBe("function");
    expect(typeof DrawerHeader).toBe("function");
    expect(typeof DrawerTitle).toBe("function");
    expect(typeof DrawerDescription).toBe("function");
  });
});
