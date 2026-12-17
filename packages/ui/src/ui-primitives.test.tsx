import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import {
  Badge,
  Button,
  Card,
  Disclosure,
  EmptyState,
  Input,
  Modal,
  SectionHeader,
  Select,
  Switch,
  TabButton,
  Tabs,
  Textarea,
  Toaster,
} from "./index.tsx";

describe("@tower/ui FlyCockpit accessible primitives", () => {
  it("renders form primitives with >=44px touch targets and ARIA wiring", () => {
    const inputHtml = renderToStaticMarkup(
      <Input label="Email" hint="Work address" error="Invalid email" defaultValue="bad" />,
    );
    expect(inputHtml).toContain("min-h-11");
    expect(inputHtml).toContain('aria-invalid="true"');
    expect(inputHtml).toContain('role="alert"');

    const textareaHtml = renderToStaticMarkup(
      <Textarea label="Signature" placeholder="Best regards" />,
    );
    expect(textareaHtml).toContain("<textarea");
    expect(textareaHtml).toContain("Signature");

    const selectHtml = renderToStaticMarkup(
      <Select label="Role" defaultValue="user">
        <option value="user">User</option>
      </Select>,
    );
    expect(selectHtml).toContain("min-h-11");
    expect(selectHtml).toContain("<select");
  });

  it("renders accessible switch, tabs, empty state, section header, and modal", () => {
    const switchHtml = renderToStaticMarkup(
      <Switch
        checked={true}
        onCheckedChange={() => {}}
        label="Enable MFA"
        description="Require second factor"
      />,
    );
    expect(switchHtml).toContain('role="switch"');
    expect(switchHtml).toContain('aria-checked="true"');
    expect(switchHtml).toContain("min-h-11");

    const tabsHtml = renderToStaticMarkup(
      <Tabs label="Settings">
        <TabButton active={true}>Security</TabButton>
        <TabButton active={false}>Connections</TabButton>
      </Tabs>,
    );
    expect(tabsHtml).toContain('role="tablist"');
    expect(tabsHtml).toContain('aria-selected="true"');
    expect(tabsHtml).toContain("min-h-11");

    const modalHtml = renderToStaticMarkup(
      <Modal open={true} onClose={() => {}} title="Create Key" description="Scoped access">
        <p>Body</p>
      </Modal>,
    );
    // Base UI Dialog portals into document.body on the client and safely returns empty during SSR.
    expect(modalHtml).toBe("");

    const closedModalHtml = renderToStaticMarkup(
      <Modal open={false} onClose={() => {}} title="Hidden">
        <p>Hidden</p>
      </Modal>,
    );
    expect(closedModalHtml).toBe("");

    const emptyHtml = renderToStaticMarkup(
      <EmptyState
        title="No keys yet"
        description="Mint a scoped key"
        action={<Button size="touch">New Key</Button>}
      />,
    );
    expect(emptyHtml).toContain("No keys yet");

    const illustratedEmptyHtml = renderToStaticMarkup(
      <EmptyState
        illustration="/logos/agents.webp"
        icon={<span>fallback</span>}
        title="No agents yet"
      />,
    );
    expect(illustratedEmptyHtml).toContain('src="/logos/agents.webp"');
    expect(illustratedEmptyHtml).not.toContain("fallback");

    const headerHtml = renderToStaticMarkup(
      <SectionHeader
        title="Security"
        description="Manage 2FA"
        badge={<Badge tone="success">Protected</Badge>}
      />,
    );
    expect(headerHtml).toContain("Security");
    expect(headerHtml).toContain("Protected");

    const cardHtml = renderToStaticMarkup(<Card>Inside card</Card>);
    expect(cardHtml).toContain("Inside card");

    const closedDisclosureHtml = renderToStaticMarkup(
      <Disclosure label="Repeat, timezone & privacy" summary="Weekly">
        <p>Hidden details</p>
      </Disclosure>,
    );
    expect(closedDisclosureHtml).toContain('aria-expanded="false"');
    expect(closedDisclosureHtml).toContain("min-h-11");
    expect(closedDisclosureHtml).toContain("Weekly");
    expect(closedDisclosureHtml).not.toContain("Hidden details");

    const openDisclosureHtml = renderToStaticMarkup(
      <Disclosure label="Repeat, timezone & privacy" defaultOpen={true}>
        <p>Visible details</p>
      </Disclosure>,
    );
    expect(openDisclosureHtml).toContain('aria-expanded="true"');
    expect(openDisclosureHtml).toContain("Visible details");

    expect(renderToStaticMarkup(<Toaster />)).toBe("");
    expect(renderToStaticMarkup(<Toaster position="bottom-center" offset={16} />)).toBe("");
  });
});
