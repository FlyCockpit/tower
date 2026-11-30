/**
 * Client-owned non-secret instance configuration overlay.
 *
 * Upstream FlyCockpit/tower commits this file once and never modifies it,
 * so `git merge upstream/main` remains conflict-free when you customize
 * your organization's deployment defaults.
 */
export interface TowerInstanceConfig {
  /** Default display name shown before Admin Branding overrides it. */
  appName: string;
  /** Primary canonical hostname for this deployment (e.g. "tower.example.com"). */
  primaryDomain: string;
  /** Optional IMAP gateway hostname (leave undefined unless running optional IMAP sidecar). */
  imapGatewayHost?: string;
  /** Optional SMTP submission gateway hostname (leave undefined unless running optional SMTP sidecar). */
  smtpGatewayHost?: string;
  /** Optional custom navigation links appended to the Apps launcher. */
  customApps: Array<{
    id: string;
    name: string;
    url: string;
    description: string;
  }>;
}

export const instanceConfig: TowerInstanceConfig = {
  appName: "Cockpit Tower",
  primaryDomain: "tower.local",
  customApps: [],
};
