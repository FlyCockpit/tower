#!/usr/bin/env node
/**
 * Comprehensive Local Real-Browser E2E Test Suite for FlyCockpit/tower.
 *
 * Self-contained, deterministic, zero-leak verification against a real local
 * Cloudflare Worker (`wrangler dev`) running in fail-closed production mode
 * (NO `TOWER_DEV_DEMO`) backed by an isolated temporary D1 SQLite database.
 *
 * Usage:
 *   pnpm test:e2e
 *   node scripts/e2e-browser.mjs
 */
import { execFileSync, spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const ROOT = resolve(import.meta.dirname, "..");
const WEB_DIR = join(ROOT, "apps", "web");
const WEB_DIST_CLIENT_DIR = join(WEB_DIR, "dist", "client");
const WRANGLER_CONFIG_PATH = join(WEB_DIR, "wrangler.jsonc");
const CORE_MIGRATIONS_DIR = join(ROOT, "packages", "db", "migrations", "core");
const CUSTOM_MIGRATIONS_DIR = join(ROOT, "custom", "migrations");

const BOOTSTRAP_SECRET = "e2e-bootstrap-secret-32chars-min";
const ENCRYPTION_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

const ADMIN_DISPLAY_NAME = "Tower Admin";
const ADMIN_EMAIL = "admin@mail.flycockpit.app";
const ADMIN_PASSWORD = "TowerE2ePass!2026";
const RECOVERY_EMAIL_VALID = "backup@external.example";
const SIGNATURE_TEXT = "Sent from Cockpit Tower E2E";

const MAIL_RECIPIENT = "teammate@example.com";
const MAIL_SUBJECT = "E2E Launch Test";
const MAIL_BODY = "Testing end-to-end mail persistence on local D1.";

const CHAT_MESSAGE_TEXT = "Hello from E2E browser test!";
const CHAT_SECONDARY_CHANNEL = "e2e-ops";

const AGENT_DISPLAY_NAME = "E2E Helper Agent";
const AGENT_HANDLE = "e2e-helper";

const MEETING_TITLE = "E2E Standup";
const GUEST_DISPLAY_NAME = "Guest Tester";

const OIDC_APP_NAME = "E2E OIDC Portal";
const OIDC_LAUNCH_URL = "https://e2e-oidc.example.com";
const OIDC_REDIRECT_URI = "https://e2e-oidc.example.com/callback";

const REQUIRED_STATIC_ASSETS = [
  "/manifest.webmanifest",
  "/sw.js",
  "/apple-touch-icon.png",
  "/icon-192.png",
  "/icon-512.png",
  "/logos/tower.webp",
  "/logos/auth.webp",
  "/logos/webcam.webp",
  "/logos/mail.webp",
  "/logos/chat.webp",
];

const LEDGER_DDL = [
  "CREATE TABLE IF NOT EXISTS _tower_migrations (",
  "  id TEXT PRIMARY KEY,",
  "  track TEXT NOT NULL CHECK (track IN ('core', 'custom')),",
  "  filename TEXT NOT NULL,",
  "  checksum TEXT NOT NULL,",
  "  applied_at INTEGER NOT NULL",
  ");",
].join("\n");

const SESSION_ID = `tower-e2e-${process.pid}`;
const PERSIST_DIR = join(tmpdir(), `tower-e2e-${process.pid}`);

function compareAscii(a, b) {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function sha256Hex(content) {
  return createHash("sha256").update(Buffer.from(content, "utf8")).digest("hex");
}

function sqlStringLiteral(value) {
  return `'${String(value).replaceAll("'", "''")}'`;
}

function sleep(ms) {
  return new Promise((resolvePromise) => {
    setTimeout(resolvePromise, ms);
  });
}

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

async function allocateFreePort() {
  return new Promise((resolvePort, rejectPort) => {
    const server = createServer();
    server.unref();
    server.on("error", rejectPort);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      if (!address || typeof address === "string") {
        server.close(() => rejectPort(new Error("Failed to allocate free TCP port")));
        return;
      }
      const { port } = address;
      server.close((err) => {
        if (err) rejectPort(err);
        else resolvePort(port);
      });
    });
  });
}

function loadMigrationFiles(dir, track) {
  if (!existsSync(dir)) return [];
  return readdirSync(dir)
    .filter((name) => name.endsWith(".sql"))
    .sort(compareAscii)
    .map((filename) => {
      const fullPath = join(dir, filename);
      const sql = readFileSync(fullPath, "utf8");
      return {
        id: `${track}:${filename}`,
        track,
        filename,
        fullPath,
        checksum: sha256Hex(sql),
      };
    });
}

function runWranglerD1(persistDir, extraArgs) {
  const args = [
    "--filter",
    "web",
    "exec",
    "wrangler",
    "d1",
    "execute",
    "TOWER_DB",
    "--local",
    "--persist-to",
    persistDir,
    "--config",
    WRANGLER_CONFIG_PATH,
    "--yes",
    ...extraArgs,
  ];
  return execFileSync("pnpm", args, {
    cwd: ROOT,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
}

function applyIsolatedMigrations(persistDir) {
  const coreMigrations = loadMigrationFiles(CORE_MIGRATIONS_DIR, "core");
  const customMigrations = loadMigrationFiles(CUSTOM_MIGRATIONS_DIR, "custom");
  const allMigrations = [...coreMigrations, ...customMigrations];

  if (coreMigrations.length === 0) {
    throw new Error(`No core migrations found in ${CORE_MIGRATIONS_DIR}`);
  }

  console.log(
    `[e2e] Applying ${allMigrations.length} D1 migration(s) to isolated store ${persistDir}...`,
  );
  runWranglerD1(persistDir, ["--command", LEDGER_DDL]);

  for (const migration of allMigrations) {
    runWranglerD1(persistDir, ["--file", migration.fullPath]);
    const appliedAt = Date.now();
    const recordSql = `INSERT INTO _tower_migrations (id, track, filename, checksum, applied_at) VALUES (${sqlStringLiteral(migration.id)}, ${sqlStringLiteral(migration.track)}, ${sqlStringLiteral(migration.filename)}, ${sqlStringLiteral(migration.checksum)}, ${appliedAt});`;
    runWranglerD1(persistDir, ["--command", recordSql]);
  }
  console.log(`[e2e] Applied ${allMigrations.length} migration(s) cleanly.`);
}

function parseJsonFromStdout(stdout) {
  const trimmed = stdout.trim();
  if (!trimmed) return null;
  try {
    return JSON.parse(trimmed);
  } catch {
    const lines = trimmed
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);
    for (let i = lines.length - 1; i >= 0; i -= 1) {
      try {
        return JSON.parse(lines[i]);
      } catch {
        // Keep scanning backwards for a JSON payload line.
      }
    }
    throw new Error(`Could not parse JSON output from agent-browser:\n${trimmed}`);
  }
}

function ab(args, options = {}) {
  const timeout = options.timeout ?? 30_000;
  try {
    const stdout = execFileSync("agent-browser", ["--session", SESSION_ID, ...args], {
      cwd: ROOT,
      encoding: "utf8",
      input: options.input,
      timeout,
      env: {
        ...process.env,
        AGENT_BROWSER_NO_VERSION_CHECK: "1",
      },
      stdio: ["pipe", "pipe", "pipe"],
    });
    return stdout.trim();
  } catch (err) {
    const stdout =
      err && typeof err === "object" && "stdout" in err && err.stdout ? String(err.stdout) : "";
    const stderr =
      err && typeof err === "object" && "stderr" in err && err.stderr ? String(err.stderr) : "";
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(
      `agent-browser ${args.join(" ")} failed:\n${msg}\nSTDOUT: ${stdout}\nSTDERR: ${stderr}`,
    );
  }
}

function abJson(args, options = {}) {
  const raw = ab(["--json", ...args], options);
  const parsed = parseJsonFromStdout(raw);
  if (parsed && typeof parsed === "object" && parsed.success === false) {
    throw new Error(
      `agent-browser ${args.join(" ")} returned error: ${parsed.error ?? JSON.stringify(parsed)}`,
    );
  }
  return parsed;
}

function abEval(expression) {
  const parsed = abJson(["eval", "--stdin"], { input: expression });
  if (parsed && typeof parsed === "object" && "data" in parsed && parsed.data) {
    return parsed.data.result;
  }
  return parsed;
}

async function waitForCondition(predicateExpr, options = {}) {
  const timeoutMs = options.timeoutMs ?? 15_000;
  const intervalMs = options.intervalMs ?? 200;
  const label = options.label ?? "condition";
  const deadline = Date.now() + timeoutMs;
  let lastError = null;

  while (Date.now() < deadline) {
    try {
      const value = abEval(predicateExpr);
      if (value) return value;
      lastError = null;
    } catch (err) {
      lastError = err;
    }
    await sleep(intervalMs);
  }

  let diagnostics = "";
  try {
    const snapshot = abEval(
      "({ url: window.location.href, title: document.title, text: (document.body?.innerText ?? '').slice(0, 600) })",
    );
    diagnostics = `\nPage state: ${JSON.stringify(snapshot)}`;
  } catch {
    diagnostics = "";
  }
  const errSuffix = lastError instanceof Error ? `\nLast eval error: ${lastError.message}` : "";
  throw new Error(`Timed out after ${timeoutMs}ms waiting for ${label}.${diagnostics}${errSuffix}`);
}

async function waitForWorkspaceReady(expectedUserName = ADMIN_DISPLAY_NAME) {
  await waitForCondition(
    `(() => {
      const p = window.location.pathname;
      if (p.startsWith("/login") || p.startsWith("/oauth-consent")) return false;
      const text = document.body?.innerText ?? "";
      if (text.includes("Loading Cockpit Tower workspace")) return false;
      return text.includes(${JSON.stringify(expectedUserName)}) && Boolean(document.querySelector('aside[aria-label="Primary navigation"]'));
    })()`,
    { timeoutMs: 20_000, label: `workspace ready for ${expectedUserName}` },
  );
}

async function waitForPath(expectedPathname, label = `path ${expectedPathname}`) {
  const normalized = expectedPathname.replace(/\/+$/, "") || "/";
  await waitForCondition(
    `(window.location.pathname.replace(/\\/+$/, "") || "/") === ${JSON.stringify(normalized)}`,
    {
      timeoutMs: 15_000,
      label,
    },
  );
}

async function waitForBodyText(needle, label = `body text "${needle}"`) {
  await waitForCondition(`(document.body?.innerText ?? "").includes(${JSON.stringify(needle)})`, {
    timeoutMs: 15_000,
    label,
  });
}

async function switchWorkspaceSection(sectionTitle) {
  const selector = `aside[aria-label="Primary navigation"] a[title="${sectionTitle}"], aside[aria-label="Primary navigation"] button[title="${sectionTitle}"]`;
  for (let attempt = 0; attempt < 3; attempt += 1) {
    ab(["click", selector]);
    await sleep(200);
    const isCurrent = abEval(
      `document.querySelector(${JSON.stringify(selector)})?.getAttribute("aria-current") === "page"`,
    );
    if (isCurrent) return;
  }
}

async function startWranglerServer(port, inspectorPort, persistDir) {
  const args = [
    "--filter",
    "web",
    "exec",
    "wrangler",
    "dev",
    "--local",
    "--ip",
    "127.0.0.1",
    "--port",
    String(port),
    "--inspector-ip",
    "127.0.0.1",
    "--inspector-port",
    String(inspectorPort),
    "--persist-to",
    persistDir,
    "--show-interactive-dev-session",
    "false",
    "--var",
    `TOWER_BOOTSTRAP_SECRET:${BOOTSTRAP_SECRET}`,
    "--var",
    `TOWER_ENCRYPTION_KEY:${ENCRYPTION_KEY}`,
  ];

  const child = spawn("pnpm", args, {
    cwd: ROOT,
    detached: true,
    stdio: ["ignore", "pipe", "pipe"],
    env: {
      ...process.env,
      CI: "1",
    },
  });

  const logLines = [];
  const appendLogs = (chunk) => {
    const text = String(chunk);
    for (const line of text.split(/\r?\n/)) {
      if (line.trim()) {
        logLines.push(line);
        if (logLines.length > 120) {
          logLines.shift();
        }
      }
    }
  };
  child.stdout?.on("data", appendLogs);
  child.stderr?.on("data", appendLogs);

  let exitedEarly = null;
  child.once("exit", (code, signal) => {
    exitedEarly = { code, signal };
  });

  const baseUrl = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 45_000;

  while (Date.now() < deadline) {
    if (exitedEarly) {
      throw new Error(
        `wrangler dev exited prematurely (code=${exitedEarly.code}, signal=${exitedEarly.signal}):\n${logLines.join("\n")}`,
      );
    }
    try {
      const res = await fetch(`${baseUrl}/api/v1/auth/status`, {
        signal: AbortSignal.timeout(1500),
      });
      if (res.status >= 200 && res.status < 500) {
        console.log(`[e2e] Local Wrangler worker ready at ${baseUrl}`);
        return { child, baseUrl, getLogs: () => logLines.join("\n") };
      }
    } catch {
      // Server still booting.
    }
    await sleep(250);
  }

  throw new Error(
    `Timed out waiting for local wrangler dev server at ${baseUrl}:\n${logLines.join("\n")}`,
  );
}

async function stopWranglerServer(child) {
  if (!child?.pid) return;
  const pid = child.pid;

  const isRunning = () => child.exitCode === null && child.signalCode === null;
  if (!isRunning()) return;

  try {
    process.kill(-pid, "SIGTERM");
  } catch {
    try {
      process.kill(pid, "SIGTERM");
    } catch {
      // Already exited.
    }
  }

  const deadline = Date.now() + 5_000;
  while (isRunning() && Date.now() < deadline) {
    await sleep(100);
  }

  if (isRunning()) {
    try {
      process.kill(-pid, "SIGKILL");
    } catch {
      try {
        process.kill(pid, "SIGKILL");
      } catch {
        // Already exited.
      }
    }
  }
}

function closeBrowserSessionSafe() {
  try {
    execFileSync("agent-browser", ["--session", SESSION_ID, "close"], {
      cwd: ROOT,
      encoding: "utf8",
      timeout: 10_000,
      env: {
        ...process.env,
        AGENT_BROWSER_NO_VERSION_CHECK: "1",
      },
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch {
    // Session may already be closed or never opened.
  }
}

function collectBrowserErrors() {
  try {
    const parsed = abJson(["errors"]);
    if (Array.isArray(parsed)) {
      return parsed.filter(Boolean).map((entry) => String(entry));
    }
    if (parsed && typeof parsed === "object") {
      const data = parsed.data;
      if (Array.isArray(data)) {
        return data
          .filter(Boolean)
          .map((entry) => (typeof entry === "string" ? entry : JSON.stringify(entry)));
      }
      if (data && typeof data === "object" && Array.isArray(data.errors)) {
        return data.errors
          .filter(Boolean)
          .map((entry) => (typeof entry === "string" ? entry : JSON.stringify(entry)));
      }
    }
    return [];
  } catch {
    const raw = ab(["errors"]);
    if (!raw || /^(no\s+(page\s+)?errors|\[\])$/i.test(raw)) {
      return [];
    }
    return raw
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0 && !/^no\s+(page\s+)?errors/i.test(line));
  }
}

async function runScenario1(baseUrl) {
  // Verify fail-closed API rejection when unauthenticated
  const unauthWorkspaceRes = await fetch(`${baseUrl}/api/v1/workspace`, {
    headers: { Accept: "application/json" },
  });
  assert(
    unauthWorkspaceRes.status === 401,
    `Expected unauthenticated GET /api/v1/workspace to return 401, got ${unauthWorkspaceRes.status}`,
  );

  // Open "/" unauthenticated -> must redirect cleanly to "/login"
  ab(["open", `${baseUrl}/`]);
  ab(["set", "viewport", "1440", "900"]);
  await waitForPath("/login", "unauthenticated redirect to /login");

  const loginUrl = ab(["get", "url"]);
  assert(loginUrl.includes("/login"), `Expected browser URL to include /login, got ${loginUrl}`);

  // Wait for Astro island hydration and /api/v1/auth/status check before clicking Operator Bootstrap tab
  await waitForCondition('Boolean(document.querySelector("astro-island:not([ssr])"))', {
    timeoutMs: 10_000,
    label: "login island hydration",
  });
  await waitForBodyText("Operator Bootstrap", "Operator Bootstrap tab after auth status check");
  ab(["find", "role", "tab", "click", "--name", "Operator Bootstrap"]);
  await waitForCondition('Boolean(document.querySelector("#bootstrap-secret"))', {
    label: "Operator Bootstrap form fields",
  });

  // Fill bootstrap form fields
  ab(["fill", "#bootstrap-secret", BOOTSTRAP_SECRET]);
  ab(["find", "label", "Admin email address", "fill", ADMIN_EMAIL]);
  ab(["find", "label", "Display name", "fill", ADMIN_DISPLAY_NAME]);
  ab(["find", "label", "Super-admin password", "fill", ADMIN_PASSWORD]);
  ab(["find", "label", "Confirm password", "fill", ADMIN_PASSWORD]);

  // Submit bootstrap form
  ab(["find", "role", "button", "click", "--name", "Bootstrap Super-Admin"]);

  // Handle either immediate redirect to "/" or completion screen with "Open Workspace" link
  const postBootstrapState = await waitForCondition(
    `(() => {
      if (window.location.pathname === "/") return "workspace";
      const links = Array.from(document.querySelectorAll("a"));
      if (links.some((a) => (a.textContent ?? "").includes("Open Workspace"))) return "completed_card";
      const alertEl = document.querySelector('[role="alert"]');
      if (alertEl?.textContent) return "error:" + alertEl.textContent.trim();
      return false;
    })()`,
    { timeoutMs: 20_000, label: "bootstrap completion" },
  );

  assert(
    !String(postBootstrapState).startsWith("error:"),
    `Bootstrap failed with alert: ${String(postBootstrapState)}`,
  );

  if (postBootstrapState === "completed_card") {
    ab(["find", "role", "link", "click", "--name", "Open Workspace"]);
  }

  await waitForWorkspaceReady(ADMIN_DISPLAY_NAME);

  // Verify authenticated workspace API via real D1 session cookie in browser context
  const initialMe = await abEval(`(async () => {
    const res = await fetch("/api/v1/workspace", { headers: { Accept: "application/json" } });
    const data = await res.json().catch(() => null);
    return { status: res.status, email: data?.user?.email ?? null, role: data?.user?.role ?? null };
  })()`);
  assert(
    initialMe?.status === 200 && initialMe?.email === ADMIN_EMAIL,
    `Expected authenticated /api/v1/workspace as ${ADMIN_EMAIL}, got ${JSON.stringify(initialMe)}`,
  );

  // Reload "/" and verify real D1 session cookie persists
  ab(["reload"]);
  await waitForWorkspaceReady(ADMIN_DISPLAY_NAME);

  const persistedMe = await abEval(`(async () => {
    const res = await fetch("/api/v1/auth/me", { headers: { Accept: "application/json" } });
    const data = await res.json().catch(() => null);
    return { status: res.status, email: data?.user?.email ?? null };
  })()`);
  assert(
    persistedMe?.status === 200 && persistedMe?.email === ADMIN_EMAIL,
    `Expected session cookie to persist after reload as ${ADMIN_EMAIL}, got ${JSON.stringify(persistedMe)}`,
  );
}

async function runScenario2() {
  // Ensure we are on Mail view
  await switchWorkspaceSection("Mail");
  await waitForCondition(
    "Boolean(document.querySelector('section[aria-label=\"Message list\"]'))",
    { label: "MailView message list" },
  );

  // Click Compose and fill outbound email
  ab(["find", "role", "button", "click", "--name", "Compose"]);
  await waitForCondition(
    'Boolean(document.querySelector(\'[role="dialog"][aria-label="Compose email"]\'))',
    { label: "Compose email dialog" },
  );

  ab(["fill", 'input[aria-label="Recipients"]', MAIL_RECIPIENT]);
  ab(["fill", 'input[aria-label="Subject"]', MAIL_SUBJECT]);
  ab(["fill", 'textarea[aria-label="Message body"]', MAIL_BODY]);
  ab(["click", '[role="dialog"][aria-label="Compose email"] button[type="submit"]']);

  // Wait for compose dialog to close after send succeeds
  await waitForCondition(
    '!document.querySelector(\'[role="dialog"][aria-label="Compose email"]\')',
    { timeoutMs: 15_000, label: "compose dialog close after send" },
  );

  // Switch to Sent folder pill and verify URL + message appear
  ab(["find", "role", "link", "click", "--name", "Sent"]);
  await waitForPath("/mail/sent", "URL updated to /mail/sent");
  await waitForCondition(
    `(document.querySelector('section[aria-label="Message list"]')?.innerText ?? "").includes(${JSON.stringify(MAIL_SUBJECT)})`,
    { timeoutMs: 15_000, label: `sent mail "${MAIL_SUBJECT}" in Sent folder` },
  );

  // Star the message and wait for star state persistence
  ab(["click", 'section[aria-label="Message list"] button[aria-label="Star message"]']);
  await waitForCondition(
    'Boolean(document.querySelector(\'section[aria-label="Message list"] button[aria-label="Remove star"]\'))',
    { timeoutMs: 15_000, label: "starred message indicator" },
  );

  // Reload page and confirm we stay on /mail/sent + persistence in D1 + lazy body fetch on click
  ab(["reload"]);
  await waitForWorkspaceReady(ADMIN_DISPLAY_NAME);
  await waitForPath("/mail/sent", "persisted /mail/sent URL after reload");
  await waitForCondition(
    `(document.querySelector('section[aria-label="Message list"]')?.innerText ?? "").includes(${JSON.stringify(MAIL_SUBJECT)})`,
    { timeoutMs: 15_000, label: `persisted mail "${MAIL_SUBJECT}" after reload` },
  );

  // Confirm starred state persisted across reload
  const starPersisted = abEval(
    'Boolean(document.querySelector(\'section[aria-label="Message list"] button[aria-label="Remove star"]\'))',
  );
  assert(starPersisted === true, "Expected message star status to persist across reload");

  // Click the message row to trigger lazy body fetch and verify body renders in reader
  ab(["find", "text", MAIL_SUBJECT, "click"]);
  await waitForCondition(
    `(() => {
      const reader = document.querySelector('section[aria-label="Message reader"]');
      if (!reader) return false;
      const text = reader.innerText ?? "";
      return text.includes(${JSON.stringify(MAIL_SUBJECT)}) && text.includes(${JSON.stringify(MAIL_BODY)});
    })()`,
    { timeoutMs: 15_000, label: "lazy-loaded mail body in message reader" },
  );
}

async function runScenario3() {
  await switchWorkspaceSection("Messages");
  await waitForCondition(
    "Boolean(document.querySelector('aside[aria-label=\"Channels and direct messages\"]'))",
    { label: "ChatView channel sidebar" },
  );

  // Create a secondary channel via authenticated page fetch to verify channel creation + switching
  const channelSetup = await abEval(`(async () => {
    const listRes = await fetch("/api/v1/chat/channels", { headers: { Accept: "application/json" } });
    const listData = await listRes.json().catch(() => ({}));
    const existing = Array.isArray(listData.channels) ? listData.channels : [];
    const hasGeneral = existing.some((ch) => ch.slug === "general" || ch.name === "general");
    if (!hasGeneral) {
      await fetch("/api/v1/chat/channels", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: "general", kind: "public", topic: "Workspace general channel" }),
      });
    }
    const hasSecondary = existing.some((ch) => ch.slug === ${JSON.stringify(CHAT_SECONDARY_CHANNEL)});
    let createdStatus = 200;
    if (!hasSecondary) {
      const res = await fetch("/api/v1/chat/channels", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: ${JSON.stringify(CHAT_SECONDARY_CHANNEL)},
          kind: "public",
          topic: "E2E operations room",
        }),
      });
      createdStatus = res.status;
    }
    return { createdStatus };
  })()`);
  assert(
    channelSetup?.createdStatus === 200 || channelSetup?.createdStatus === 201,
    `Expected channel creation to succeed, got ${JSON.stringify(channelSetup)}`,
  );

  // Reload to hydrate the newly created channel in the sidebar, then switch channels
  ab(["reload"]);
  await waitForWorkspaceReady(ADMIN_DISPLAY_NAME);
  await switchWorkspaceSection("Messages");

  await waitForCondition(
    `(() => {
      const sidebar = document.querySelector('aside[aria-label="Channels and direct messages"]');
      if (!sidebar) return false;
      const text = sidebar.innerText ?? "";
      return text.includes("general") && text.includes(${JSON.stringify(CHAT_SECONDARY_CHANNEL)});
    })()`,
    { timeoutMs: 15_000, label: "#general and secondary channel in sidebar" },
  );

  // Switch to secondary channel and back to #general (verifying /chat/:slug URL sync)
  ab(["find", "role", "link", "click", "--name", CHAT_SECONDARY_CHANNEL]);
  await waitForPath(
    `/chat/${CHAT_SECONDARY_CHANNEL}`,
    `URL updated to /chat/${CHAT_SECONDARY_CHANNEL}`,
  );
  await waitForCondition(
    `(document.querySelector('section[aria-label="Conversation"] h2')?.textContent ?? "").includes(${JSON.stringify(`#${CHAT_SECONDARY_CHANNEL}`)})`,
    { timeoutMs: 10_000, label: `switch to #${CHAT_SECONDARY_CHANNEL}` },
  );

  ab(["find", "role", "link", "click", "--name", "general"]);
  await waitForPath("/chat/general", "URL updated to /chat/general");
  await waitForCondition(
    '(document.querySelector(\'section[aria-label="Conversation"] h2\')?.textContent ?? "").includes("#general")',
    { timeoutMs: 10_000, label: "switch back to #general" },
  );

  // Post a message in #general
  ab(["fill", 'textarea[aria-label="Message input"]', CHAT_MESSAGE_TEXT]);
  ab(["click", 'section[aria-label="Conversation"] form button[type="submit"]']);
  await waitForCondition(
    `(document.querySelector('section[aria-label="Conversation"]')?.innerText ?? "").includes(${JSON.stringify(CHAT_MESSAGE_TEXT)})`,
    { timeoutMs: 15_000, label: "posted chat message in #general" },
  );

  // Add a 🚀 reaction to the message
  ab(["click", 'section[aria-label="Conversation"] article button[aria-label="Add reaction"]']);
  await waitForCondition(
    "Boolean(document.querySelector('button[aria-label=\"React with 🚀\"]'))",
    {
      timeoutMs: 10_000,
      label: "quick reaction picker",
    },
  );
  ab(["click", 'button[aria-label="React with 🚀"]']);
  await waitForCondition(
    "Boolean(document.querySelector('button[aria-label*=\"Toggle 🚀 reaction\"]'))",
    { timeoutMs: 15_000, label: "🚀 reaction chip" },
  );

  // Pin the message and verify Pinned badge + Sileo toast or header pin count
  ab(["click", 'section[aria-label="Conversation"] article button[aria-label="Pin message"]']);
  await waitForCondition(
    `(() => {
      const hasUnpinBtn = Boolean(
        document.querySelector('section[aria-label="Conversation"] article button[aria-label="Unpin message"]'),
      );
      const bodyText = document.body?.innerText ?? "";
      const hasPinnedFeedback = bodyText.includes("Pinned") || bodyText.includes("Message pinned");
      return hasUnpinBtn && hasPinnedFeedback;
    })()`,
    { timeoutMs: 15_000, label: "message pin badge and toast feedback" },
  );

  // Reload page and verify message, reaction, and pin persisted in D1
  ab(["reload"]);
  await waitForWorkspaceReady(ADMIN_DISPLAY_NAME);
  await switchWorkspaceSection("Messages");
  await waitForCondition(
    "Boolean(document.querySelector('aside[aria-label=\"Channels and direct messages\"]'))",
    { label: "ChatView sidebar after reload" },
  );
  ab(["find", "role", "link", "click", "--name", "general"]);

  await waitForCondition(
    `(() => {
      const conv = document.querySelector('section[aria-label="Conversation"]');
      if (!conv) return false;
      const text = conv.innerText ?? "";
      const hasMsg = text.includes(${JSON.stringify(CHAT_MESSAGE_TEXT)});
      const hasPin = Boolean(conv.querySelector('article button[aria-label="Unpin message"]'));
      const hasReaction = Boolean(conv.querySelector('button[aria-label*="Toggle 🚀 reaction"]'));
      return hasMsg && hasPin && hasReaction;
    })()`,
    { timeoutMs: 15_000, label: "persisted chat message, reaction, and pin after reload" },
  );
}

async function runScenario4() {
  // 1. Agents section: verify view & create a real agent identity
  await switchWorkspaceSection("Agents");
  await waitForBodyText("Agent Identities", "AgentsView heading");

  ab(["find", "role", "button", "click", "--name", "New Agent Identity"]);
  await waitForCondition(
    'Boolean(document.querySelector(\'[role="dialog"][aria-label="Create new agent identity"]\'))',
    { label: "Create Agent Identity modal" },
  );

  ab(["find", "placeholder", "Billing Assistant", "fill", AGENT_DISPLAY_NAME]);
  ab(["find", "placeholder", "billing-agent", "fill", AGENT_HANDLE]);
  ab([
    "fill",
    '[role="dialog"][aria-label="Create new agent identity"] textarea',
    "Automated E2E verification agent.",
  ]);
  ab(["click", '[role="dialog"][aria-label="Create new agent identity"] button[type="submit"]']);

  await waitForCondition(
    `(() => {
      const text = document.body?.innerText ?? "";
      return text.includes(${JSON.stringify(AGENT_DISPLAY_NAME)}) && text.includes(${JSON.stringify(`@${AGENT_HANDLE}`)});
    })()`,
    { timeoutMs: 15_000, label: "created agent identity rendered" },
  );

  // 2. Settings section: recovery email anti-lockout guard + valid save
  await switchWorkspaceSection("Settings");
  await waitForPath("/settings/security", "URL updated to /settings/security");
  await waitForBodyText("Email OTP 2FA (Recovery Address)", "Settings Security tab");
  await sleep(350);

  // Attempt setting recovery email to own mailbox -> must show anti-lockout error
  ab(["find", "label", "Verified secondary / recovery email", "fill", ADMIN_EMAIL]);
  ab(["find", "role", "button", "click", "--name", "Verify & Save"]);

  await waitForCondition(
    `(() => {
      const alerts = Array.from(document.querySelectorAll('[role="alert"]'))
        .map((el) => el.textContent ?? "")
        .join(" ")
        .toLowerCase();
      return alerts.includes("anti-lockout") || alerts.includes("cannot match") || alerts.includes("same") || alerts.includes("locked");
    })()`,
    { timeoutMs: 15_000, label: "recovery email anti-lockout rejection" },
  );

  // Save valid external recovery email
  ab(["find", "label", "Verified secondary / recovery email", "fill", RECOVERY_EMAIL_VALID]);
  ab(["find", "role", "button", "click", "--name", "Verify & Save"]);

  await waitForCondition(
    `(async () => {
      const res = await fetch("/api/v1/auth/me", { headers: { Accept: "application/json" } });
      if (!res.ok) return false;
      const data = await res.json().catch(() => null);
      return data?.user?.recoveryEmail === ${JSON.stringify(RECOVERY_EMAIL_VALID)};
    })()`,
    { timeoutMs: 15_000, label: "valid recovery email persisted in D1" },
  );

  // 2b. Verify Authenticator App (TOTP) setup modal renders client-side SVG QR code + otpauth:// link
  ab(["find", "role", "button", "click", "--name", "Set Up Authenticator"]);
  await waitForCondition(
    "(() => { const qr = document.querySelector('[data-totp-qr=\"\"] svg path'); const link = document.querySelector('a[href^=\"otpauth://totp/\"]'); return Boolean(qr && link); })()",
    { timeoutMs: 15_000, label: "client-side TOTP QR code SVG and otpauth link" },
  );
  ab(["find", "role", "button", "click", "--name", "Cancel"]);
  await sleep(150);

  // 3. Switch to Mail & Notifications tab, update signature, save, reload, and verify persistence
  ab(["find", "role", "tab", "click", "--name", "Mail & Notifications"]);
  await waitForBodyText("Email Signature", "Mail & Notifications signature section");

  ab(["find", "label", "Signature content", "fill", SIGNATURE_TEXT]);
  ab(["find", "role", "button", "click", "--name", "Save Signature"]);

  await waitForCondition(
    `(async () => {
      const res = await fetch("/api/v1/mail/settings", { headers: { Accept: "application/json" } });
      if (!res.ok) return false;
      const data = await res.json().catch(() => null);
      const sig = data?.settings?.signatureText ?? data?.settings?.signatureBody ?? data?.signatureText ?? "";
      return sig === ${JSON.stringify(SIGNATURE_TEXT)};
    })()`,
    { timeoutMs: 15_000, label: "mail signature persisted via API" },
  );

  // Reload directly on /settings/mail and verify URL + signature hydrate from D1
  await waitForPath("/settings/mail", "URL updated to /settings/mail");
  ab(["reload"]);
  await waitForWorkspaceReady(ADMIN_DISPLAY_NAME);
  await waitForPath("/settings/mail", "persisted /settings/mail URL after reload");
  await waitForBodyText("Email Signature", "Settings Mail tab hydrated directly on /settings/mail");

  await waitForCondition(
    `(() => {
      const labels = Array.from(document.querySelectorAll("label"));
      const sigLabel = labels.find((l) => (l.textContent ?? "").includes("Signature content"));
      if (!sigLabel) return false;
      const id = sigLabel.getAttribute("for");
      const textarea = id ? document.getElementById(id) : null;
      return textarea && "value" in textarea && textarea.value === ${JSON.stringify(SIGNATURE_TEXT)};
    })()`,
    { timeoutMs: 15_000, label: "mail signature hydrated from D1 after reload" },
  );
}

async function runScenario5(baseUrl) {
  // Schedule a Calendar event with an attached Tower Video meeting named "E2E Standup"
  await switchWorkspaceSection("Calendar");
  await waitForBodyText("Calendar & Scheduling", "Calendar view heading");

  ab(["find", "role", "button", "click", "--name", "Schedule Event"]);
  await waitForCondition('Boolean(document.querySelector("#schedule-event-form"))', {
    label: "Schedule Event modal form",
  });

  ab(["find", "label", "Event title", "fill", MEETING_TITLE]);
  ab(["click", 'button[type="submit"][form="schedule-event-form"]']);

  await waitForCondition('!document.querySelector("#schedule-event-form")', {
    timeoutMs: 15_000,
    label: "Schedule Event modal closed",
  });

  // Reload workspace, switch to Meetings view, and confirm the created meeting renders from D1
  ab(["reload"]);
  await waitForWorkspaceReady(ADMIN_DISPLAY_NAME);
  await switchWorkspaceSection("Meetings");
  await waitForBodyText("Video Meetings", "Meetings view heading");
  await waitForBodyText(MEETING_TITLE, `meeting card "${MEETING_TITLE}" in Meetings view`);

  const meetingInfo = await abEval(`(async () => {
    const res = await fetch("/api/v1/meetings", { headers: { Accept: "application/json" } });
    const data = await res.json().catch(() => ({}));
    const list = Array.isArray(data.meetings) ? data.meetings : [];
    const found = list.find((m) => m.title === ${JSON.stringify(MEETING_TITLE)});
    return found ? { id: found.id, title: found.title } : null;
  })()`);

  assert(
    meetingInfo && typeof meetingInfo.id === "string" && meetingInfo.id.length > 0,
    `Expected meeting "${MEETING_TITLE}" to be created in D1, got ${JSON.stringify(meetingInfo)}`,
  );

  // Open the public Guest Greenroom at /meet/<id>
  const meetUrl = `${baseUrl}/meet/${encodeURIComponent(meetingInfo.id)}`;
  ab(["open", meetUrl]);
  await waitForBodyText("Guest Greenroom", "GuestMeetingView greenroom");
  await waitForBodyText(MEETING_TITLE, `meeting title "${MEETING_TITLE}" on /meet/[id]`);

  // Enter guest display name and submit join request
  ab(["find", "label", "Display name (required)", "fill", GUEST_DISPLAY_NAME]);
  ab(["click", 'form button[type="submit"]']);

  // Verify clean transition into waiting room or live admitted view
  await waitForCondition(
    `(() => {
      const text = document.body?.innerText ?? "";
      const inWaiting = text.includes("Waiting for host to admit you") && text.includes(${JSON.stringify(GUEST_DISPLAY_NAME)});
      const inLive = text.includes("Live") && text.includes(${JSON.stringify(GUEST_DISPLAY_NAME)});
      return inWaiting || inLive;
    })()`,
    { timeoutMs: 15_000, label: "guest meeting transition to waiting room or admitted preview" },
  );
}

async function runScenario6(baseUrl) {
  // Return to authenticated workspace
  ab(["open", `${baseUrl}/`]);
  await waitForWorkspaceReady(ADMIN_DISPLAY_NAME);

  // Register an OIDC app from the authenticated browser session context
  const registered = await abEval(`(async () => {
    const res = await fetch("/api/v1/idp/apps", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: ${JSON.stringify(OIDC_APP_NAME)},
        protocol: "oidc",
        launchUrl: ${JSON.stringify(OIDC_LAUNCH_URL)},
        redirectUris: [${JSON.stringify(OIDC_REDIRECT_URI)}],
        allowedGrants: ["authorization_code"],
        allowedScopes: ["openid", "profile", "email"],
        mfaPolicy: "optional",
        assignedGroups: [],
      }),
    });
    const data = await res.json().catch(() => null);
    return { status: res.status, clientId: data?.clientId ?? data?.raw?.clientId ?? null, app: data?.app ?? null, error: data?.error ?? null };
  })()`);

  assert(
    registered?.status === 201 && typeof registered.clientId === "string",
    `Expected POST /api/v1/idp/apps to return 201 with clientId, got ${JSON.stringify(registered)}`,
  );

  // Generate real PKCE S256 code_challenge
  const codeVerifier = randomBytes(32).toString("base64url");
  const codeChallenge = createHash("sha256").update(codeVerifier).digest("base64url");

  // Navigate browser directly to /oauth/authorize (no scope param so server default scopes apply)
  const authorizeParams = new URLSearchParams({
    client_id: registered.clientId,
    redirect_uri: OIDC_REDIRECT_URI,
    response_type: "code",
    code_challenge: codeChallenge,
    code_challenge_method: "S256",
    state: "e2e-oidc-state-01",
  });
  ab(["open", `${baseUrl}/oauth/authorize?${authorizeParams.toString()}`]);

  // Verify automatic 302 redirect to /oauth-consent
  await waitForPath("/oauth-consent", "automatic 302 redirect to /oauth-consent");

  // Verify server-verified app name, redirect origin, and default scopes (openid, profile, email)
  await waitForCondition(
    `(() => {
      const text = document.body?.innerText ?? "";
      return (
        text.includes(${JSON.stringify(OIDC_APP_NAME)}) &&
        text.includes("openid") &&
        text.includes("profile") &&
        text.includes("email") &&
        text.includes(${JSON.stringify(OIDC_LAUNCH_URL)})
      );
    })()`,
    {
      timeoutMs: 15_000,
      label: `server-verified app name "${OIDC_APP_NAME}" and default scopes on /oauth-consent`,
    },
  );

  // Also verify OIDC discovery & SAML 2.0 metadata endpoints
  const [oidcRes, samlRes] = await Promise.all([
    fetch(`${baseUrl}/.well-known/openid-configuration`),
    fetch(`${baseUrl}/saml/metadata`),
  ]);
  assert(
    oidcRes.status === 200,
    `Expected /.well-known/openid-configuration 200, got ${oidcRes.status}`,
  );
  const oidcDoc = await oidcRes.json();
  assert(
    typeof oidcDoc?.authorization_endpoint === "string" &&
      typeof oidcDoc?.token_endpoint === "string",
    `Invalid OIDC discovery metadata: ${JSON.stringify(oidcDoc)}`,
  );

  assert(samlRes.status === 200, `Expected /saml/metadata 200, got ${samlRes.status}`);
  const samlXml = await samlRes.text();
  assert(
    samlXml.includes("EntityDescriptor") && samlXml.includes("IDPSSODescriptor"),
    "Expected SAML 2.0 metadata XML to contain EntityDescriptor and IDPSSODescriptor",
  );
}

async function runScenario7(baseUrl) {
  ab(["open", `${baseUrl}/`]);
  await waitForWorkspaceReady(ADMIN_DISPLAY_NAME);

  await switchWorkspaceSection("Admin");
  await waitForPath("/admin/overview", "URL updated to /admin/overview");
  await waitForBodyText("Admin, Deliverability & Compliance Console", "Admin console heading");

  // Open Compliance & DLP tab and verify URL update + reload + Back button
  ab(["find", "role", "tab", "click", "--name", "Compliance & DLP"]);
  await waitForPath("/admin/compliance", "URL updated to /admin/compliance");
  await waitForBodyText("Append-Only Audit Log (SHA-256 Hash-Chained)", "Audit log section");

  // Reload directly on /admin/compliance
  ab(["reload"]);
  await waitForWorkspaceReady(ADMIN_DISPLAY_NAME);
  await waitForPath("/admin/compliance", "persisted /admin/compliance URL after reload");
  await waitForBodyText("Append-Only Audit Log (SHA-256 Hash-Chained)", "Audit log after reload");

  // Verify browser Back returns to /admin/overview, then Forward returns to /admin/compliance
  ab(["eval", "window.history.back()"]);
  await waitForPath("/admin/overview", "history.back() returned to /admin/overview");
  ab(["eval", "window.history.forward()"]);
  await waitForPath("/admin/compliance", "history.forward() returned to /admin/compliance");
  await waitForBodyText("Append-Only Audit Log (SHA-256 Hash-Chained)", "Audit log after forward");

  // Click Verify Chain and assert valid chain status badge
  ab(["find", "role", "button", "click", "--name", "Verify Chain"]);

  await waitForCondition(
    `(() => {
      const text = document.body?.innerText ?? "";
      if (text.includes("Chain Integrity Error")) return false;
      const match = /Chain Valid \\((\\d+) verified\\)/.exec(text);
      return match ? Number(match[1]) > 0 : false;
    })()`,
    { timeoutMs: 15_000, label: "valid audit hash-chain verification badge" },
  );
}

async function runScenario8(baseUrl) {
  // 1. Verify all required PWA assets and logos return HTTP 200
  for (const assetPath of REQUIRED_STATIC_ASSETS) {
    const res = await fetch(`${baseUrl}${assetPath}`);
    assert(res.status === 200, `Expected GET ${assetPath} to return 200, got ${res.status}`);
    const bytes = new Uint8Array(await res.arrayBuffer());
    assert(bytes.byteLength > 0, `Expected GET ${assetPath} to return non-empty body`);
  }

  // 2. Responsive horizontal overflow checks on "/" and "/login" at Desktop 1440x900 & Mobile 390x844
  const checks = [
    {
      width: 1440,
      height: 900,
      path: "/",
      waitFn: () => waitForWorkspaceReady(ADMIN_DISPLAY_NAME),
    },
    {
      width: 1440,
      height: 900,
      path: "/login",
      waitFn: () => waitForBodyText("Sign in to", "/login desktop hydration"),
    },
    {
      width: 390,
      height: 844,
      path: "/",
      waitFn: () =>
        waitForCondition(
          '(!window.location.pathname.startsWith("/login")) && !(document.body?.innerText ?? "").includes("Loading Cockpit Tower workspace") && Boolean(document.querySelector(\'nav[data-bottom-nav=""]\'))',
          { timeoutMs: 20_000, label: "/ mobile workspace hydration" },
        ),
    },
    {
      width: 390,
      height: 844,
      path: "/login",
      waitFn: () => waitForBodyText("Sign in to", "/login mobile hydration"),
    },
  ];

  for (const check of checks) {
    ab(["set", "viewport", String(check.width), String(check.height)]);
    ab(["open", `${baseUrl}${check.path}`]);
    await check.waitFn();
    await sleep(150);

    const metrics = abEval(
      "({ scrollWidth: document.documentElement.scrollWidth, clientWidth: document.documentElement.clientWidth, innerWidth: window.innerWidth })",
    );
    assert(
      metrics && typeof metrics.scrollWidth === "number" && metrics.scrollWidth <= check.width,
      `Horizontal overflow on ${check.path} at ${check.width}x${check.height}: ${JSON.stringify(metrics)}`,
    );

    // 2b. Verify mobile bottom navbar hides while typing in a text input and reappears on blur
    if (check.width === 390 && check.path === "/") {
      ab(["open", `${baseUrl}/chat`]);
      await waitForCondition(
        "Boolean(document.querySelector('textarea[aria-label=\"Message input\"]')) && Boolean(document.querySelector('nav[data-bottom-nav=\"\"]'))",
        { timeoutMs: 15_000, label: "/chat mobile composer & bottom nav" },
      );

      const beforeFocus = abEval(
        '(() => { const n = document.querySelector(\'nav[data-bottom-nav=""]\'); return { h: n ? Math.round(n.getBoundingClientRect().height) : -1, hiddenAttr: n?.getAttribute("data-keyboard-hidden") }; })()',
      );
      assert(
        beforeFocus.h > 0 && beforeFocus.hiddenAttr === "false",
        `Expected mobile bottom nav visible before focusing input, got ${JSON.stringify(beforeFocus)}`,
      );

      ab(["click", 'textarea[aria-label="Message input"]']);
      await waitForCondition(
        '(() => { const n = document.querySelector(\'nav[data-bottom-nav=""]\'); return Boolean(n && n.getAttribute("data-keyboard-hidden") === "true" && Math.round(n.getBoundingClientRect().height) === 0); })()',
        { timeoutMs: 5_000, label: "mobile bottom nav hidden while typing" },
      );

      ab(["eval", "document.querySelector('textarea[aria-label=\"Message input\"]')?.blur()"]);
      await waitForCondition(
        '(() => { const n = document.querySelector(\'nav[data-bottom-nav=""]\'); return Boolean(n && n.getAttribute("data-keyboard-hidden") === "false" && Math.round(n.getBoundingClientRect().height) > 0); })()',
        { timeoutMs: 5_000, label: "mobile bottom nav restored after blur" },
      );
    }
  }

  // 3. Verify zero uncaught JS/hydration/browser errors across the entire E2E run
  const browserErrors = collectBrowserErrors();
  assert(
    browserErrors.length === 0,
    `Detected ${browserErrors.length} uncaught browser error(s):\n${browserErrors.map((e) => `  - ${e}`).join("\n")}`,
  );
}

async function runScenario9(baseUrl) {
  const E2E_TASK_TITLE = "E2E CalDAV VTODO Task";
  const E2E_CONTACT_NAME = "Ada Lovelace E2E";

  // 1. Navigate to /calendar -> switch to Tasks (CalDAV VTODO) -> create task via towerRpc -> reload & verify persistence
  ab(["open", `${baseUrl}/calendar`]);
  await waitForBodyText("Calendar & Scheduling", "Calendar view for Tasks scenario");

  ab(["find", "role", "tab", "click", "--name", "Tasks"]);
  await waitForBodyText("Tasks & Reminders", "Tasks tab heading");

  ab(["find", "label", "New task", "fill", E2E_TASK_TITLE]);
  ab(["find", "role", "button", "click", "--name", "Add Task"]);
  await waitForBodyText(E2E_TASK_TITLE, "created CalDAV VTODO task rendered");

  // Reload /calendar and confirm task persisted in D1 via towerRpc.calendar.tasks.list
  ab(["reload"]);
  await waitForBodyText("Calendar & Scheduling", "Calendar view after reload");
  ab(["find", "role", "tab", "click", "--name", "Tasks"]);
  await waitForBodyText(E2E_TASK_TITLE, "persisted CalDAV VTODO task after reload");

  // 2. Navigate to /contacts -> create a contact card via towerRpc.contacts.cards.create -> reload & verify
  ab(["open", `${baseUrl}/contacts`]);
  await waitForBodyText("Contacts & Address Books", "Contacts view heading");
  await waitForBodyText("New Card", "Personal address book loaded with New Card action");

  ab(["find", "role", "button", "click", "--name", "New Card"]);
  await waitForCondition("Boolean(document.querySelector('input[placeholder=\"Elena Vance\"]'))", {
    timeoutMs: 10_000,
    label: "New Contact Card modal inputs",
  });
  ab(["find", "label", "Full name", "fill", E2E_CONTACT_NAME]);
  ab(["find", "role", "button", "click", "--name", "Add Card"]);
  await waitForBodyText(E2E_CONTACT_NAME, "created vCard contact rendered");

  ab(["reload"]);
  await waitForBodyText(E2E_CONTACT_NAME, "persisted vCard contact after reload");

  // 3. Navigate to /meetings -> verify automatic roster (no Refresh Roster button) + global transcription opt-out
  ab(["open", `${baseUrl}/meetings`]);
  await waitForBodyText("Video Meetings", "Meetings view heading");

  const meetingsAudit = await abEval(`(async () => {
    const body = document.body?.innerText ?? "";
    const capRes = await fetch("/api/v2/meetings/capabilities", { credentials: "same-origin" });
    const cap = await capRes.json().catch(() => null);
    const oapiRes = await fetch("/api/v1/rpc/openapi.json", { credentials: "same-origin" });
    const oapi = await oapiRes.json().catch(() => null);
    return {
      hasRefreshRoster: body.includes("Refresh Roster"),
      capStatus: capRes.status,
      transcriptionGloballyEnabled: cap?.transcriptionGloballyEnabled,
      openapiVersion: oapi?.openapi,
      openapiPathCount: Object.keys(oapi?.paths ?? {}).length,
    };
  })()`);

  assert(
    meetingsAudit &&
      meetingsAudit.hasRefreshRoster === false &&
      meetingsAudit.capStatus === 200 &&
      meetingsAudit.transcriptionGloballyEnabled === false &&
      meetingsAudit.openapiVersion === "3.1.1" &&
      meetingsAudit.openapiPathCount >= 35,
    `Meetings / oRPC E2E audit failed: ${JSON.stringify(meetingsAudit)}`,
  );

  // 4. Groups & Teams Admin UI (/admin/users) -> create "Platform Team" -> verify persistence & SSO App Picker (/apps)
  const E2E_GROUP_NAME = "Platform Team";
  ab(["open", `${baseUrl}/admin/users`]);
  await waitForWorkspaceReady(ADMIN_DISPLAY_NAME);
  await waitForBodyText("Groups & Teams", "Groups & Teams card on /admin/users");
  await waitForBodyText(ADMIN_EMAIL, "Admin users list loaded before clicking New Group / Team");
  ab(["find", "role", "button", "click", "--name", "New Group / Team"]);
  await waitForBodyText("Create Group / Team", "Create Group / Team modal");
  ab(["find", "label", "Group / Team name", "fill", E2E_GROUP_NAME]);
  ab(["find", "role", "button", "click", "--name", "Create Group"]);
  await waitForBodyText(E2E_GROUP_NAME, "created Platform Team group rendered");

  ab(["reload"]);
  await waitForBodyText(E2E_GROUP_NAME, "Platform Team persisted after reload");

  ab(["open", `${baseUrl}/apps`]);
  await waitForWorkspaceReady(ADMIN_DISPLAY_NAME);
  await waitForBodyText("Register OIDC / SAML App", "Apps view with Register button");
  ab(["find", "role", "button", "click", "--name", "Register OIDC / SAML App"]);
  await waitForBodyText(
    "Restricted (selected groups, roles & users)",
    "Explicit Restricted access policy toggle in Register App modal",
  );
  await waitForBodyText(
    E2E_GROUP_NAME,
    "Platform Team appears in OIDC/SAML Group/Role/User picker",
  );

  // 5. Dedicated /admin/mailboxes tab & Settings -> Mail Mailbox Sharing panel (with searchable autocomplete)
  ab(["open", `${baseUrl}/admin/mailboxes`]);
  await waitForCondition(
    'Boolean(document.querySelector(\'[role="combobox"]\')) && (document.body?.innerText ?? "").includes("Refresh Mailboxes")',
    { timeoutMs: 15_000, label: "/admin/mailboxes dedicated tab with autocomplete combobox" },
  );

  ab(["open", `${baseUrl}/settings/mail`]);
  await waitForBodyText("Mailbox Sharing", "Mailbox Sharing & Delegates card on /settings/mail");
}

async function main() {
  if (!existsSync(WRANGLER_CONFIG_PATH)) {
    throw new Error(`Wrangler config not found at ${WRANGLER_CONFIG_PATH}`);
  }
  if (!existsSync(WEB_DIST_CLIENT_DIR)) {
    throw new Error(
      `Built web client assets not found at ${WEB_DIST_CLIENT_DIR}. Run "pnpm build" before "pnpm test:e2e".`,
    );
  }

  // Ensure clean isolated temporary persistence directory
  rmSync(PERSIST_DIR, { recursive: true, force: true });
  mkdirSync(PERSIST_DIR, { recursive: true });

  let wranglerProcess = null;
  let cleanedUp = false;

  const cleanup = async () => {
    if (cleanedUp) return;
    cleanedUp = true;
    closeBrowserSessionSafe();
    await stopWranglerServer(wranglerProcess);
    rmSync(PERSIST_DIR, { recursive: true, force: true });
  };

  const handleSignal = (signal) => {
    console.error(`\n[e2e] Received ${signal}, cleaning up...`);
    void cleanup().finally(() => {
      process.exit(130);
    });
  };
  process.once("SIGINT", () => handleSignal("SIGINT"));
  process.once("SIGTERM", () => handleSignal("SIGTERM"));

  const results = [];

  try {
    applyIsolatedMigrations(PERSIST_DIR);

    const port = await allocateFreePort();
    const inspectorPort = await allocateFreePort();
    const server = await startWranglerServer(port, inspectorPort, PERSIST_DIR);
    wranglerProcess = server.child;

    const scenarios = [
      {
        name: "Scenario 1 — Fail-Closed Production & Operator Bootstrap -> Real Cookie Auth",
        run: () => runScenario1(server.baseUrl),
      },
      {
        name: "Scenario 2 — Mail Compose, Lazy Body Load, Star & Persistence",
        run: () => runScenario2(),
      },
      {
        name: "Scenario 3 — Team Messages, Channel Creation/Switch, Reactions, Pinning & Toast",
        run: () => runScenario3(),
      },
      {
        name: "Scenario 4 — Agents & Settings Persistence + Anti-Lockout Guard",
        run: () => runScenario4(),
      },
      {
        name: "Scenario 5 — Calendar, Meetings & Guest Greenroom (/meet/[id])",
        run: () => runScenario5(server.baseUrl),
      },
      {
        name: "Scenario 6 — Browser OIDC Redirect & SAML SSO Check",
        run: () => runScenario6(server.baseUrl),
      },
      {
        name: "Scenario 7 — Admin Audit Chain Verification",
        run: () => runScenario7(server.baseUrl),
      },
      {
        name: "Scenario 8 — oRPC Tasks (VTODO), Contacts CRUD, Global Transcription Opt-Out & OpenAPI 3.1.1",
        run: () => runScenario9(server.baseUrl),
      },
      {
        name: "Scenario 9 — PWA Assets, Logos & Responsive Overflow + Zero Browser Errors",
        run: () => runScenario8(server.baseUrl),
      },
    ];

    for (const scenario of scenarios) {
      const startedAt = Date.now();
      console.log(`\n[e2e] Running: ${scenario.name}`);
      try {
        await scenario.run();
        const elapsedMs = Date.now() - startedAt;
        results.push({ name: scenario.name, passed: true, elapsedMs, error: null });
        console.log(`[PASS] ${scenario.name} (${elapsedMs}ms)`);
      } catch (err) {
        const elapsedMs = Date.now() - startedAt;
        const message = err instanceof Error ? err.message : String(err);
        results.push({ name: scenario.name, passed: false, elapsedMs, error: message });
        console.error(`[FAIL] ${scenario.name} (${elapsedMs}ms)\n${message}`);
        // If Scenario 1 (bootstrap & auth) fails, subsequent authenticated scenarios cannot proceed meaningfully.
        if (results.length === 1) {
          for (const skipped of scenarios.slice(1)) {
            results.push({
              name: skipped.name,
              passed: false,
              elapsedMs: 0,
              error: "Skipped because Scenario 1 (bootstrap & session auth) failed.",
            });
          }
          break;
        }
      }
    }
  } finally {
    await cleanup();
  }

  console.log("\n==================== Tower Browser E2E Summary ====================");
  for (const item of results) {
    const tag = item.passed ? "[PASS]" : "[FAIL]";
    console.log(`${tag} ${item.name} (${item.elapsedMs}ms)`);
    if (!item.passed && item.error) {
      console.log(`       Reason: ${item.error.split("\n")[0]}`);
    }
  }
  const passCount = results.filter((r) => r.passed).length;
  console.log(`===================================================================`);
  console.log(`[e2e] Result: ${passCount}/${results.length} scenarios passed.`);

  if (results.length !== 9 || passCount !== 9) {
    process.exit(1);
  }
}

try {
  await main();
} catch (error) {
  console.error(`[e2e] FATAL: ${error instanceof Error ? error.message : String(error)}`);
  process.exit(1);
}
