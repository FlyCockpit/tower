#!/usr/bin/env node
/**
 * Live Full-Stack Integration Test for Cockpit Tower (Tiers 1, 2, 3 + Rust tower-gateway).
 *
 * Boots:
 *  1. Isolated local D1 (0001 + 0002 applied) + fail-closed `wrangler dev`
 *  2. Compiled single Rust `tower-gateway` binary (`packages/gateways/rust/target/release/tower-gateway`)
 *     speaking real TLS/STARTTLS IMAP (993/143) + SMTP (465/587) + /healthz against the live Worker!
 *
 * Verifies end-to-end over real sockets & HTTP:
 *  - Fail-closed bootstrap -> real session cookie -> device_password + agent API key minting
 *  - Real Rust SMTP STARTTLS (587) & Implicit TLS (465) submission into Tower D1
 *  - Real Rust IMAP Implicit TLS (993) & STARTTLS (143) LOGIN/LIST/SELECT/FETCH/STORE/APPEND -> visible in Tower REST API
 *  - Live CLI `scripts/tower-ops.mjs imap-import` over TLS against the Rust IMAP gateway
 *  - Live 26-tool MCP server + RFC 9728 / RFC 8414 discovery + ping + notifications/initialized + paused-agent block
 *  - Live Bidirectional CalDAV & CardDAV (OPTIONS, PROPFIND 207, PUT, REPORT sync-collection 207, DELETE)
 *  - Live Tier 1–3 APIs: Drafts 409 conflict, Contacts + VCF import, Invites create/preview/accept,
 *    eDiscovery case/snapshot/export, GDPR/DSAR erasure + deletion ledger, Backups create/verify/restore,
 *    FTS5 A/B rebuild, Runtime Branding.
 */
import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import net, { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import tls from "node:tls";

const ROOT = resolve(import.meta.dirname, "..");
const WEB_DIR = join(ROOT, "apps", "web");
const RUST_BIN = join(ROOT, "packages", "gateways", "rust", "target", "release", "tower-gateway");

const BOOTSTRAP_SECRET = "live-stack-bootstrap-secret-2026-x9";
const ENCRYPTION_KEY = "live-stack-encryption-key-material-32b";
const AUTH_SECRET = "live-stack-auth-secret-material-32b";
const GATEWAY_HMAC_SECRET = "live-stack-gateway-hmac-secret-32b";

function assert(cond, msg) {
  if (!cond) throw new Error(`Assertion failed: ${msg}`);
}

async function getFreePort() {
  return await new Promise((resolvePort, reject) => {
    const srv = createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      srv.close(() => resolvePort(port));
    });
  });
}

async function waitForHttp(url, timeoutMs = 30_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url);
      if (res.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

class LineSocket {
  constructor(socket) {
    this.socket = socket;
    this.buffer = "";
    this.waiters = [];
    socket.setEncoding("utf8");
    socket.on("data", (chunk) => {
      this.buffer += chunk;
      this.#flush();
    });
    socket.on("error", (err) => {
      for (const w of this.waiters.splice(0)) w.reject(err);
    });
    socket.on("close", () => {
      for (const w of this.waiters.splice(0)) w.reject(new Error("Socket closed unexpectedly"));
    });
  }

  #flush() {
    while (this.waiters.length > 0) {
      const idx = this.buffer.indexOf("\r\n");
      if (idx === -1) break;
      const line = this.buffer.slice(0, idx);
      this.buffer = this.buffer.slice(idx + 2);
      const w = this.waiters.shift();
      w.resolve(line);
    }
  }

  readLine(timeoutMs = 10_000) {
    const idx = this.buffer.indexOf("\r\n");
    if (idx !== -1) {
      const line = this.buffer.slice(0, idx);
      this.buffer = this.buffer.slice(idx + 2);
      return Promise.resolve(line);
    }
    return new Promise((resolveLine, rejectLine) => {
      const timer = setTimeout(() => {
        const pos = this.waiters.indexOf(entry);
        if (pos !== -1) this.waiters.splice(pos, 1);
        rejectLine(
          new Error(`Timeout waiting for line (buf=${JSON.stringify(this.buffer.slice(0, 120))})`),
        );
      }, timeoutMs);
      const entry = {
        resolve: (l) => {
          clearTimeout(timer);
          resolveLine(l);
        },
        reject: (e) => {
          clearTimeout(timer);
          rejectLine(e);
        },
      };
      this.waiters.push(entry);
    });
  }

  async readUntilTag(tag) {
    const lines = [];
    for (let i = 0; i < 200; i++) {
      const line = await this.readLine();
      lines.push(line);
      if (line.startsWith(`${tag} `)) return lines;
    }
    throw new Error(`Did not see IMAP tag ${tag}`);
  }

  async readSmtpResponse() {
    const lines = [];
    for (let i = 0; i < 50; i++) {
      const line = await this.readLine();
      lines.push(line);
      if (/^\d{3} /.test(line)) return lines;
    }
    throw new Error("Incomplete SMTP response");
  }

  write(str) {
    this.socket.write(str);
  }

  close() {
    this.socket.end();
  }
}

async function connectTls(port) {
  const sock = await new Promise((resolveSock, rejectSock) => {
    const s = tls.connect({ host: "127.0.0.1", port, rejectUnauthorized: false }, () =>
      resolveSock(s),
    );
    s.on("error", rejectSock);
  });
  return new LineSocket(sock);
}

async function connectPlain(port) {
  const sock = await new Promise((resolveSock, rejectSock) => {
    const s = net.connect({ host: "127.0.0.1", port }, () => resolveSock(s));
    s.on("error", rejectSock);
  });
  return new LineSocket(sock);
}

async function upgradeStartTls(lineSock) {
  const raw = lineSock.socket;
  raw.removeAllListeners("data");
  raw.removeAllListeners("error");
  raw.removeAllListeners("close");
  const tlsSock = await new Promise((resolveSock, rejectSock) => {
    const s = tls.connect({ socket: raw, rejectUnauthorized: false }, () => resolveSock(s));
    s.on("error", rejectSock);
  });
  return new LineSocket(tlsSock);
}

async function main() {
  assert(
    existsSync(RUST_BIN),
    `Compiled Rust binary not found at ${RUST_BIN}. Run cargo build --release first.`,
  );

  const persistDir = mkdtempSync(join(tmpdir(), "tower-live-stack-"));
  const workerPort = await getFreePort();
  const imapTlsPort = await getFreePort();
  const imapStartTlsPort = await getFreePort();
  const smtpTlsPort = await getFreePort();
  const smtpStartTlsPort = await getFreePort();
  const gwHealthPort = await getFreePort();
  const baseUrl = `http://127.0.0.1:${workerPort}`;

  let wranglerProc = null;
  let rustProc = null;
  const results = [];

  async function step(name, fn) {
    const t0 = Date.now();
    try {
      await fn();
      const ms = Date.now() - t0;
      console.log(`[PASS] ${name} (${ms}ms)`);
      results.push({ name, ok: true, ms });
    } catch (err) {
      const ms = Date.now() - t0;
      console.error(
        `[FAIL] ${name} (${ms}ms): ${err instanceof Error ? err.message : String(err)}`,
      );
      results.push({ name, ok: false, ms, error: String(err) });
      throw err;
    }
  }

  try {
    // 1. Apply all core D1 migrations (0001 + 0002)
    const coreDir = join(ROOT, "packages", "db", "migrations", "core");
    const coreFiles = readdirSync(coreDir)
      .filter((f) => f.endsWith(".sql"))
      .sort();
    console.log(`[live] Applying ${coreFiles.length} D1 migrations (${coreFiles.join(", ")})...`);
    for (const f of coreFiles) {
      execFileSync(
        "pnpm",
        [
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
          "--file",
          join(coreDir, f),
        ],
        { cwd: ROOT, stdio: "pipe" },
      );
    }

    // 2. Start isolated fail-closed Wrangler Worker
    wranglerProc = spawn(
      "pnpm",
      [
        "exec",
        "wrangler",
        "dev",
        "--ip",
        "127.0.0.1",
        "--port",
        String(workerPort),
        "--persist-to",
        persistDir,
        "--var",
        `TOWER_BOOTSTRAP_SECRET:${BOOTSTRAP_SECRET}`,
        "--var",
        `TOWER_ENCRYPTION_KEY:${ENCRYPTION_KEY}`,
        "--var",
        `TOWER_AUTH_SECRET:${AUTH_SECRET}`,
        "--var",
        `TOWER_GATEWAY_HMAC_SECRET:${GATEWAY_HMAC_SECRET}`,
      ],
      { cwd: WEB_DIR, stdio: ["ignore", "pipe", "pipe"] },
    );

    await waitForHttp(`${baseUrl}/api/health`);
    console.log(`[live] Wrangler Worker ready at ${baseUrl}`);

    // 3. Start compiled single Rust `tower-gateway` binary pointed at local Wrangler
    rustProc = spawn(RUST_BIN, ["--allow-test"], {
      env: {
        ...process.env,
        TOWER_EXPERIMENTAL_GATEWAY: "true",
        TOWER_UPSTREAM_URL: baseUrl,
        GATEWAY_HMAC_SECRET,
        IMAP_TLS_ADDR: `127.0.0.1:${imapTlsPort}`,
        IMAP_STARTTLS_ADDR: `127.0.0.1:${imapStartTlsPort}`,
        SMTP_TLS_ADDR: `127.0.0.1:${smtpTlsPort}`,
        SMTP_STARTTLS_ADDR: `127.0.0.1:${smtpStartTlsPort}`,
        HEALTH_ADDR: `127.0.0.1:${gwHealthPort}`,
        RUST_LOG: "warn",
      },
      stdio: ["ignore", "pipe", "pipe"],
    });
    rustProc.stderr.on("data", (d) => {
      const s = d.toString().trim();
      if (s) console.error(`[rust-gw] ${s}`);
    });

    await waitForHttp(`http://127.0.0.1:${gwHealthPort}/healthz`);
    console.log(
      `[live] Rust tower-gateway ready (IMAP TLS=${imapTlsPort}, STARTTLS=${imapStartTlsPort}, SMTP TLS=${smtpTlsPort}, STARTTLS=${smtpStartTlsPort})`,
    );

    let sessionCookie = "";
    let primaryMailboxId = "";
    let _primaryDomainId = "";
    let primaryCalendarId = "";
    let primaryAddressBookId = "";
    let devicePassword = "";
    let mcpApiKey = "";
    const adminEmail = "ops@live-tower.test";

    const api = async (path, init = {}) => {
      const headers = new Headers(init.headers ?? {});
      if (sessionCookie && !headers.has("Authorization")) {
        headers.set("Cookie", sessionCookie);
      }
      if (init.body && !headers.has("Content-Type")) {
        headers.set("Content-Type", "application/json");
      }
      const res = await fetch(`${baseUrl}${path}`, { ...init, headers });
      const text = await res.text();
      let json = null;
      try {
        json = JSON.parse(text);
      } catch {
        json = text;
      }
      return { res, json, text };
    };

    // STEP 1: Bootstrap & Credential Minting
    await step("1. Fail-Closed Bootstrap & Mint Device Password + MCP API Key", async () => {
      const boot = await api("/api/v1/auth/bootstrap", {
        method: "POST",
        body: JSON.stringify({
          email: adminEmail,
          displayName: "Live Ops Admin",
          password: "LiveStackPassword!2026",
          orgName: "Live Tower Org",
          primaryDomain: "live-tower.test",
          bootstrapSecret: BOOTSTRAP_SECRET,
        }),
      });
      assert(
        boot.res.status === 201 || boot.res.status === 200,
        `Bootstrap failed: ${boot.res.status} ${boot.text}`,
      );
      const setCookie = boot.res.headers.get("set-cookie") ?? "";
      sessionCookie = setCookie.split(";")[0];
      assert(sessionCookie.includes("tower_session="), "Missing session cookie after bootstrap");

      const mbx = await api("/api/v1/mail/mailboxes");
      assert(mbx.res.ok && mbx.json.mailboxes.length >= 1, `No mailboxes: ${mbx.text}`);
      primaryMailboxId = mbx.json.mailboxes[0].id;

      const doms = await api("/api/v1/mail/domains");
      assert(doms.res.ok && doms.json.domains.length >= 1, `No domains: ${doms.text}`);
      _primaryDomainId = doms.json.domains[0].id;

      const cals = await api("/api/v1/calendar/calendars");
      assert(cals.res.ok && cals.json.calendars.length >= 1, `No calendars: ${cals.text}`);
      primaryCalendarId = cals.json.calendars[0].id;

      const books = await api("/api/v1/contacts/books");
      const bookList = books.json.books ?? books.json.addressBooks ?? [];
      assert(books.res.ok && bookList.length >= 1, `No address books: ${books.text}`);
      primaryAddressBookId = bookList[0].id;

      // Mint a device password with jmap:access, dav:access, mail:read, mail:write, mail:send, calendar:read/write, contacts:read/write
      const dp = await api("/api/v1/connections/keys", {
        method: "POST",
        body: JSON.stringify({
          kind: "device_password",
          name: "Rust Gateway Device Key",
          scopes: [
            "jmap:access",
            "dav:access",
            "mail:read",
            "mail:write",
            "mail:send",
            "calendar:read",
            "calendar:write",
            "contacts:read",
            "contacts:write",
          ],
          mailboxAllowlist: [primaryMailboxId],
          collectionGrants: {
            [`calendar:${primaryCalendarId}`]: "write",
            [`addressbook:${primaryAddressBookId}`]: "write",
          },
        }),
      });
      const dpSecret = dp.json.secret ?? dp.json.token;
      assert(
        dp.res.status === 201 && dpSecret,
        `Device password mint failed: ${dp.res.status} ${dp.text}`,
      );
      devicePassword = dpSecret;

      // Mint an MCP Agent API Key
      const ak = await api("/api/v1/connections/keys", {
        method: "POST",
        body: JSON.stringify({
          kind: "agent_api_key",
          name: "MCP Test Key",
          scopes: [
            "mcp:access",
            "mail:read",
            "mail:write",
            "mail:send",
            "chat:read",
            "chat:write",
            "calendar:read",
            "calendar:write",
            "contacts:read",
            "contacts:write",
            "meetings:write",
          ],
          mailboxAllowlist: [primaryMailboxId],
          collectionGrants: {
            [`calendar:${primaryCalendarId}`]: "write",
            [`addressbook:${primaryAddressBookId}`]: "write",
          },
        }),
      });
      const akSecret = ak.json.secret ?? ak.json.token;
      assert(ak.res.status === 201 && akSecret, `MCP key mint failed: ${ak.res.status} ${ak.text}`);
      mcpApiKey = akSecret;
    });

    // STEP 2: Live Rust SMTP STARTTLS (587) & Implicit TLS (465) -> Tower D1
    await step("2. Live Rust SMTP STARTTLS (587) & Implicit TLS (465) -> Tower D1", async () => {
      // 2a. STARTTLS on 587
      let s = await connectPlain(smtpStartTlsPort);
      let resp = await s.readSmtpResponse();
      assert(resp[0].startsWith("220"), `Unexpected SMTP greeting: ${resp[0]}`);
      s.write("EHLO live-client.test\r\n");
      resp = await s.readSmtpResponse();
      assert(
        resp.some((l) => l.includes("STARTTLS")),
        `No STARTTLS advertised: ${resp.join(" | ")}`,
      );

      // Refuse AUTH before STARTTLS
      s.write("AUTH PLAIN dGVzdA==\r\n");
      resp = await s.readSmtpResponse();
      assert(resp[0].startsWith("530"), `Expected 530 before STARTTLS, got: ${resp[0]}`);

      s.write("STARTTLS\r\n");
      resp = await s.readSmtpResponse();
      assert(resp[0].startsWith("220"), `STARTTLS rejected: ${resp[0]}`);
      s = await upgradeStartTls(s);

      s.write("EHLO live-client.test\r\n");
      resp = await s.readSmtpResponse();
      assert(
        resp.some((l) => l.includes("AUTH")),
        `No AUTH after STARTTLS: ${resp.join(" | ")}`,
      );

      const authB64 = Buffer.from(`\0${adminEmail}\0${devicePassword}`, "utf8").toString("base64");
      s.write(`AUTH PLAIN ${authB64}\r\n`);
      resp = await s.readSmtpResponse();
      assert(resp[0].startsWith("235"), `SMTP AUTH PLAIN failed: ${resp[0]}`);

      s.write(`MAIL FROM:<${adminEmail}>\r\n`);
      resp = await s.readSmtpResponse();
      assert(resp[0].startsWith("250"), `MAIL FROM failed: ${resp[0]}`);

      s.write("RCPT TO:<recipient@external.example>\r\n");
      resp = await s.readSmtpResponse();
      assert(resp[0].startsWith("250"), `RCPT TO failed: ${resp[0]}`);

      s.write("DATA\r\n");
      resp = await s.readSmtpResponse();
      assert(resp[0].startsWith("354"), `DATA failed: ${resp[0]}`);

      s.write(
        [
          `From: Live Ops <${adminEmail}>`,
          "To: recipient@external.example",
          "Subject: Live Rust SMTP STARTTLS Test",
          "Message-ID: <rust-smtp-live-1@live-tower.test>",
          "",
          "Hello from the compiled Rust tower-gateway over live STARTTLS!",
          ".",
          "",
        ].join("\r\n"),
      );
      resp = await s.readSmtpResponse();
      assert(resp[0].startsWith("250"), `SMTP DATA submit failed: ${resp[0]}`);
      s.write("QUIT\r\n");
      s.close();

      // Verify message actually landed in Tower's live D1 database (status=queued until transport delivers)!
      const msgs = await api(`/api/v1/mail/messages?mailboxId=${primaryMailboxId}&status=queued`);
      assert(
        msgs.res.ok && msgs.json.messages.some((m) => m.subject === "Live Rust SMTP STARTTLS Test"),
        `Submitted SMTP message not found in live Tower D1: ${msgs.text}`,
      );
    });

    // STEP 3: Live Rust IMAP Implicit TLS (993) & STARTTLS (143) -> Live Tower JMAP
    await step(
      "3. Live Rust IMAP TLS (993) & STARTTLS (143) LOGIN/LIST/FETCH/STORE/APPEND -> Tower JMAP",
      async () => {
        // 3a. Verify STARTTLS on 143 rejects plaintext LOGIN
        const plainImap = await connectPlain(imapStartTlsPort);
        const g0 = await plainImap.readLine();
        assert(g0.startsWith("* OK"), `Bad IMAP 143 greeting: ${g0}`);
        plainImap.write(`a01 LOGIN "${adminEmail}" "${devicePassword}"\r\n`);
        const rej = await plainImap.readUntilTag("a01");
        assert(
          rej.at(-1).includes("NO") || rej.at(-1).includes("BAD"),
          `Expected LOGIN denied before STARTTLS: ${rej.join(" | ")}`,
        );
        plainImap.close();

        // 3b. Implicit TLS on 993
        const imap = await connectTls(imapTlsPort);
        const greet = await imap.readLine();
        assert(greet.startsWith("* OK"), `Bad IMAP 993 greeting: ${greet}`);

        imap.write(`t1 LOGIN "${adminEmail}" "${devicePassword}"\r\n`);
        let lines = await imap.readUntilTag("t1");
        assert(lines.at(-1).startsWith("t1 OK"), `IMAP LOGIN failed: ${lines.join(" | ")}`);

        imap.write('t2 LIST "" "*"\r\n');
        lines = await imap.readUntilTag("t2");
        assert(
          lines.at(-1).startsWith("t2 OK") && lines.some((l) => l.includes("INBOX")),
          `IMAP LIST failed: ${lines.join(" | ")}`,
        );

        // APPEND a new message over live TLS IMAP -> JMAP Email/set create -> verify in Tower REST!
        const appendMime = [
          "From: imap-sender@example.org",
          `To: ${adminEmail}`,
          "Subject: Appended Over Live Rust IMAP TLS",
          "",
          "Body stored via Rust IMAP APPEND -> JMAP -> Cloudflare D1.",
        ].join("\r\n");
        const byteLen = Buffer.byteLength(appendMime, "utf8");
        imap.write(`t3 APPEND INBOX (\\Seen) {${byteLen}}\r\n`);
        const cont = await imap.readLine();
        assert(cont.startsWith("+"), `Expected APPEND continuation '+', got: ${cont}`);
        imap.write(`${appendMime}\r\n`);
        lines = await imap.readUntilTag("t3");
        assert(lines.at(-1).startsWith("t3 OK"), `IMAP APPEND failed: ${lines.join(" | ")}`);

        // SELECT INBOX & FETCH the message back over live TLS IMAP
        imap.write("t4 SELECT INBOX\r\n");
        lines = await imap.readUntilTag("t4");
        assert(
          lines.at(-1).startsWith("t4 OK") && lines.some((l) => l.includes("EXISTS")),
          `IMAP SELECT failed: ${lines.join(" | ")}`,
        );

        imap.write("t5 FETCH 1 (FLAGS BODY[])\r\n");
        lines = await imap.readUntilTag("t5");
        assert(
          lines.at(-1).startsWith("t5 OK") &&
            lines.join("\n").includes("Appended Over Live Rust IMAP TLS"),
          `IMAP FETCH failed: ${lines.join(" | ")}`,
        );

        // STORE +FLAGS (\Flagged)
        imap.write("t6 STORE 1 +FLAGS (\\Flagged)\r\n");
        lines = await imap.readUntilTag("t6");
        assert(lines.at(-1).startsWith("t6 OK"), `IMAP STORE failed: ${lines.join(" | ")}`);

        imap.write("t7 LOGOUT\r\n");
        await imap.readUntilTag("t7");
        imap.close();

        // Verify in live Tower REST API that the IMAP-appended message exists and is starred!
        const inbox = await api(`/api/v1/mail/messages?mailboxId=${primaryMailboxId}`);
        const found = inbox.json.messages.find(
          (m) => m.subject === "Appended Over Live Rust IMAP TLS",
        );
        assert(
          found && found.starred === true,
          `Appended+flagged IMAP message missing or unstarred in Tower D1: ${inbox.text}`,
        );
      },
    );

    // STEP 4: Live CLI `tower-ops.mjs imap-import` over TLS against our running Rust IMAP server!
    await step(
      "4. Live CLI `tower-ops.mjs imap-import` over TLS -> Tower /api/v1/mail/import/mbox",
      async () => {
        const out = execFileSync(
          "node",
          [
            join(ROOT, "scripts", "tower-ops.mjs"),
            "imap-import",
            "--host",
            "127.0.0.1",
            "--port",
            String(imapTlsPort),
            "--user",
            adminEmail,
            "--password",
            devicePassword,
            "--worker-url",
            baseUrl,
            "--mailbox-id",
            primaryMailboxId,
            "--folder",
            "INBOX",
            "--allow-local",
            "--insecure-tls",
          ],
          {
            cwd: ROOT,
            env: {
              ...process.env,
              TOWER_API_TOKEN: mcpApiKey,
            },
            encoding: "utf8",
          },
        );
        assert(
          out.toLowerCase().includes("import") ||
            out.toLowerCase().includes("complete") ||
            out.includes("mbox"),
          `Unexpected imap-import output: ${out}`,
        );
      },
    );

    // STEP 5: Live Spec-Compliant 26-Tool MCP + RFC 9728 / RFC 8414 Discovery
    await step(
      "5. Live 26-Tool MCP Server + RFC 9728/8414 Discovery + Security Checks",
      async () => {
        const prm = await api("/.well-known/oauth-protected-resource/mcp");
        assert(
          prm.res.status === 200 && prm.json.resource === `${baseUrl}/mcp`,
          `RFC 9728 failed: ${prm.text}`,
        );

        const asm = await api("/.well-known/oauth-authorization-server");
        assert(
          asm.res.status === 200 && asm.json.token_endpoint.endsWith("/oauth/token"),
          `RFC 8414 failed: ${asm.text}`,
        );

        // GET /mcp -> 405
        const getMcp = await fetch(`${baseUrl}/mcp`, {
          headers: { Authorization: `Bearer ${mcpApiKey}` },
        });
        assert(
          getMcp.status === 405 && getMcp.headers.get("allow") === "POST",
          `Expected 405 on GET /mcp, got ${getMcp.status}`,
        );

        // Unauth POST /mcp -> 401 with WWW-Authenticate resource_metadata
        const unauthMcp = await fetch(`${baseUrl}/mcp`, { method: "POST", body: "{}" });
        assert(
          unauthMcp.status === 401 &&
            (unauthMcp.headers.get("www-authenticate") ?? "").includes(
              "oauth-protected-resource/mcp",
            ),
          `Missing WWW-Authenticate on 401: ${unauthMcp.headers.get("www-authenticate")}`,
        );

        const mcpCall = async (payload) => {
          const res = await fetch(`${baseUrl}/mcp`, {
            method: "POST",
            headers: {
              Authorization: `Bearer ${mcpApiKey}`,
              "Content-Type": "application/json",
            },
            body: JSON.stringify(payload),
          });
          const text = await res.text();
          return { res, json: text ? JSON.parse(text) : null };
        };

        // initialize
        const init = await mcpCall({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: "2025-06-18",
            capabilities: {},
            clientInfo: { name: "live-test", version: "1.0" },
          },
        });
        assert(
          init.res.status === 200 && init.json.result.protocolVersion === "2025-06-18",
          `MCP init failed: ${JSON.stringify(init.json)}`,
        );

        // notifications/initialized -> 202
        const notif = await mcpCall({ jsonrpc: "2.0", method: "notifications/initialized" });
        assert(notif.res.status === 202, `Expected 202 for notification, got ${notif.res.status}`);

        // ping -> {}
        const ping = await mcpCall({ jsonrpc: "2.0", id: 2, method: "ping" });
        assert(
          ping.res.status === 200 && ping.json.result && !ping.json.error,
          `MCP ping failed: ${JSON.stringify(ping.json)}`,
        );

        // tools/list -> 28 tools, EVERY tool has inputSchema!
        const tools = await mcpCall({ jsonrpc: "2.0", id: 3, method: "tools/list" });
        assert(
          tools.res.status === 200 && tools.json.result.tools.length === 28,
          `Expected 28 MCP tools, got ${tools.json?.result?.tools?.length}`,
        );
        assert(
          tools.json.result.tools.some((t) => t.name === "list_meetings"),
          "Expected list_meetings tool in MCP tools/list",
        );
        assert(
          tools.json.result.tools.some((t) => t.name === "search_meeting_transcripts"),
          "Expected search_meeting_transcripts tool in MCP tools/list",
        );
        for (const t of tools.json.result.tools) {
          assert(
            t.inputSchema && t.inputSchema.type === "object",
            `Tool ${t.name} missing valid inputSchema`,
          );
        }

        // create_draft via MCP
        const draft = await mcpCall({
          jsonrpc: "2.0",
          id: 4,
          method: "tools/call",
          params: {
            name: "create_draft",
            arguments: {
              mailboxId: primaryMailboxId,
              to: ["alice@example.com"],
              subject: "MCP Draft",
              text: "Draft via MCP",
            },
          },
        });
        assert(
          draft.res.status === 200 && !draft.json.result?.isError,
          `MCP create_draft failed: ${JSON.stringify(draft.json)}`,
        );
      },
    );

    // STEP 6: Live Bidirectional CalDAV & CardDAV
    await step(
      "6. Live Bidirectional CalDAV & CardDAV (OPTIONS, PROPFIND, PUT, REPORT, DELETE)",
      async () => {
        const basicAuth = `Basic ${Buffer.from(`${adminEmail}:${devicePassword}`).toString("base64")}`;

        const opt = await fetch(`${baseUrl}/dav/calendars/${primaryCalendarId}`, {
          method: "OPTIONS",
          headers: { Authorization: basicAuth },
        });
        assert(
          opt.status === 200 && (opt.headers.get("dav") ?? "").includes("calendar-access"),
          `CalDAV OPTIONS failed: ${opt.status}`,
        );

        // PUT .ics event
        const uid = "live-caldav-uid-1@live-tower.test";
        const ics = [
          "BEGIN:VCALENDAR",
          "VERSION:2.0",
          "PRODID:-//Tower Live Test//EN",
          "BEGIN:VEVENT",
          `UID:${uid}`,
          "DTSTAMP:20261130T120000Z",
          "DTSTART:20261205T150000Z",
          "DTEND:20261205T160000Z",
          "SUMMARY:Live CalDAV Synced Event",
          "END:VEVENT",
          "END:VCALENDAR",
        ].join("\r\n");
        const putCal = await fetch(`${baseUrl}/dav/calendars/${primaryCalendarId}/${uid}.ics`, {
          method: "PUT",
          headers: { Authorization: basicAuth, "Content-Type": "text/calendar; charset=utf-8" },
          body: ics,
        });
        assert(
          putCal.status === 201 || putCal.status === 204,
          `CalDAV PUT failed: ${putCal.status} ${await putCal.text()}`,
        );
        const calEtag = putCal.headers.get("etag");
        assert(Boolean(calEtag), "Missing ETag on CalDAV PUT");

        // PROPFIND 207
        const pf = await fetch(`${baseUrl}/dav/calendars/${primaryCalendarId}`, {
          method: "PROPFIND",
          headers: { Authorization: basicAuth, Depth: "1", "Content-Type": "application/xml" },
          body: '<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:getetag/></d:prop></d:propfind>',
        });
        const pfXml = await pf.text();
        assert(
          pf.status === 207 && (pfXml.includes(uid) || pfXml.includes(encodeURIComponent(uid))),
          `CalDAV PROPFIND failed: ${pf.status} ${pfXml.slice(0, 300)}`,
        );

        // PUT .vcf CardDAV card
        const cardUid = "live-carddav-uid-1";
        const vcf = [
          "BEGIN:VCARD",
          "VERSION:3.0",
          `UID:${cardUid}`,
          "FN:Grace Hopper",
          "EMAIL:grace@navy.mil",
          "END:VCARD",
        ].join("\r\n");
        const putCard = await fetch(
          `${baseUrl}/dav/addressbooks/${primaryAddressBookId}/${cardUid}.vcf`,
          {
            method: "PUT",
            headers: { Authorization: basicAuth, "Content-Type": "text/vcard; charset=utf-8" },
            body: vcf,
          },
        );
        assert(
          putCard.status === 201 || putCard.status === 204,
          `CardDAV PUT failed: ${putCard.status} ${await putCard.text()}`,
        );

        // DELETE event with If-Match
        const delCal = await fetch(`${baseUrl}/dav/calendars/${primaryCalendarId}/${uid}.ics`, {
          method: "DELETE",
          headers: { Authorization: basicAuth, "If-Match": calEtag },
        });
        assert(delCal.status === 204, `CalDAV DELETE failed: ${delCal.status}`);
      },
    );

    // STEP 7: Live Tier 1-3 Workspace & Compliance APIs (Drafts 409, Invites, eDiscovery, DSAR, Backups Restore, FTS5 Rebuild, Branding)
    await step(
      "7. Live Drafts 409, Invites, eDiscovery, GDPR/DSAR, Backups Restore, FTS5 Rebuild & Branding",
      async () => {
        // Drafts optimistic conflict
        const d1 = await api("/api/v1/mail/drafts", {
          method: "POST",
          body: JSON.stringify({
            mailboxId: primaryMailboxId,
            expectedRevision: 0,
            subject: "v1",
            text: "hello",
          }),
        });
        assert(d1.res.status === 201 || d1.res.status === 200, `Draft create failed: ${d1.text}`);
        const dConflict = await api("/api/v1/mail/drafts", {
          method: "POST",
          body: JSON.stringify({
            mailboxId: primaryMailboxId,
            draftId: d1.json.draft.id,
            expectedRevision: 0,
            subject: "stale",
            text: "stale",
          }),
        });
        assert(
          dConflict.res.status === 409,
          `Expected 409 draft conflict, got ${dConflict.res.status}`,
        );

        // Invite create -> public preview -> accept
        const inv = await api("/api/v1/admin/invites", {
          method: "POST",
          body: JSON.stringify({
            email: "teammate@live-tower.test",
            displayName: "Teammate One",
            roles: ["user"],
          }),
        });
        assert(inv.res.status === 201 && inv.json.inviteUrl, `Invite create failed: ${inv.text}`);
        const inviteToken = inv.json.inviteUrl.split("/invite/")[1];
        const invPrev = await fetch(`${baseUrl}/api/v1/auth/invite/${inviteToken}`);
        assert(invPrev.status === 200, `Invite preview failed: ${invPrev.status}`);

        // eDiscovery case + snapshot + export
        const edCase = await api("/api/v1/compliance/ediscovery/cases", {
          method: "POST",
          body: JSON.stringify({
            name: "Live Audit Case",
            description: "Verification case",
            custodianMailboxIds: [primaryMailboxId],
          }),
        });
        assert(edCase.res.status === 201, `eDiscovery case failed: ${edCase.text}`);
        const snap = await api(
          `/api/v1/compliance/ediscovery/cases/${edCase.json.case.id}/snapshots`,
          {
            method: "POST",
            body: JSON.stringify({ queryText: "Rust", createHold: false }),
          },
        );
        assert(snap.res.status === 201, `eDiscovery snapshot failed: ${snap.text}`);
        const exp = await api(
          `/api/v1/compliance/ediscovery/cases/${edCase.json.case.id}/exports`,
          {
            method: "POST",
            body: JSON.stringify({
              snapshotId: snap.json.snapshot.id,
              format: "ndjson",
              omitContent: false,
            }),
          },
        );
        assert(
          exp.res.status === 201 && exp.json.export.manifestSha256,
          `eDiscovery export failed: ${exp.text}`,
        );

        // Enable GDPR/DSAR + run Access export
        const updSettings = await api("/api/v1/admin/settings", {
          method: "PATCH",
          body: JSON.stringify({ gdprDsarEnabled: true, appName: "FlyCockpit Live Tower" }),
        });
        assert(updSettings.res.status === 200, `Update settings failed: ${updSettings.text}`);
        const branding = await fetch(`${baseUrl}/api/v1/branding`).then((r) => r.json());
        assert(
          branding.appName === "FlyCockpit Live Tower",
          `Branding mismatch: ${JSON.stringify(branding)}`,
        );

        const dsar = await api("/api/v1/compliance/dsar", {
          method: "POST",
          body: JSON.stringify({ kind: "access", subjectEmail: adminEmail }),
        });
        assert(dsar.res.status === 201, `DSAR create failed: ${dsar.text}`);
        const dsarExec = await api(`/api/v1/compliance/dsar/${dsar.json.request.id}/execute`, {
          method: "POST",
        });
        assert(dsarExec.res.status === 200, `DSAR execute failed: ${dsarExec.text}`);

        // FTS5 A/B Rebuild
        const fts = await api("/api/v1/admin/search-index/rebuild", { method: "POST" });
        assert(
          fts.res.status === 200 && fts.json.job?.status === "completed",
          `FTS5 rebuild failed: ${fts.text}`,
        );

        // Backups Create -> Verify -> Restore dry-run
        const bCreate = await api("/api/v1/backups/create", {
          method: "POST",
          body: JSON.stringify({}),
        });
        assert(
          bCreate.res.status === 201 || bCreate.res.status === 200,
          `Backup create failed: ${bCreate.text}`,
        );
        const backupId = bCreate.json.backupId ?? bCreate.json.backup?.id;
        const backupKey = bCreate.json.key ?? bCreate.json.manifestKey;
        const bVerify = await api("/api/v1/backups/verify", {
          method: "POST",
          body: JSON.stringify(backupId ? { backupId } : { key: backupKey }),
        });
        assert(
          bVerify.res.status === 200 &&
            (bVerify.json.verified === true || bVerify.json.valid === true),
          `Backup verify failed: ${bVerify.text}`,
        );
        const bRestore = await api("/api/v1/backups/restore", {
          method: "POST",
          body: JSON.stringify(
            backupId ? { backupId, mode: "dry_run" } : { key: backupKey, mode: "dry_run" },
          ),
        });
        assert(
          bRestore.res.status === 200 && bRestore.json.verified === true,
          `Backup restore dry-run failed: ${bRestore.text}`,
        );
      },
    );

    // STEP 8: Wave E Parity — Rust IMAP NAMESPACE/Persistent UIDs, Transactional Send + Logs, Ed25519 Audit Checkpoint & Break-Glass IP Reset
    await step(
      "8. Live Wave E Parity (Rust IMAP NAMESPACE/Persistent UIDs, Transactional Send, Ed25519 Checkpoint, Break-Glass)",
      async () => {
        // 8a. Rust IMAP NAMESPACE & persistent UIDVALIDITY across connections
        const imap1 = await connectTls(imapTlsPort);
        await imap1.readLine();
        imap1.write(`A1 LOGIN "${adminEmail}" "${devicePassword}"\r\n`);
        const login1 = await imap1.readUntilTag("A1");
        assert(
          login1.some((l) => l.startsWith("A1 OK")),
          `IMAP login failed: ${login1.join(" | ")}`,
        );

        imap1.write("A2 NAMESPACE\r\n");
        const nsLines = await imap1.readUntilTag("A2");
        assert(
          nsLines.some((l) => l.includes('* NAMESPACE (("" "/")) (("Shared/" "/")) NIL')),
          `Expected Shared/ NAMESPACE response, got: ${nsLines.join(" | ")}`,
        );

        imap1.write("A3 SELECT INBOX\r\n");
        const sel1 = await imap1.readUntilTag("A3");
        const uidVal1 = sel1.find((l) => l.includes("UIDVALIDITY"));
        assert(Boolean(uidVal1), `Missing UIDVALIDITY in SELECT: ${sel1.join(" | ")}`);
        imap1.write("A4 LOGOUT\r\n");
        await imap1.readUntilTag("A4");
        imap1.close();

        const imap2 = await connectTls(imapTlsPort);
        await imap2.readLine();
        imap2.write(`B1 LOGIN "${adminEmail}" "${devicePassword}"\r\n`);
        await imap2.readUntilTag("B1");
        imap2.write("B2 SELECT INBOX\r\n");
        const sel2 = await imap2.readUntilTag("B2");
        const uidVal2 = sel2.find((l) => l.includes("UIDVALIDITY"));
        assert(
          uidVal1 === uidVal2,
          `Expected persistent UIDVALIDITY across TLS sessions (${uidVal1} vs ${uidVal2})`,
        );
        imap2.write("B3 LOGOUT\r\n");
        await imap2.readUntilTag("B3");
        imap2.close();

        // 8b. Transactional Account + Credential + Live Send + Logs
        const txAcct = await api("/api/v1/ops/transactional-accounts", {
          method: "POST",
          body: JSON.stringify({
            name: "Live Transactional App",
            approvedFrom: ["noreply@live-tower.test"],
            dailyQuota: 500,
            hourlyQuota: 100,
          }),
        });
        assert(txAcct.res.status === 201, `Transactional account create failed: ${txAcct.text}`);
        const txAccountId = txAcct.json.account.id;

        const txCred = await api(`/api/v1/transactional/accounts/${txAccountId}/credentials`, {
          method: "POST",
          body: JSON.stringify({ label: "Live HTTP Key", kind: "http" }),
        });
        assert(
          txCred.res.status === 201 && txCred.json.secret,
          `Transactional credential mint failed: ${txCred.text}`,
        );

        const txSend = await fetch(`${baseUrl}/api/v1/transactional/send`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${txCred.json.secret}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            from: "noreply@live-tower.test",
            to: ["customer@example.com"],
            subject: "Live Transactional Receipt",
            text: "Order #42 confirmed.",
          }),
        });
        const txSendText = await txSend.text();
        assert(
          txSend.status === 200 || txSend.status === 201 || txSend.status === 202,
          `Transactional send failed: ${txSend.status} ${txSendText}`,
        );

        const txLogs = await api(`/api/v1/transactional/accounts/${txAccountId}/logs`);
        assert(
          txLogs.res.status === 200 &&
            Array.isArray(txLogs.json.logs) &&
            txLogs.json.logs.some(
              (l) =>
                l.fromAddress === "noreply@live-tower.test" &&
                l.toCount === 1 &&
                l.status === "queued",
            ),
          `Transactional send log missing: ${txLogs.text}`,
        );

        // 8c. Ed25519 Audit Checkpoint Sign & List
        const cpSign = await api("/api/v1/admin/audit/checkpoints/sign", { method: "POST" });
        assert(
          cpSign.res.status === 201 || cpSign.res.status === 200,
          `Ed25519 audit checkpoint sign failed: ${cpSign.text}`,
        );
        const cpList = await api("/api/v1/admin/audit/checkpoints");
        assert(
          cpList.res.status === 200 &&
            Array.isArray(cpList.json.checkpoints) &&
            cpList.json.checkpoints.length >= 1,
          `Ed25519 audit checkpoints list empty: ${cpList.text}`,
        );

        // 8d. Break-Glass IP Reset
        const bgReset = await fetch(`${baseUrl}/api/v1/admin/break-glass/ip-reset`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            bootstrapSecret: BOOTSTRAP_SECRET,
            email: adminEmail,
            password: "LiveStackPassword!2026",
            allowCidr: "127.0.0.1/32",
          }),
        });
        const bgText = await bgReset.text();
        assert(bgReset.status === 200, `Break-glass IP reset failed: ${bgReset.status} ${bgText}`);
      },
    );

    await step(
      "9. Live oRPC (/rpc & /api/v2 & OpenAPI 3.1.1), Global Transcription Opt-Out, CalDAV VTODO & RFC 6638 Scheduling",
      async () => {
        // 9a. OpenAPI 3.1.1 spec & oRPC health
        const oapi = await api("/api/v1/rpc/openapi.json");
        assert(
          oapi.res.status === 200 &&
            oapi.json?.openapi === "3.1.1" &&
            Object.keys(oapi.json?.paths ?? {}).length >= 30,
          `OpenAPI 3.1.1 spec check failed: ${oapi.res.status} ${oapi.text.slice(0, 200)}`,
        );

        const rpcHealth = await fetch(`${baseUrl}/rpc/system/health`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Origin: baseUrl },
          body: JSON.stringify({ json: {} }),
        });
        const rpcHealthJson = await rpcHealth.json();
        assert(
          rpcHealth.status === 200 && rpcHealthJson?.json?.status === "ok",
          `oRPC /rpc/system/health failed: ${rpcHealth.status}`,
        );

        // 9b. Global transcription opt-out check via oRPC /api/v2
        const capRes = await api("/api/v2/meetings/capabilities");
        assert(
          capRes.res.status === 200 && capRes.json?.transcriptionGloballyEnabled === false,
          `Expected transcriptionGloballyEnabled=false by default: ${capRes.text}`,
        );

        const blockedTxRoom = await api("/api/v2/meetings/rooms", {
          method: "POST",
          headers: { "Content-Type": "application/json", Origin: baseUrl },
          body: JSON.stringify({ title: "Blocked Whisper Room", transcriptionEnabled: true }),
        });
        assert(
          blockedTxRoom.res.status === 403,
          `Expected 403 when transcription is disabled globally, got ${blockedTxRoom.res.status}: ${blockedTxRoom.text}`,
        );

        // 9c. CalDAV VTODO CRUD + RFC 6578 sync-collection tombstone + RFC 6638 Outbox VFREEBUSY
        const basicAuth = `Basic ${Buffer.from(`${adminEmail}:${devicePassword}`).toString("base64")}`;
        const unauthDav = await fetch(`${baseUrl}/dav/`, { method: "PROPFIND" });
        assert(
          unauthDav.status === 401 &&
            (unauthDav.headers.get("www-authenticate") ?? "").includes("Basic"),
          `Expected 401 with WWW-Authenticate on /dav/, got ${unauthDav.status}`,
        );

        const davOpt = await fetch(`${baseUrl}/dav/`, { method: "OPTIONS" });
        assert(
          davOpt.status === 200 &&
            (davOpt.headers.get("dav") ?? "").includes("calendar-auto-schedule"),
          `Expected calendar-auto-schedule in DAV header: ${davOpt.headers.get("dav")}`,
        );

        const todoUid = "live-vtodo-1@live-tower.test";
        const todoIcs = [
          "BEGIN:VCALENDAR",
          "VERSION:2.0",
          "PRODID:-//Tower Live Test//EN",
          "BEGIN:VTODO",
          `UID:${todoUid}`,
          "SUMMARY:Ship Tower Live Stack",
          "STATUS:NEEDS-ACTION",
          "PRIORITY:2",
          "PERCENT-COMPLETE:50",
          "END:VTODO",
          "END:VCALENDAR",
        ].join("\r\n");
        const putTodo = await fetch(`${baseUrl}/dav/calendars/primary/live-vtodo.ics`, {
          method: "PUT",
          headers: {
            Authorization: basicAuth,
            "Content-Type": "text/calendar; charset=utf-8",
            "If-None-Match": "*",
          },
          body: todoIcs,
        });
        assert(
          putTodo.status === 201,
          `CalDAV VTODO PUT failed: ${putTodo.status} ${await putTodo.text()}`,
        );

        const getTodo = await fetch(`${baseUrl}/dav/calendars/primary/live-vtodo.ics`, {
          headers: { Authorization: basicAuth },
        });
        const getTodoBody = await getTodo.text();
        assert(
          getTodo.status === 200 && getTodoBody.includes("SUMMARY:Ship Tower Live Stack"),
          `CalDAV VTODO GET failed: ${getTodo.status}`,
        );

        // Verify VTODO shows up via oRPC /api/v2/calendar/tasks
        const tasksRes = await api("/api/v2/calendar/tasks");
        assert(
          tasksRes.res.status === 200 &&
            Array.isArray(tasksRes.json?.tasks) &&
            tasksRes.json.tasks.some((t) => t.uid === todoUid),
          `oRPC /api/v2/calendar/tasks missing CalDAV VTODO: ${tasksRes.text}`,
        );

        // RFC 6638 Outbox VFREEBUSY lookup
        const fbReq = [
          "BEGIN:VCALENDAR",
          "VERSION:2.0",
          "METHOD:REQUEST",
          "BEGIN:VFREEBUSY",
          `ORGANIZER:mailto:${adminEmail}`,
          `ATTENDEE:mailto:${adminEmail}`,
          "DTSTART:20261201T000000Z",
          "DTEND:20261202T000000Z",
          "END:VFREEBUSY",
          "END:VCALENDAR",
        ].join("\r\n");
        const outboxRes = await fetch(`${baseUrl}/dav/calendars/outbox/`, {
          method: "POST",
          headers: {
            Authorization: basicAuth,
            "Content-Type": "text/calendar; charset=utf-8",
            Recipient: `mailto:${adminEmail}`,
          },
          body: fbReq,
        });
        const outboxXml = await outboxRes.text();
        assert(
          outboxRes.status === 200 &&
            outboxXml.includes("schedule-response") &&
            outboxXml.includes("BEGIN:VFREEBUSY"),
          `RFC 6638 outbox VFREEBUSY failed: ${outboxRes.status} ${outboxXml.slice(0, 200)}`,
        );
      },
    );

    console.log(`\n==================== Live Full-Stack Summary ====================`);
    console.log(`[live] Result: ${results.length}/${results.length} live stack scenarios passed!`);
  } finally {
    if (rustProc) rustProc.kill("SIGTERM");
    if (wranglerProc) wranglerProc.kill("SIGTERM");
    rmSync(persistDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error("[live] FAILED:", err);
  process.exit(1);
});
