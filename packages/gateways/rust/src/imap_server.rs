use crate::config::{
    imap_append_budget_bytes_from_env, max_concurrent_connections_from_env, AuthRateLimiter,
    MAX_IMAP_APPEND_BYTES,
};
use crate::jmap_client::{
    render_jmap_email_rfc822, AuthCredentials, EmailAddress, JmapAccount, JmapEmail, JmapMailbox,
    JmapSession, TowerClient, MAX_PAGINATED_MESSAGES,
};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

const MAX_COMMAND_LINE_BYTES: usize = 64 * 1024;
pub const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
pub const UNAUTH_READ_TIMEOUT: Duration = Duration::from_secs(30);
pub const AUTH_READ_TIMEOUT: Duration = Duration::from_secs(30 * 60);
pub const APPEND_LITERAL_READ_TIMEOUT: Duration = Duration::from_secs(120);
const APPEND_BUDGET_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
const IDLE_TIMEOUT: Duration = Duration::from_secs(29 * 60);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_IMAP_IDLE_POLL_MS: u64 = 15_000;
const MIN_IMAP_IDLE_POLL_MS: u64 = 100;
const MAX_IMAP_IDLE_POLL_MS: u64 = 60_000;
const MAX_IMAP_IDLE_BACKOFF_MS: u64 = 60_000;
const MAX_FETCH_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_FETCH_ITEMS_PER_CMD: usize = 32;
const FETCH_BODY_BATCH_SIZE: usize = 10;

static GLOBAL_APPEND_LITERAL_BUDGET: OnceLock<Arc<Semaphore>> = OnceLock::new();

pub fn global_append_literal_budget() -> Arc<Semaphore> {
    Arc::clone(
        GLOBAL_APPEND_LITERAL_BUDGET
            .get_or_init(|| Arc::new(Semaphore::new(imap_append_budget_bytes_from_env()))),
    )
}

pub async fn acquire_append_literal_budget(
    budget: &Arc<Semaphore>,
    literal_size: usize,
    wait_timeout: Duration,
) -> Result<Option<OwnedSemaphorePermit>, ()> {
    if literal_size == 0 {
        return Ok(None);
    }
    let permits = u32::try_from(literal_size).map_err(|_| ())?;
    match tokio::time::timeout(
        wait_timeout,
        Arc::clone(budget).acquire_many_owned(permits),
    )
    .await
    {
        Ok(Ok(permit)) => Ok(Some(permit)),
        _ => Err(()),
    }
}

pub enum MaybeTlsStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

pub struct LineTransport {
    stream: MaybeTlsStream,
    buf: Vec<u8>,
}

impl LineTransport {
    pub fn plain(stream: TcpStream) -> Self {
        Self {
            stream: MaybeTlsStream::Plain(stream),
            buf: Vec::with_capacity(4096),
        }
    }

    pub fn tls(stream: TlsStream<TcpStream>) -> Self {
        Self {
            stream: MaybeTlsStream::Tls(Box::new(stream)),
            buf: Vec::with_capacity(4096),
        }
    }

    pub fn is_tls(&self) -> bool {
        matches!(self.stream, MaybeTlsStream::Tls(_))
    }

    async fn read_more(&mut self) -> io::Result<usize> {
        let mut tmp = [0u8; 4096];
        let n = match &mut self.stream {
            MaybeTlsStream::Plain(s) => s.read(&mut tmp).await?,
            MaybeTlsStream::Tls(s) => s.read(&mut tmp).await?,
        };
        if n > 0 {
            self.buf.extend_from_slice(&tmp[..n]);
        }
        Ok(n)
    }

    pub async fn read_line(&mut self, max_len: usize) -> io::Result<Option<String>> {
        loop {
            if let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
                let mut line = self.buf.drain(..=pos).collect::<Vec<u8>>();
                if line.ends_with(b"\n") {
                    line.pop();
                }
                if line.ends_with(b"\r") {
                    line.pop();
                }
                return Ok(Some(String::from_utf8_lossy(&line).to_string()));
            }
            if self.buf.len() > max_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "command line exceeds maximum length",
                ));
            }
            let n = self.read_more().await?;
            if n == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                let line = std::mem::take(&mut self.buf);
                return Ok(Some(String::from_utf8_lossy(&line).to_string()));
            }
        }
    }

    pub async fn read_exact_bytes(&mut self, count: usize) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(count.min(16 * 1024));
        if !self.buf.is_empty() {
            let take = self.buf.len().min(count);
            out.extend(self.buf.drain(..take));
        }
        while out.len() < count {
            let remaining = count - out.len();
            let mut chunk = vec![0u8; remaining.min(16384)];
            let n = match &mut self.stream {
                MaybeTlsStream::Plain(s) => s.read(&mut chunk).await?,
                MaybeTlsStream::Tls(s) => s.read(&mut chunk).await?,
            };
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF while reading literal",
                ));
            }
            out.extend_from_slice(&chunk[..n]);
        }
        Ok(out)
    }

    pub async fn read_line_timeout(
        &mut self,
        max_len: usize,
        timeout: Duration,
    ) -> io::Result<Option<String>> {
        match tokio::time::timeout(timeout, self.read_line(max_len)).await {
            Ok(res) => res,
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "connection read timed out",
            )),
        }
    }

    pub async fn read_exact_bytes_timeout(
        &mut self,
        count: usize,
        timeout: Duration,
    ) -> io::Result<Vec<u8>> {
        match tokio::time::timeout(timeout, self.read_exact_bytes(count)).await {
            Ok(res) => res,
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "literal read timed out",
            )),
        }
    }

    pub async fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        let fut = async {
            match &mut self.stream {
                MaybeTlsStream::Plain(s) => {
                    s.write_all(data).await?;
                    s.flush().await
                }
                MaybeTlsStream::Tls(s) => {
                    s.write_all(data).await?;
                    s.flush().await
                }
            }
        };
        match tokio::time::timeout(WRITE_TIMEOUT, fut).await {
            Ok(res) => res,
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "connection write timed out",
            )),
        }
    }

    pub async fn upgrade_to_tls(self, acceptor: &TlsAcceptor) -> io::Result<Self> {
        if !self.buf.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected pipelined plaintext bytes before STARTTLS",
            ));
        }
        match self.stream {
            MaybeTlsStream::Plain(tcp) => {
                let tls = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "STARTTLS handshake timed out")
                    })??;
                Ok(Self::tls(tls))
            }
            MaybeTlsStream::Tls(_) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "connection already uses TLS",
            )),
        }
    }
}

pub async fn run_imap_listener(
    listener: TcpListener,
    tls_acceptor: TlsAcceptor,
    implicit_tls: bool,
    client: Arc<TowerClient>,
    hostname: String,
) -> io::Result<()> {
    let mode = if implicit_tls { "IMAPS (TLS)" } else { "IMAP (STARTTLS)" };
    let max_conns = max_concurrent_connections_from_env("MAX_CONCURRENT_IMAP_CONNS");
    let conn_semaphore = Arc::new(Semaphore::new(max_conns));
    let auth_limiter = Arc::new(AuthRateLimiter::from_env());
    info!(addr = %listener.local_addr()?, mode, max_conns, "IMAP listener started");

    loop {
        let (stream, peer_addr) = listener.accept().await?;
        let permit = match Arc::clone(&conn_semaphore).try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                warn!(peer = %peer_addr, mode, "IMAP concurrent connection limit reached; dropping connection");
                drop(stream);
                continue;
            }
        };
        let acceptor = tls_acceptor.clone();
        let client = Arc::clone(&client);
        let hostname = hostname.clone();
        let auth_limiter = Arc::clone(&auth_limiter);

        tokio::spawn(async move {
            let _permit = permit;
            if let Err(err) = handle_imap_connection(
                stream,
                peer_addr,
                acceptor,
                implicit_tls,
                client,
                hostname,
                auth_limiter,
            )
            .await
            {
                debug!(peer = %peer_addr, error = %err, "IMAP connection ended");
            }
        });
    }
}

/// Lightweight message metadata cached in `SELECT`. Never retains full message bodies or raw MIME.
#[derive(Debug, Clone)]
struct MailboxEntryMeta {
    id: String,
    keywords: HashMap<String, bool>,
    size: u64,
    received_at: String,
    message_id: Option<Vec<String>>,
    in_reply_to: Option<Vec<String>>,
    from: Vec<EmailAddress>,
    to: Vec<EmailAddress>,
    cc: Vec<EmailAddress>,
    subject: String,
}

impl From<JmapEmail> for MailboxEntryMeta {
    fn from(e: JmapEmail) -> Self {
        Self {
            id: e.id,
            keywords: e.keywords,
            size: e.size,
            received_at: e.received_at,
            message_id: e.message_id,
            in_reply_to: e.in_reply_to,
            from: e.from,
            to: e.to,
            cc: e.cc,
            subject: e.subject,
        }
    }
}

#[derive(Debug, Clone)]
struct MailboxEntry {
    uid: u32,
    meta: MailboxEntryMeta,
    deleted: bool,
}

struct SelectedMailbox {
    account_id: String,
    jmap_id: String,
    imap_name: String,
    read_only: bool,
    uid_validity: u32,
    uid_next: u32,
    entries: Vec<MailboxEntry>,
}

#[derive(Debug, Clone)]
struct ResolvedMailboxTarget {
    account_id: String,
    account_read_only: bool,
    imap_name: String,
    mailbox: JmapMailbox,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedImapPath {
    Primary { folder: String },
    Shared { account_key: String, folder: String },
    SharedRoot,
    SharedAccountContainer { account_key: String },
}

pub fn parse_shared_mailbox_path(raw: &str) -> ParsedImapPath {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.eq_ignore_ascii_case("Shared") {
        return ParsedImapPath::SharedRoot;
    }
    if let Some(rest) = trimmed
        .get(..7)
        .filter(|prefix| prefix.eq_ignore_ascii_case("Shared/"))
        .and_then(|_| trimmed.get(7..))
        .filter(|rest| !rest.is_empty())
    {
        if let Some((acct, folder)) = rest.split_once('/') {
            let folder_clean = folder.trim();
            if folder_clean.is_empty() {
                return ParsedImapPath::SharedAccountContainer {
                    account_key: acct.trim().to_string(),
                };
            }
            return ParsedImapPath::Shared {
                account_key: acct.trim().to_string(),
                folder: folder_clean.to_string(),
            };
        }
        return ParsedImapPath::SharedAccountContainer {
            account_key: rest.trim().to_string(),
        };
    }
    ParsedImapPath::Primary {
        folder: trimmed.to_string(),
    }
}

pub fn format_namespace_response(tag: &str) -> String {
    format!(
        "* NAMESPACE ((\"\" \"/\")) ((\"Shared/\" \"/\")) NIL\r\n{tag} OK NAMESPACE completed\r\n"
    )
}

fn shared_account_label(account: &JmapAccount) -> String {
    let base = if !account.address.trim().is_empty() {
        account.address.trim()
    } else if !account.name.trim().is_empty() {
        account.name.trim()
    } else {
        account.id.trim()
    };
    base.replace('/', "_")
}

fn find_shared_account<'a>(jmap: &'a JmapSession, account_key: &str) -> Option<&'a JmapAccount> {
    let key_lower = account_key.trim().to_ascii_lowercase();
    jmap.accounts.iter().find(|acct| {
        acct.id != jmap.account_id
            && (shared_account_label(acct).to_ascii_lowercase() == key_lower
                || acct.address.to_ascii_lowercase() == key_lower
                || acct.name.to_ascii_lowercase() == key_lower
                || acct.id.to_ascii_lowercase() == key_lower)
    })
}

/// Computes RFC 3501 IDLE diff:
/// - 1-based sequence numbers to emit in `* <seq> EXPUNGE` (strictly descending so indices stay valid)
/// - Optional `* <count> EXISTS` count when new UIDs arrived or total grew after expunges.
pub fn compute_idle_diff(prev_uids: &[u32], new_uids: &[u32]) -> (Vec<usize>, Option<usize>) {
    let new_set: HashSet<u32> = new_uids.iter().copied().collect();
    let prev_set: HashSet<u32> = prev_uids.iter().copied().collect();

    let mut expunge_seqs: Vec<usize> = prev_uids
        .iter()
        .enumerate()
        .filter(|(_, uid)| !new_set.contains(uid))
        .map(|(idx, _)| idx + 1)
        .collect();
    expunge_seqs.sort_unstable_by(|a, b| b.cmp(a));

    let surviving = prev_uids.len().saturating_sub(expunge_seqs.len());
    let has_new_uid = new_uids.iter().any(|u| !prev_set.contains(u));
    let exists_count = if has_new_uid || new_uids.len() > surviving {
        Some(new_uids.len())
    } else {
        None
    };

    (expunge_seqs, exists_count)
}

struct ImapSessionState {
    peer_ip: String,
    creds: Option<AuthCredentials>,
    jmap: Option<JmapSession>,
    selected: Option<SelectedMailbox>,
    uid_map: HashMap<String, u32>,
    next_uid: u32,
    last_state_json: Option<String>,
}

impl ImapSessionState {
    fn new(peer_ip: String) -> Self {
        Self {
            peer_ip,
            creds: None,
            jmap: None,
            selected: None,
            uid_map: HashMap::new(),
            next_uid: 1,
            last_state_json: None,
        }
    }

    fn uid_for(&mut self, email_id: &str) -> u32 {
        if let Some(&uid) = self.uid_map.get(email_id) {
            return uid;
        }
        let uid = self.next_uid;
        self.next_uid = self.next_uid.saturating_add(1);
        self.uid_map.insert(email_id.to_string(), uid);
        uid
    }
}

async fn handle_imap_connection(
    tcp: TcpStream,
    peer_addr: SocketAddr,
    acceptor: TlsAcceptor,
    implicit_tls: bool,
    client: Arc<TowerClient>,
    hostname: String,
    auth_limiter: Arc<AuthRateLimiter>,
) -> io::Result<()> {
    let mut transport = if implicit_tls {
        let tls = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timed out"))??;
        LineTransport::tls(tls)
    } else {
        LineTransport::plain(tcp)
    };

    let mut state = ImapSessionState::new(peer_addr.ip().to_string());

    let caps = capabilities_str(transport.is_tls());
    transport
        .write_all(format!("* OK [CAPABILITY {caps}] {hostname} tower-gateway IMAP4rev1/rev2 ready\r\n").as_bytes())
        .await?;

    loop {
        let read_timeout = if state.creds.is_some() {
            AUTH_READ_TIMEOUT
        } else {
            UNAUTH_READ_TIMEOUT
        };
        let raw_line = match transport
            .read_line_timeout(MAX_COMMAND_LINE_BYTES, read_timeout)
            .await
        {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(err) if err.kind() == io::ErrorKind::TimedOut => {
                let _ = transport
                    .write_all(b"* BYE Autologout; connection timed out\r\n")
                    .await;
                break;
            }
            Err(err) => return Err(err),
        };
        if raw_line.trim().is_empty() {
            continue;
        }

        let (tag, rest) = match split_first_token(&raw_line) {
            Some(pair) => pair,
            None => continue,
        };
        let (cmd_raw, args_raw) = match split_first_token(rest) {
            Some((c, r)) => (c, r.trim()),
            None => {
                transport
                    .write_all(format!("{tag} BAD Missing command\r\n").as_bytes())
                    .await?;
                continue;
            }
        };

        let mut cmd = cmd_raw.to_ascii_uppercase();
        let mut is_uid = false;
        let mut args = args_raw;

        if cmd == "UID" {
            is_uid = true;
            match split_first_token(args_raw) {
                Some((sub, sub_rest)) => {
                    cmd = sub.to_ascii_uppercase();
                    args = sub_rest.trim();
                }
                None => {
                    transport
                        .write_all(format!("{tag} BAD Missing UID subcommand\r\n").as_bytes())
                        .await?;
                    continue;
                }
            }
        }

        match cmd.as_str() {
            "CAPABILITY" => {
                let caps = capabilities_str(transport.is_tls());
                transport
                    .write_all(
                        format!("* CAPABILITY {caps}\r\n{tag} OK CAPABILITY completed\r\n")
                            .as_bytes(),
                    )
                    .await?;
            }
            "NOOP" => {
                transport
                    .write_all(format!("{tag} OK NOOP completed\r\n").as_bytes())
                    .await?;
            }
            "LOGOUT" => {
                transport
                    .write_all(
                        format!("* BYE tower-gateway closing connection\r\n{tag} OK LOGOUT completed\r\n")
                            .as_bytes(),
                    )
                    .await?;
                break;
            }
            "STARTTLS" => {
                if transport.is_tls() {
                    transport
                        .write_all(format!("{tag} BAD TLS already active\r\n").as_bytes())
                        .await?;
                    continue;
                }
                transport
                    .write_all(format!("{tag} OK Begin TLS negotiation now\r\n").as_bytes())
                    .await?;
                transport = transport.upgrade_to_tls(&acceptor).await?;
            }
            "LOGIN" => {
                if state.creds.is_some() || state.jmap.is_some() {
                    transport
                        .write_all(format!("{tag} BAD Already authenticated\r\n").as_bytes())
                        .await?;
                    continue;
                }
                if !transport.is_tls() {
                    transport
                        .write_all(
                            format!("{tag} NO [PRIVACYREQUIRED] STARTTLS required before LOGIN\r\n")
                                .as_bytes(),
                        )
                        .await?;
                    continue;
                }
                if auth_limiter.is_limited(&state.peer_ip) {
                    transport
                        .write_all(
                            format!(
                                "{tag} NO [AUTHENTICATIONFAILED] Too many authentication failures; try again later\r\n"
                            )
                            .as_bytes(),
                        )
                        .await?;
                    continue;
                }
                let tokens = parse_imap_tokens(args);
                if tokens.len() < 2 {
                    transport
                        .write_all(format!("{tag} BAD LOGIN requires username and password\r\n").as_bytes())
                        .await?;
                    continue;
                }
                let creds = AuthCredentials {
                    email: tokens[0].clone(),
                    password: tokens[1].clone(),
                    client_ip: state.peer_ip.clone(),
                };
                match client.get_session(&creds).await {
                    Ok(session) => {
                        state.creds = Some(creds);
                        state.jmap = Some(session);
                        let caps = capabilities_str(true);
                        transport
                            .write_all(
                                format!("{tag} OK [CAPABILITY {caps}] LOGIN completed\r\n")
                                    .as_bytes(),
                            )
                            .await?;
                    }
                    Err(err) => {
                        auth_limiter.record_failure(&state.peer_ip);
                        warn!(error = %err, "IMAP LOGIN failed");
                        transport
                            .write_all(
                                format!("{tag} NO [AUTHENTICATIONFAILED] Invalid credentials\r\n")
                                    .as_bytes(),
                            )
                            .await?;
                    }
                }
            }
            "AUTHENTICATE" => {
                if state.creds.is_some() || state.jmap.is_some() {
                    transport
                        .write_all(format!("{tag} BAD Already authenticated\r\n").as_bytes())
                        .await?;
                    continue;
                }
                if !transport.is_tls() {
                    transport
                        .write_all(
                            format!(
                                "{tag} NO [PRIVACYREQUIRED] STARTTLS required before AUTHENTICATE\r\n"
                            )
                            .as_bytes(),
                        )
                        .await?;
                    continue;
                }
                let tokens = parse_imap_tokens(args);
                let mech = tokens.first().map(|s| s.to_ascii_uppercase()).unwrap_or_default();
                if mech != "PLAIN" {
                    transport
                        .write_all(format!("{tag} NO Unsupported SASL mechanism\r\n").as_bytes())
                        .await?;
                    continue;
                }
                let b64_payload = if let Some(ir) = tokens.get(1) {
                    if ir == "=" {
                        String::new()
                    } else {
                        ir.clone()
                    }
                } else {
                    transport.write_all(b"+ \r\n").await?;
                    match transport
                        .read_line_timeout(MAX_COMMAND_LINE_BYTES, UNAUTH_READ_TIMEOUT)
                        .await
                    {
                        Ok(Some(line)) => line.trim().to_string(),
                        Ok(None) => break,
                        Err(err) if err.kind() == io::ErrorKind::TimedOut => {
                            let _ = transport
                                .write_all(b"* BYE Autologout; connection timed out\r\n")
                                .await;
                            break;
                        }
                        Err(err) => return Err(err),
                    }
                };
                if b64_payload == "*" {
                    transport
                        .write_all(format!("{tag} BAD Authentication cancelled\r\n").as_bytes())
                        .await?;
                    continue;
                }
                if auth_limiter.is_limited(&state.peer_ip) {
                    transport
                        .write_all(
                            format!(
                                "{tag} NO [AUTHENTICATIONFAILED] Too many authentication failures; try again later\r\n"
                            )
                            .as_bytes(),
                        )
                        .await?;
                    continue;
                }
                let decoded = match BASE64.decode(b64_payload.as_bytes()) {
                    Ok(d) => d,
                    Err(_) => {
                        transport
                            .write_all(format!("{tag} BAD Invalid base64 SASL payload\r\n").as_bytes())
                            .await?;
                        continue;
                    }
                };
                let parts: Vec<&[u8]> = decoded.split(|&b| b == 0).collect();
                if parts.len() < 3 {
                    transport
                        .write_all(format!("{tag} BAD Malformed AUTH PLAIN payload\r\n").as_bytes())
                        .await?;
                    continue;
                }
                let email = String::from_utf8_lossy(parts[1]).to_string();
                let password = String::from_utf8_lossy(parts[2]).to_string();
                let creds = AuthCredentials {
                    email,
                    password,
                    client_ip: state.peer_ip.clone(),
                };
                match client.get_session(&creds).await {
                    Ok(session) => {
                        state.creds = Some(creds);
                        state.jmap = Some(session);
                        let caps = capabilities_str(true);
                        transport
                            .write_all(
                                format!("{tag} OK [CAPABILITY {caps}] AUTHENTICATE completed\r\n")
                                    .as_bytes(),
                            )
                            .await?;
                    }
                    Err(_) => {
                        auth_limiter.record_failure(&state.peer_ip);
                        transport
                            .write_all(
                                format!("{tag} NO [AUTHENTICATIONFAILED] Invalid credentials\r\n")
                                    .as_bytes(),
                            )
                            .await?;
                    }
                }
            }
            "NAMESPACE" => {
                if !ensure_authed(&state, &tag, &mut transport).await? {
                    continue;
                }
                let resp = format_namespace_response(&tag);
                transport.write_all(resp.as_bytes()).await?;
            }
            "LIST" | "LSUB" => {
                if !ensure_authed(&state, &tag, &mut transport).await? {
                    continue;
                }
                let tokens = parse_imap_tokens(args);
                let reference = tokens.first().map(String::as_str).unwrap_or("");
                let pattern = tokens.get(1).map(String::as_str).unwrap_or("*");
                let resp_verb = if cmd == "LSUB" { "LSUB" } else { "LIST" };

                if pattern.is_empty() && reference.is_empty() {
                    transport
                        .write_all(
                            format!("* {resp_verb} (\\Noselect) \"/\" \"\"\r\n{tag} OK {resp_verb} completed\r\n")
                                .as_bytes(),
                        )
                        .await?;
                    continue;
                }

                let creds = state.creds.as_ref().unwrap();
                let jmap = state.jmap.as_ref().unwrap();
                let full_pattern = if reference.is_empty() {
                    pattern.to_string()
                } else {
                    format!("{reference}{pattern}")
                };

                match client
                    .mailbox_get(creds, Some(&jmap.api_url), &jmap.account_id)
                    .await
                {
                    Ok((_, mailboxes)) => {
                        let mut out = String::new();
                        for mbx in &mailboxes {
                            let imap_name = jmap_mailbox_to_imap_name(mbx);
                            if imap_wildcard_match(&full_pattern, &imap_name) {
                                let attrs = jmap_mailbox_attrs(mbx);
                                out.push_str(&format!(
                                    "* {resp_verb} ({attrs}) \"/\" {}\r\n",
                                    quote_imap(&imap_name)
                                ));
                            }
                        }
                        // Expose delegated/shared accounts under Shared/<accountAddress>/<FolderName>
                        for acct in &jmap.accounts {
                            if acct.id == jmap.account_id {
                                continue;
                            }
                            let label = shared_account_label(acct);
                            if let Ok((_, shared_mailboxes)) = client
                                .mailbox_get(creds, Some(&jmap.api_url), &acct.id)
                                .await
                            {
                                for mbx in &shared_mailboxes {
                                    let folder_name = jmap_mailbox_to_imap_name(mbx);
                                    let imap_name = format!("Shared/{label}/{folder_name}");
                                    if imap_wildcard_match(&full_pattern, &imap_name) {
                                        let attrs = jmap_mailbox_attrs(mbx);
                                        out.push_str(&format!(
                                            "* {resp_verb} ({attrs}) \"/\" {}\r\n",
                                            quote_imap(&imap_name)
                                        ));
                                    }
                                }
                            }
                        }
                        out.push_str(&format!("{tag} OK {resp_verb} completed\r\n"));
                        transport.write_all(out.as_bytes()).await?;
                    }
                    Err(e) => {
                        transport
                            .write_all(format!("{tag} NO {resp_verb} failed: {e}\r\n").as_bytes())
                            .await?;
                    }
                }
            }
            "STATUS" => {
                if !ensure_authed(&state, &tag, &mut transport).await? {
                    continue;
                }
                let (mbx_name, items_part) = split_mailbox_and_rest(args);
                let creds = state.creds.as_ref().unwrap();
                let jmap = state.jmap.as_ref().unwrap();
                match resolve_mailbox(&client, creds, jmap, &mbx_name).await {
                    Ok(Some(target)) => {
                        let mbx = &target.mailbox;
                        let uid_validity = mbx.uid_validity.filter(|&v| v > 0).unwrap_or(1);
                        let uid_next = mbx
                            .uid_next
                            .filter(|&v| v > 0)
                            .unwrap_or_else(|| state.next_uid.max(mbx.total_emails as u32 + 1));
                        let requested = items_part
                            .trim()
                            .trim_start_matches('(')
                            .trim_end_matches(')')
                            .split_whitespace()
                            .map(|s| s.to_ascii_uppercase())
                            .collect::<Vec<_>>();
                        let mut parts = Vec::new();
                        for item in requested {
                            match item.as_str() {
                                "MESSAGES" => parts.push(format!("MESSAGES {}", mbx.total_emails)),
                                "RECENT" => parts.push("RECENT 0".to_string()),
                                "UIDNEXT" => parts.push(format!("UIDNEXT {uid_next}")),
                                "UIDVALIDITY" => parts.push(format!("UIDVALIDITY {uid_validity}")),
                                "UNSEEN" => parts.push(format!("UNSEEN {}", mbx.unread_emails)),
                                _ => {}
                            }
                        }
                        transport
                            .write_all(
                                format!(
                                    "* STATUS {} ({})\r\n{tag} OK STATUS completed\r\n",
                                    quote_imap(&target.imap_name),
                                    parts.join(" ")
                                )
                                .as_bytes(),
                            )
                            .await?;
                    }
                    Ok(None) => {
                        transport
                            .write_all(format!("{tag} NO Mailbox not found\r\n").as_bytes())
                            .await?;
                    }
                    Err(e) => {
                        transport
                            .write_all(format!("{tag} NO STATUS failed: {e}\r\n").as_bytes())
                            .await?;
                    }
                }
            }
            "SELECT" | "EXAMINE" => {
                if !ensure_authed(&state, &tag, &mut transport).await? {
                    continue;
                }
                let read_only = cmd == "EXAMINE";
                let tokens = parse_imap_tokens(args);
                let mbx_name = tokens.first().cloned().unwrap_or_default();
                let creds = state.creds.as_ref().unwrap().clone();
                let jmap = state.jmap.as_ref().unwrap().clone();

                match resolve_mailbox(&client, &creds, &jmap, &mbx_name).await {
                    Ok(Some(target)) => {
                        let effective_read_only = read_only || target.account_read_only;
                        match load_selected_mailbox(
                            &client,
                            &creds,
                            &jmap,
                            &mut state,
                            &target,
                            effective_read_only,
                        )
                        .await
                        {
                            Ok(sel) => {
                                let count = sel.entries.len();
                                let uid_validity = sel.uid_validity;
                                let uid_next = sel.uid_next;
                                state.selected = Some(sel);
                                let rw = if effective_read_only {
                                    "READ-ONLY"
                                } else {
                                    "READ-WRITE"
                                };
                                let resp = format!(
                                    "* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)\r\n\
                                     * {count} EXISTS\r\n\
                                     * 0 RECENT\r\n\
                                     * OK [UIDVALIDITY {uid_validity}] UIDs valid\r\n\
                                     * OK [UIDNEXT {uid_next}] Predicted next UID\r\n\
                                     * OK [PERMANENTFLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft \\*)] Limited\r\n\
                                     {tag} OK [{rw}] {cmd} completed\r\n"
                                );
                                transport.write_all(resp.as_bytes()).await?;
                            }
                            Err(e) => {
                                transport
                                    .write_all(
                                        format!("{tag} NO {cmd} failed: {e}\r\n").as_bytes(),
                                    )
                                    .await?;
                            }
                        }
                    }
                    Ok(None) => {
                        transport
                            .write_all(format!("{tag} NO [TRYCREATE] Mailbox not found\r\n").as_bytes())
                            .await?;
                    }
                    Err(e) => {
                        transport
                            .write_all(format!("{tag} NO {cmd} failed: {e}\r\n").as_bytes())
                            .await?;
                    }
                }
            }
            "CREATE" => {
                if !ensure_authed(&state, &tag, &mut transport).await? {
                    continue;
                }
                let tokens = parse_imap_tokens(args);
                let name = tokens.first().cloned().unwrap_or_default();
                if name.is_empty() {
                    transport
                        .write_all(format!("{tag} BAD Missing mailbox name\r\n").as_bytes())
                        .await?;
                    continue;
                }
                let creds = state.creds.as_ref().unwrap();
                let jmap = state.jmap.as_ref().unwrap();
                let (target_account_id, folder_name) = match parse_shared_mailbox_path(&name) {
                    ParsedImapPath::Primary { folder } => (jmap.account_id.clone(), folder),
                    ParsedImapPath::Shared { account_key, folder } => {
                        match find_shared_account(jmap, &account_key) {
                            Some(acct) if !acct.is_read_only => (acct.id.clone(), folder),
                            Some(_) => {
                                transport
                                    .write_all(
                                        format!("{tag} NO Shared account is read-only\r\n")
                                            .as_bytes(),
                                    )
                                    .await?;
                                continue;
                            }
                            None => {
                                transport
                                    .write_all(
                                        format!("{tag} NO Shared account not found\r\n").as_bytes(),
                                    )
                                    .await?;
                                continue;
                            }
                        }
                    }
                    ParsedImapPath::SharedRoot | ParsedImapPath::SharedAccountContainer { .. } => {
                        transport
                            .write_all(
                                format!("{tag} NO Cannot create shared namespace container\r\n")
                                    .as_bytes(),
                            )
                            .await?;
                        continue;
                    }
                };
                match client
                    .mailbox_create(creds, Some(&jmap.api_url), &target_account_id, &folder_name)
                    .await
                {
                    Ok(_) => {
                        transport
                            .write_all(format!("{tag} OK CREATE completed\r\n").as_bytes())
                            .await?;
                    }
                    Err(e) => {
                        transport
                            .write_all(format!("{tag} NO CREATE failed: {e}\r\n").as_bytes())
                            .await?;
                    }
                }
            }
            "DELETE" => {
                if !ensure_authed(&state, &tag, &mut transport).await? {
                    continue;
                }
                let tokens = parse_imap_tokens(args);
                let name = tokens.first().cloned().unwrap_or_default();
                let creds = state.creds.as_ref().unwrap();
                let jmap = state.jmap.as_ref().unwrap();
                match resolve_mailbox(&client, creds, jmap, &name).await {
                    Ok(Some(target)) => {
                        if target.account_read_only {
                            transport
                                .write_all(
                                    format!("{tag} NO Mailbox is read-only\r\n").as_bytes(),
                                )
                                .await?;
                            continue;
                        }
                        match client
                            .mailbox_destroy(
                                creds,
                                Some(&jmap.api_url),
                                &target.account_id,
                                &target.mailbox.id,
                            )
                            .await
                        {
                            Ok(()) => {
                                transport
                                    .write_all(format!("{tag} OK DELETE completed\r\n").as_bytes())
                                    .await?;
                            }
                            Err(e) => {
                                transport
                                    .write_all(format!("{tag} NO DELETE failed: {e}\r\n").as_bytes())
                                    .await?;
                            }
                        }
                    }
                    Ok(None) => {
                        transport
                            .write_all(format!("{tag} NO Mailbox not found\r\n").as_bytes())
                            .await?;
                    }
                    Err(e) => {
                        transport
                            .write_all(format!("{tag} NO DELETE failed: {e}\r\n").as_bytes())
                            .await?;
                    }
                }
            }
            "RENAME" => {
                if !ensure_authed(&state, &tag, &mut transport).await? {
                    continue;
                }
                let tokens = parse_imap_tokens(args);
                if tokens.len() < 2 {
                    transport
                        .write_all(format!("{tag} BAD RENAME requires old and new name\r\n").as_bytes())
                        .await?;
                    continue;
                }
                let creds = state.creds.as_ref().unwrap();
                let jmap = state.jmap.as_ref().unwrap();
                match resolve_mailbox(&client, creds, jmap, &tokens[0]).await {
                    Ok(Some(target)) => {
                        if target.account_read_only {
                            transport
                                .write_all(
                                    format!("{tag} NO Mailbox is read-only\r\n").as_bytes(),
                                )
                                .await?;
                            continue;
                        }
                        let new_folder_name = match parse_shared_mailbox_path(&tokens[1]) {
                            ParsedImapPath::Primary { folder } => folder,
                            ParsedImapPath::Shared { folder, .. } => folder,
                            _ => tokens[1].clone(),
                        };
                        match client
                            .mailbox_rename(
                                creds,
                                Some(&jmap.api_url),
                                &target.account_id,
                                &target.mailbox.id,
                                &new_folder_name,
                            )
                            .await
                        {
                            Ok(()) => {
                                transport
                                    .write_all(format!("{tag} OK RENAME completed\r\n").as_bytes())
                                    .await?;
                            }
                            Err(e) => {
                                transport
                                    .write_all(format!("{tag} NO RENAME failed: {e}\r\n").as_bytes())
                                    .await?;
                            }
                        }
                    }
                    Ok(None) => {
                        transport
                            .write_all(format!("{tag} NO Mailbox not found\r\n").as_bytes())
                            .await?;
                    }
                    Err(e) => {
                        transport
                            .write_all(format!("{tag} NO RENAME failed: {e}\r\n").as_bytes())
                            .await?;
                    }
                }
            }
            "FETCH" => {
                if !ensure_selected(&state, &tag, &mut transport).await? {
                    continue;
                }
                let (seq_set_raw, items_raw) = match split_first_token(args) {
                    Some(pair) => pair,
                    None => {
                        transport
                            .write_all(format!("{tag} BAD FETCH requires sequence set and items\r\n").as_bytes())
                            .await?;
                        continue;
                    }
                };
                handle_fetch(
                    &client,
                    &mut state,
                    &mut transport,
                    &tag,
                    is_uid,
                    seq_set_raw,
                    items_raw.trim(),
                )
                .await?;
            }
            "SEARCH" => {
                if !ensure_selected(&state, &tag, &mut transport).await? {
                    continue;
                }
                handle_search(&client, &state, &mut transport, &tag, is_uid, args).await?;
            }
            "STORE" => {
                if !ensure_selected(&state, &tag, &mut transport).await? {
                    continue;
                }
                if state.selected.as_ref().unwrap().read_only {
                    transport
                        .write_all(format!("{tag} NO Mailbox is read-only\r\n").as_bytes())
                        .await?;
                    continue;
                }
                handle_store(&client, &mut state, &mut transport, &tag, is_uid, args).await?;
            }
            "COPY" => {
                if !ensure_selected(&state, &tag, &mut transport).await? {
                    continue;
                }
                handle_copy_or_move(&client, &mut state, &mut transport, &tag, is_uid, args, false)
                    .await?;
            }
            "MOVE" => {
                if !ensure_selected(&state, &tag, &mut transport).await? {
                    continue;
                }
                if state.selected.as_ref().unwrap().read_only {
                    transport
                        .write_all(format!("{tag} NO Mailbox is read-only\r\n").as_bytes())
                        .await?;
                    continue;
                }
                handle_copy_or_move(&client, &mut state, &mut transport, &tag, is_uid, args, true)
                    .await?;
            }
            "APPEND" => {
                if !ensure_authed(&state, &tag, &mut transport).await? {
                    continue;
                }
                handle_append(&client, &mut state, &mut transport, &tag, args).await?;
            }
            "EXPUNGE" => {
                if !ensure_selected(&state, &tag, &mut transport).await? {
                    continue;
                }
                if state.selected.as_ref().unwrap().read_only {
                    transport
                        .write_all(format!("{tag} NO Mailbox is read-only\r\n").as_bytes())
                        .await?;
                    continue;
                }
                handle_expunge(&client, &mut state, &mut transport, &tag).await?;
            }
            "IDLE" => {
                if !ensure_authed(&state, &tag, &mut transport).await? {
                    continue;
                }
                if !handle_idle(&client, &mut state, &mut transport, &tag).await? {
                    break;
                }
            }
            "CLOSE" | "UNSELECT" => {
                if !ensure_selected(&state, &tag, &mut transport).await? {
                    continue;
                }
                if cmd == "CLOSE" && !state.selected.as_ref().unwrap().read_only {
                    let sel_ref = state.selected.as_ref().unwrap();
                    let sel_account_id = sel_ref.account_id.clone();
                    let deleted_ids: Vec<String> = sel_ref
                        .entries
                        .iter()
                        .filter(|e| e.deleted)
                        .map(|e| e.meta.id.clone())
                        .collect();
                    if !deleted_ids.is_empty() {
                        let creds = state.creds.as_ref().unwrap();
                        let jmap = state.jmap.as_ref().unwrap();
                        let _ = client
                            .email_destroy(creds, Some(&jmap.api_url), &sel_account_id, &deleted_ids)
                            .await;
                    }
                }
                state.selected = None;
                transport
                    .write_all(format!("{tag} OK {cmd} completed\r\n").as_bytes())
                    .await?;
            }
            _ => {
                transport
                    .write_all(format!("{tag} BAD Unsupported command {cmd}\r\n").as_bytes())
                    .await?;
            }
        }
    }

    Ok(())
}

fn capabilities_str(is_tls: bool) -> &'static str {
    if is_tls {
        "IMAP4rev1 IMAP4rev2 AUTH=PLAIN IDLE MOVE NAMESPACE UIDPLUS LITERAL+"
    } else {
        "IMAP4rev1 IMAP4rev2 STARTTLS LOGINDISABLED"
    }
}

async fn ensure_authed(
    state: &ImapSessionState,
    tag: &str,
    transport: &mut LineTransport,
) -> io::Result<bool> {
    if state.creds.is_none() || state.jmap.is_none() {
        transport
            .write_all(format!("{tag} NO Authentication required\r\n").as_bytes())
            .await?;
        return Ok(false);
    }
    Ok(true)
}

async fn ensure_selected(
    state: &ImapSessionState,
    tag: &str,
    transport: &mut LineTransport,
) -> io::Result<bool> {
    if !ensure_authed(state, tag, transport).await? {
        return Ok(false);
    }
    if state.selected.is_none() {
        transport
            .write_all(format!("{tag} NO No mailbox selected\r\n").as_bytes())
            .await?;
        return Ok(false);
    }
    Ok(true)
}

fn jmap_mailbox_to_imap_name(mbx: &JmapMailbox) -> String {
    match mbx.role.as_deref().or(Some(mbx.id.as_str())) {
        Some("inbox") => "INBOX".to_string(),
        Some("sent") => "Sent".to_string(),
        Some("draft") | Some("drafts") => "Drafts".to_string(),
        Some("trash") | Some("trashed") => "Trash".to_string(),
        Some("junk") | Some("spam") => "Junk".to_string(),
        Some("archive") | Some("archived") => "Archive".to_string(),
        _ => {
            if mbx.name.eq_ignore_ascii_case("inbox") {
                "INBOX".to_string()
            } else {
                mbx.name.clone()
            }
        }
    }
}

fn jmap_mailbox_attrs(mbx: &JmapMailbox) -> &'static str {
    match mbx.role.as_deref().unwrap_or(mbx.id.as_str()) {
        "sent" => "\\HasNoChildren \\Sent",
        "draft" | "drafts" => "\\HasNoChildren \\Drafts",
        "trash" | "trashed" => "\\HasNoChildren \\Trash",
        "junk" | "spam" => "\\HasNoChildren \\Junk",
        "archive" | "archived" => "\\HasNoChildren \\Archive",
        _ => "\\HasNoChildren",
    }
}

async fn resolve_mailbox(
    client: &TowerClient,
    creds: &AuthCredentials,
    jmap: &JmapSession,
    requested: &str,
) -> Result<Option<ResolvedMailboxTarget>, crate::jmap_client::TowerClientError> {
    let (account_id, account_read_only, folder_query, shared_prefix) =
        match parse_shared_mailbox_path(requested) {
            ParsedImapPath::Primary { folder } => {
                let primary_ro = jmap
                    .accounts
                    .iter()
                    .find(|a| a.id == jmap.account_id)
                    .map(|a| a.is_read_only)
                    .unwrap_or(false);
                (jmap.account_id.clone(), primary_ro, folder, None)
            }
            ParsedImapPath::Shared {
                account_key,
                folder,
            } => {
                let Some(acct) = find_shared_account(jmap, &account_key) else {
                    return Ok(None);
                };
                let label = shared_account_label(acct);
                (acct.id.clone(), acct.is_read_only, folder, Some(label))
            }
            ParsedImapPath::SharedRoot | ParsedImapPath::SharedAccountContainer { .. } => {
                return Ok(None);
            }
        };

    let (_, list) = client
        .mailbox_get(creds, Some(&jmap.api_url), &account_id)
        .await?;
    let req_lower = folder_query.trim().to_ascii_lowercase();
    for mbx in list {
        let base_imap_name = jmap_mailbox_to_imap_name(&mbx);
        if base_imap_name.to_ascii_lowercase() == req_lower
            || mbx.id.to_ascii_lowercase() == req_lower
            || mbx.name.to_ascii_lowercase() == req_lower
            || mbx
                .role
                .as_deref()
                .map(|r| r.eq_ignore_ascii_case(&req_lower))
                .unwrap_or(false)
        {
            let full_imap_name = match &shared_prefix {
                Some(label) => format!("Shared/{label}/{base_imap_name}"),
                None => base_imap_name,
            };
            return Ok(Some(ResolvedMailboxTarget {
                account_id,
                account_read_only,
                imap_name: full_imap_name,
                mailbox: mbx,
            }));
        }
    }
    Ok(None)
}

fn build_mailbox_entries_with_persistent_uids(
    state: &mut ImapSessionState,
    ordered_ids: &[String],
    mut by_id: HashMap<String, JmapEmail>,
) -> Vec<MailboxEntry> {
    let mut entries = Vec::with_capacity(ordered_ids.len());
    for id in ordered_ids {
        if let Some(email) = by_id.remove(id) {
            let uid = match email.imap_uid.filter(|&u| u > 0) {
                Some(persistent_uid) => {
                    state.uid_map.insert(email.id.clone(), persistent_uid);
                    if persistent_uid >= state.next_uid {
                        state.next_uid = persistent_uid.saturating_add(1);
                    }
                    persistent_uid
                }
                None => state.uid_for(&email.id),
            };
            entries.push(MailboxEntry {
                uid,
                meta: MailboxEntryMeta::from(email),
                deleted: false,
            });
        }
    }
    entries.sort_by_key(|e| e.uid);
    entries
}

async fn load_selected_mailbox(
    client: &TowerClient,
    creds: &AuthCredentials,
    jmap: &JmapSession,
    state: &mut ImapSessionState,
    target: &ResolvedMailboxTarget,
    read_only: bool,
) -> Result<SelectedMailbox, crate::jmap_client::TowerClientError> {
    let mbx = &target.mailbox;
    let (_, ids) = client
        .email_query_all(
            creds,
            Some(&jmap.api_url),
            &target.account_id,
            json!({ "inMailbox": mbx.id }),
            MAX_PAGINATED_MESSAGES,
        )
        .await?;

    // Fetch lightweight metadata in chunks of 100 (respecting JMAP maxObjectsInGet).
    let mut by_id: HashMap<String, JmapEmail> = HashMap::with_capacity(ids.len());
    for chunk in ids.chunks(100) {
        let (_, emails) = client
            .email_get(
                creds,
                Some(&jmap.api_url),
                &target.account_id,
                chunk,
                false,
            )
            .await?;
        for e in emails {
            by_id.insert(e.id.clone(), e);
        }
    }

    let entries = build_mailbox_entries_with_persistent_uids(state, &ids, by_id);
    let max_entry_uid = entries.iter().map(|e| e.uid).max().unwrap_or(0);
    let uid_validity = mbx.uid_validity.filter(|&v| v > 0).unwrap_or(1);
    let uid_next = mbx
        .uid_next
        .filter(|&v| v > 0)
        .unwrap_or(0)
        .max(max_entry_uid.saturating_add(1))
        .max(1);

    Ok(SelectedMailbox {
        account_id: target.account_id.clone(),
        jmap_id: mbx.id.clone(),
        imap_name: target.imap_name.clone(),
        read_only,
        uid_validity,
        uid_next,
        entries,
    })
}

enum CanonicalFetchItem {
    Uid,
    Flags,
    InternalDate,
    Rfc822Size,
    Envelope,
    FullBody { label: &'static str },
    Header { label: &'static str },
    HeaderFields { section: String, fields: Vec<String> },
    Text { label: &'static str },
}

fn deduplicate_fetch_items(raw_items: &[String]) -> (Vec<CanonicalFetchItem>, bool, bool) {
    let mut seen_keys: HashSet<String> = HashSet::new();
    let mut out: Vec<CanonicalFetchItem> = Vec::new();
    let mut mark_seen = false;
    let mut needs_body = false;

    for item in raw_items {
        let upper = item.to_ascii_uppercase();
        if upper == "RFC822"
            || upper == "BODY[]"
            || upper == "BODY[TEXT]"
            || upper == "RFC822.TEXT"
        {
            mark_seen = true;
        }
        if out.len() >= MAX_FETCH_ITEMS_PER_CMD {
            continue;
        }

        if upper == "UID" {
            if seen_keys.insert("UID".to_string()) {
                out.push(CanonicalFetchItem::Uid);
            }
        } else if upper == "FLAGS" {
            if seen_keys.insert("FLAGS".to_string()) {
                out.push(CanonicalFetchItem::Flags);
            }
        } else if upper == "INTERNALDATE" {
            if seen_keys.insert("INTERNALDATE".to_string()) {
                out.push(CanonicalFetchItem::InternalDate);
            }
        } else if upper == "RFC822.SIZE" {
            if seen_keys.insert("RFC822.SIZE".to_string()) {
                out.push(CanonicalFetchItem::Rfc822Size);
            }
        } else if upper == "ENVELOPE" {
            if seen_keys.insert("ENVELOPE".to_string()) {
                out.push(CanonicalFetchItem::Envelope);
            }
        } else if upper == "RFC822" || upper == "BODY[]" || upper == "BODY.PEEK[]" {
            needs_body = true;
            if seen_keys.insert("FULL_BODY".to_string()) {
                let label = if upper == "RFC822" { "RFC822" } else { "BODY[]" };
                out.push(CanonicalFetchItem::FullBody { label });
            }
        } else if upper == "BODY[HEADER]"
            || upper == "BODY.PEEK[HEADER]"
            || upper == "RFC822.HEADER"
        {
            needs_body = true;
            if seen_keys.insert("HEADER".to_string()) {
                let label = if upper == "RFC822.HEADER" {
                    "RFC822.HEADER"
                } else {
                    "BODY[HEADER]"
                };
                out.push(CanonicalFetchItem::Header { label });
            }
        } else if upper.starts_with("BODY[HEADER.FIELDS")
            || upper.starts_with("BODY.PEEK[HEADER.FIELDS")
        {
            needs_body = true;
            let fields = extract_header_fields_list(&upper);
            let mut key_fields = fields.clone();
            key_fields.sort();
            key_fields.dedup();
            let key = format!("HEADER.FIELDS:{}", key_fields.join(","));
            if seen_keys.insert(key) {
                let section = item
                    .find('[')
                    .map(|p| item[p..].to_string())
                    .unwrap_or_else(|| "[HEADER.FIELDS ()]".to_string());
                out.push(CanonicalFetchItem::HeaderFields { section, fields });
            }
        } else if upper == "BODY[TEXT]"
            || upper == "BODY.PEEK[TEXT]"
            || upper == "RFC822.TEXT"
        {
            needs_body = true;
            if seen_keys.insert("TEXT".to_string()) {
                let label = if upper == "RFC822.TEXT" {
                    "RFC822.TEXT"
                } else {
                    "BODY[TEXT]"
                };
                out.push(CanonicalFetchItem::Text { label });
            }
        }
    }

    (out, mark_seen, needs_body)
}

async fn handle_fetch(
    client: &TowerClient,
    state: &mut ImapSessionState,
    transport: &mut LineTransport,
    tag: &str,
    is_uid: bool,
    seq_set_raw: &str,
    items_raw: &str,
) -> io::Result<()> {
    let raw_items = parse_fetch_items(items_raw);
    let (items, mark_seen_cmd, needs_body) = deduplicate_fetch_items(&raw_items);
    let sel = state.selected.as_mut().unwrap();
    let indices = match_sequence_indices(&sel.entries, seq_set_raw, is_uid);

    let creds = state.creds.as_ref().unwrap().clone();
    let jmap = state.jmap.as_ref().unwrap().clone();
    let read_only = sel.read_only;

    let has_uid_item = items
        .iter()
        .any(|it| matches!(it, CanonicalFetchItem::Uid));
    let mut total_response_bytes: usize = 0;

    for chunk in indices.chunks(FETCH_BODY_BATCH_SIZE) {
        // Always fetch body content on-demand from JMAP under current credentials so revoked
        // credentials immediately fail and full bodies are never retained in selection state.
        let mut fetched_bodies: HashMap<String, JmapEmail> = HashMap::new();
        if needs_body && !chunk.is_empty() {
            let chunk_ids: Vec<String> = chunk
                .iter()
                .map(|&idx| sel.entries[idx].meta.id.clone())
                .collect();
            match client
                .email_get(&creds, Some(&jmap.api_url), &sel.account_id, &chunk_ids, true)
                .await
            {
                Ok((_, emails)) => {
                    for email in emails {
                        fetched_bodies.insert(email.id.clone(), email);
                    }
                }
                Err(err) => {
                    transport
                        .write_all(format!("{tag} NO FETCH failed: {err}\r\n").as_bytes())
                        .await?;
                    return Ok(());
                }
            }
        }

        for &idx in chunk {
            let seq_num = idx + 1;
            let entry = &mut sel.entries[idx];
            let raw_rfc822: Option<String> = if needs_body {
                match fetched_bodies.get(&entry.meta.id) {
                    Some(email) => Some(render_jmap_email_rfc822(email)),
                    None => {
                        transport
                            .write_all(
                                format!("{tag} NO FETCH failed: message no longer accessible\r\n")
                                    .as_bytes(),
                            )
                            .await?;
                        return Ok(());
                    }
                }
            } else {
                None
            };

            let prefix = format!("* {seq_num} FETCH (");
            let mut msg_bytes = prefix.len() + 3; // ")\r\n"
            let mut part_count = 0usize;

            // Pre-build small metadata pieces and measure literal payloads without cloning raw body.
            enum FetchSegment<'a> {
                Inline(String),
                Literal { header: String, payload: &'a [u8] },
            }

            let mut segments: Vec<FetchSegment<'_>> = Vec::with_capacity(items.len() + 1);
            if is_uid && !has_uid_item {
                let s = format!("UID {}", entry.uid);
                msg_bytes = msg_bytes.saturating_add(s.len());
                part_count += 1;
                segments.push(FetchSegment::Inline(s));
            }

            let raw_ref = raw_rfc822.as_deref().unwrap_or("");
            for item in &items {
                if part_count > 0 {
                    msg_bytes = msg_bytes.saturating_add(1);
                }
                match item {
                    CanonicalFetchItem::Uid => {
                        let s = format!("UID {}", entry.uid);
                        msg_bytes = msg_bytes.saturating_add(s.len());
                        segments.push(FetchSegment::Inline(s));
                    }
                    CanonicalFetchItem::Flags => {
                        let s = format!("FLAGS ({})", format_entry_flags(entry));
                        msg_bytes = msg_bytes.saturating_add(s.len());
                        segments.push(FetchSegment::Inline(s));
                    }
                    CanonicalFetchItem::InternalDate => {
                        let s = format!(
                            "INTERNALDATE {}",
                            quote_imap(&format_internaldate(&entry.meta.received_at))
                        );
                        msg_bytes = msg_bytes.saturating_add(s.len());
                        segments.push(FetchSegment::Inline(s));
                    }
                    CanonicalFetchItem::Rfc822Size => {
                        let sz = if needs_body {
                            (raw_ref.len() as u64).max(entry.meta.size)
                        } else {
                            entry.meta.size
                        };
                        let s = format!("RFC822.SIZE {sz}");
                        msg_bytes = msg_bytes.saturating_add(s.len());
                        segments.push(FetchSegment::Inline(s));
                    }
                    CanonicalFetchItem::Envelope => {
                        let s = format!("ENVELOPE {}", format_envelope(&entry.meta));
                        msg_bytes = msg_bytes.saturating_add(s.len());
                        segments.push(FetchSegment::Inline(s));
                    }
                    CanonicalFetchItem::FullBody { label } => {
                        let payload = raw_ref.as_bytes();
                        let header = format!("{label} {{{}}}\r\n", payload.len());
                        msg_bytes = msg_bytes
                            .saturating_add(header.len())
                            .saturating_add(payload.len());
                        segments.push(FetchSegment::Literal { header, payload });
                    }
                    CanonicalFetchItem::Header { label } => {
                        let (hdrs, _) = split_rfc822_header_body(raw_ref);
                        let payload = hdrs.as_bytes();
                        let header = format!("{label} {{{}}}\r\n", payload.len());
                        msg_bytes = msg_bytes
                            .saturating_add(header.len())
                            .saturating_add(payload.len());
                        segments.push(FetchSegment::Literal { header, payload });
                    }
                    CanonicalFetchItem::HeaderFields { section, fields } => {
                        let (hdrs, _) = split_rfc822_header_body(raw_ref);
                        let filtered = filter_headers(hdrs, fields);
                        let s = format!("BODY{section} {{{}}}\r\n{filtered}", filtered.len());
                        msg_bytes = msg_bytes.saturating_add(s.len());
                        segments.push(FetchSegment::Inline(s));
                    }
                    CanonicalFetchItem::Text { label } => {
                        let (_, body) = split_rfc822_header_body(raw_ref);
                        let payload = body.as_bytes();
                        let header = format!("{label} {{{}}}\r\n", payload.len());
                        msg_bytes = msg_bytes
                            .saturating_add(header.len())
                            .saturating_add(payload.len());
                        segments.push(FetchSegment::Literal { header, payload });
                    }
                }
                part_count += 1;
            }

            if total_response_bytes.saturating_add(msg_bytes) > MAX_FETCH_RESPONSE_BYTES {
                transport
                    .write_all(
                        format!(
                            "{tag} NO [TOOBIG] FETCH response exceeds maximum size ({MAX_FETCH_RESPONSE_BYTES} bytes)\r\n"
                        )
                        .as_bytes(),
                    )
                    .await?;
                return Ok(());
            }
            total_response_bytes = total_response_bytes.saturating_add(msg_bytes);

            if mark_seen_cmd
                && !read_only
                && !entry.meta.keywords.get("$seen").copied().unwrap_or(false)
            {
                entry.meta.keywords.insert("$seen".to_string(), true);
                let mut upd = serde_json::Map::new();
                upd.insert(entry.meta.id.clone(), json!({ "keywords/$seen": true }));
                let _ = client
                    .email_update(
                        &creds,
                        Some(&jmap.api_url),
                        &sel.account_id,
                        Value::Object(upd),
                    )
                    .await;
            }

            // Stream FETCH response segments directly to transport without duplicating body bytes.
            transport.write_all(prefix.as_bytes()).await?;
            for (i, seg) in segments.iter().enumerate() {
                if i > 0 {
                    transport.write_all(b" ").await?;
                }
                match seg {
                    FetchSegment::Inline(s) => transport.write_all(s.as_bytes()).await?,
                    FetchSegment::Literal { header, payload } => {
                        transport.write_all(header.as_bytes()).await?;
                        transport.write_all(payload).await?;
                    }
                }
            }
            transport.write_all(b")\r\n").await?;
        }
    }

    transport
        .write_all(format!("{tag} OK FETCH completed\r\n").as_bytes())
        .await
}

async fn handle_search(
    client: &TowerClient,
    state: &ImapSessionState,
    transport: &mut LineTransport,
    tag: &str,
    is_uid: bool,
    args: &str,
) -> io::Result<()> {
    let sel = state.selected.as_ref().unwrap();
    let tokens = parse_imap_tokens(args);
    let needs_body = tokens
        .iter()
        .any(|t| t.eq_ignore_ascii_case("TEXT") || t.eq_ignore_ascii_case("BODY"));

    let mut fetched_bodies: HashMap<String, JmapEmail> = HashMap::new();
    if needs_body && !sel.entries.is_empty() {
        let creds = state.creds.as_ref().unwrap();
        let jmap = state.jmap.as_ref().unwrap();
        let ids: Vec<String> = sel.entries.iter().map(|e| e.meta.id.clone()).collect();
        for chunk in ids.chunks(50) {
            match client
                .email_get(creds, Some(&jmap.api_url), &sel.account_id, chunk, true)
                .await
            {
                Ok((_, emails)) => {
                    for email in emails {
                        fetched_bodies.insert(email.id.clone(), email);
                    }
                }
                Err(err) => {
                    transport
                        .write_all(format!("{tag} NO SEARCH failed: {err}\r\n").as_bytes())
                        .await?;
                    return Ok(());
                }
            }
        }
    }

    let mut matches = Vec::new();
    for (idx, entry) in sel.entries.iter().enumerate() {
        let full_email = fetched_bodies.get(&entry.meta.id);
        if entry_matches_search(entry, full_email, &tokens) {
            let num = if is_uid { entry.uid } else { (idx + 1) as u32 };
            matches.push(num.to_string());
        }
    }

    let line = if matches.is_empty() {
        format!("* SEARCH\r\n{tag} OK SEARCH completed\r\n")
    } else {
        format!("* SEARCH {}\r\n{tag} OK SEARCH completed\r\n", matches.join(" "))
    };
    transport.write_all(line.as_bytes()).await
}

fn entry_matches_search(
    entry: &MailboxEntry,
    full_email: Option<&JmapEmail>,
    tokens: &[String],
) -> bool {
    let mut i = 0;
    while i < tokens.len() {
        let key = tokens[i].to_ascii_uppercase();
        match key.as_str() {
            "CHARSET" => {
                i += 2;
                continue;
            }
            "ALL" => {
                i += 1;
            }
            "SEEN" => {
                if !entry.meta.keywords.get("$seen").copied().unwrap_or(false) {
                    return false;
                }
                i += 1;
            }
            "UNSEEN" => {
                if entry.meta.keywords.get("$seen").copied().unwrap_or(false) {
                    return false;
                }
                i += 1;
            }
            "FLAGGED" => {
                if !entry
                    .meta
                    .keywords
                    .get("$flagged")
                    .copied()
                    .unwrap_or(false)
                {
                    return false;
                }
                i += 1;
            }
            "UNFLAGGED" => {
                if entry
                    .meta
                    .keywords
                    .get("$flagged")
                    .copied()
                    .unwrap_or(false)
                {
                    return false;
                }
                i += 1;
            }
            "DRAFT" => {
                if !entry.meta.keywords.get("$draft").copied().unwrap_or(false) {
                    return false;
                }
                i += 1;
            }
            "ANSWERED" => {
                if !entry
                    .meta
                    .keywords
                    .get("$answered")
                    .copied()
                    .unwrap_or(false)
                {
                    return false;
                }
                i += 1;
            }
            "DELETED" => {
                if !entry.deleted {
                    return false;
                }
                i += 1;
            }
            "SUBJECT" => {
                let needle = tokens
                    .get(i + 1)
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_default();
                if !entry.meta.subject.to_ascii_lowercase().contains(&needle) {
                    return false;
                }
                i += 2;
            }
            "FROM" => {
                let needle = tokens
                    .get(i + 1)
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_default();
                let matched = entry.meta.from.iter().any(|a| {
                    a.email.to_ascii_lowercase().contains(&needle)
                        || a.name
                            .as_deref()
                            .map(|n| n.to_ascii_lowercase().contains(&needle))
                            .unwrap_or(false)
                });
                if !matched {
                    return false;
                }
                i += 2;
            }
            "TO" => {
                let needle = tokens
                    .get(i + 1)
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_default();
                let matched = entry
                    .meta
                    .to
                    .iter()
                    .any(|a| a.email.to_ascii_lowercase().contains(&needle));
                if !matched {
                    return false;
                }
                i += 2;
            }
            "TEXT" | "BODY" => {
                let needle = tokens
                    .get(i + 1)
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_default();
                let raw = full_email
                    .map(|em| render_jmap_email_rfc822(em).to_ascii_lowercase())
                    .unwrap_or_default();
                if !raw.contains(&needle) {
                    return false;
                }
                i += 2;
            }
            _ => {
                i += 1;
            }
        }
    }
    true
}

async fn handle_store(
    client: &TowerClient,
    state: &mut ImapSessionState,
    transport: &mut LineTransport,
    tag: &str,
    is_uid: bool,
    args: &str,
) -> io::Result<()> {
    let (seq_set_raw, rest) = match split_first_token(args) {
        Some(p) => p,
        None => {
            transport
                .write_all(format!("{tag} BAD STORE requires sequence set, mode, and flags\r\n").as_bytes())
                .await?;
            return Ok(());
        }
    };
    let (mode_raw, flags_raw) = match split_first_token(rest) {
        Some(p) => p,
        None => {
            transport
                .write_all(format!("{tag} BAD STORE requires mode and flags\r\n").as_bytes())
                .await?;
            return Ok(());
        }
    };

    let mode_upper = mode_raw.to_ascii_uppercase();
    let silent = mode_upper.ends_with(".SILENT");
    let action = if mode_upper.starts_with("+FLAGS") {
        "add"
    } else if mode_upper.starts_with("-FLAGS") {
        "remove"
    } else if mode_upper.starts_with("FLAGS") {
        "replace"
    } else {
        transport
            .write_all(format!("{tag} BAD Unsupported STORE mode {mode_raw}\r\n").as_bytes())
            .await?;
        return Ok(());
    };

    let flag_list: Vec<String> = flags_raw
        .trim()
        .trim_start_matches('(')
        .trim_end_matches(')')
        .split_whitespace()
        .map(ToString::to_string)
        .collect();

    let creds = state.creds.as_ref().unwrap().clone();
    let jmap = state.jmap.as_ref().unwrap().clone();
    let sel = state.selected.as_mut().unwrap();
    let indices = match_sequence_indices(&sel.entries, seq_set_raw, is_uid);

    let mut jmap_updates = serde_json::Map::new();
    let mut responses = String::new();

    for idx in indices {
        let entry = &mut sel.entries[idx];
        if action == "replace" {
            entry.meta.keywords.clear();
            entry.deleted = false;
        }
        for flag in &flag_list {
            let fl = flag.to_ascii_lowercase();
            let set_val = action != "remove";
            match fl.as_str() {
                "\\seen" => {
                    if set_val {
                        entry.meta.keywords.insert("$seen".to_string(), true);
                    } else {
                        entry.meta.keywords.remove("$seen");
                    }
                }
                "\\flagged" => {
                    if set_val {
                        entry.meta.keywords.insert("$flagged".to_string(), true);
                    } else {
                        entry.meta.keywords.remove("$flagged");
                    }
                }
                "\\draft" => {
                    if set_val {
                        entry.meta.keywords.insert("$draft".to_string(), true);
                    } else {
                        entry.meta.keywords.remove("$draft");
                    }
                }
                "\\answered" => {
                    if set_val {
                        entry.meta.keywords.insert("$answered".to_string(), true);
                    } else {
                        entry.meta.keywords.remove("$answered");
                    }
                }
                "\\deleted" => {
                    entry.deleted = set_val;
                }
                _ => {}
            }
        }

        let mut kw_obj = serde_json::Map::new();
        for (k, &v) in &entry.meta.keywords {
            if v {
                kw_obj.insert(k.clone(), Value::Bool(true));
            }
        }
        jmap_updates.insert(
            entry.meta.id.clone(),
            json!({ "keywords": Value::Object(kw_obj) }),
        );

        if !silent {
            let seq = idx + 1;
            responses.push_str(&format!(
                "* {seq} FETCH (UID {} FLAGS ({}))\r\n",
                entry.uid,
                format_entry_flags(entry)
            ));
        }
    }

    if !jmap_updates.is_empty() {
        if let Err(e) = client
            .email_update(
                &creds,
                Some(&jmap.api_url),
                &sel.account_id,
                Value::Object(jmap_updates),
            )
            .await
        {
            transport
                .write_all(format!("{tag} NO STORE failed: {e}\r\n").as_bytes())
                .await?;
            return Ok(());
        }
    }

    responses.push_str(&format!("{tag} OK STORE completed\r\n"));
    transport.write_all(responses.as_bytes()).await
}

async fn handle_copy_or_move(
    client: &TowerClient,
    state: &mut ImapSessionState,
    transport: &mut LineTransport,
    tag: &str,
    is_uid: bool,
    args: &str,
    is_move: bool,
) -> io::Result<()> {
    let verb = if is_move { "MOVE" } else { "COPY" };
    let (seq_set_raw, dest_raw) = match split_first_token(args) {
        Some(p) => p,
        None => {
            transport
                .write_all(format!("{tag} BAD {verb} requires sequence set and mailbox\r\n").as_bytes())
                .await?;
            return Ok(());
        }
    };
    let dest_tokens = parse_imap_tokens(dest_raw);
    let dest_name = dest_tokens.first().cloned().unwrap_or_default();

    let creds = state.creds.as_ref().unwrap().clone();
    let jmap = state.jmap.as_ref().unwrap().clone();
    let dest_target = match resolve_mailbox(client, &creds, &jmap, &dest_name).await {
        Ok(Some(m)) => m,
        Ok(None) => {
            transport
                .write_all(format!("{tag} NO [TRYCREATE] Destination mailbox not found\r\n").as_bytes())
                .await?;
            return Ok(());
        }
        Err(e) => {
            transport
                .write_all(format!("{tag} NO {verb} failed: {e}\r\n").as_bytes())
                .await?;
            return Ok(());
        }
    };
    if dest_target.account_read_only {
        transport
            .write_all(format!("{tag} NO Destination mailbox is read-only\r\n").as_bytes())
            .await?;
        return Ok(());
    }

    let sel = state.selected.as_mut().unwrap();
    let src_account_id = sel.account_id.clone();
    let dest_account_id = dest_target.account_id.clone();
    let dest_mbx = dest_target.mailbox;
    let indices = match_sequence_indices(&sel.entries, seq_set_raw, is_uid);

    if is_move && src_account_id == dest_account_id {
        let mut updates = serde_json::Map::new();
        let mut mbox_map = serde_json::Map::new();
        mbox_map.insert(dest_mbx.id.clone(), Value::Bool(true));
        let mbox_val = Value::Object(mbox_map);

        for &idx in &indices {
            updates.insert(
                sel.entries[idx].meta.id.clone(),
                json!({ "mailboxIds": mbox_val }),
            );
        }
        if !updates.is_empty() {
            if let Err(e) = client
                .email_update(
                    &creds,
                    Some(&jmap.api_url),
                    &src_account_id,
                    Value::Object(updates),
                )
                .await
            {
                transport
                    .write_all(format!("{tag} NO MOVE failed: {e}\r\n").as_bytes())
                    .await?;
                return Ok(());
            }
        }

        let mut out = String::new();
        // Remove in descending index order so indices stay valid, emitting EXPUNGE per message
        let mut sorted = indices;
        sorted.sort_unstable_by(|a, b| b.cmp(a));
        for idx in sorted {
            sel.entries.remove(idx);
            out.push_str(&format!("* {} EXPUNGE\r\n", idx + 1));
        }
        out.push_str(&format!("{tag} OK MOVE completed\r\n"));
        transport.write_all(out.as_bytes()).await
    } else if src_account_id != dest_account_id {
        // Cross-account COPY or MOVE via JMAP Email/copy
        let copy_ids: Vec<String> = indices
            .iter()
            .map(|&idx| sel.entries[idx].meta.id.clone())
            .collect();
        if !copy_ids.is_empty() {
            if let Err(e) = client
                .email_copy(
                    &creds,
                    Some(&jmap.api_url),
                    &src_account_id,
                    &dest_account_id,
                    &dest_mbx.id,
                    &copy_ids,
                    is_move,
                )
                .await
            {
                transport
                    .write_all(format!("{tag} NO {verb} failed: {e}\r\n").as_bytes())
                    .await?;
                return Ok(());
            }
        }
        let mut out = String::new();
        if is_move {
            let mut sorted = indices;
            sorted.sort_unstable_by(|a, b| b.cmp(a));
            for idx in sorted {
                sel.entries.remove(idx);
                out.push_str(&format!("* {} EXPUNGE\r\n", idx + 1));
            }
        }
        out.push_str(&format!("{tag} OK {verb} completed\r\n"));
        transport.write_all(out.as_bytes()).await
    } else {
        let copy_ids: Vec<String> = indices
            .iter()
            .map(|&idx| sel.entries[idx].meta.id.clone())
            .collect();
        if !copy_ids.is_empty() {
            // Prefer JMAP Email/copy; fall back to Email/get + Email/set create for legacy mocks
            let copied_via_jmap = client
                .email_copy(
                    &creds,
                    Some(&jmap.api_url),
                    &src_account_id,
                    &dest_account_id,
                    &dest_mbx.id,
                    &copy_ids,
                    false,
                )
                .await;
            if let Err(err) = copied_via_jmap {
                let err_str = err.to_string();
                if err_str.contains("unknownMethod") {
                    let fetched_by_id: HashMap<String, JmapEmail> = match client
                        .email_get(&creds, Some(&jmap.api_url), &src_account_id, &copy_ids, true)
                        .await
                    {
                        Ok((_, list)) => list.into_iter().map(|e| (e.id.clone(), e)).collect(),
                        Err(e) => {
                            transport
                                .write_all(format!("{tag} NO COPY failed: {e}\r\n").as_bytes())
                                .await?;
                            return Ok(());
                        }
                    };
                    for &idx in &indices {
                        let entry = &sel.entries[idx];
                        let Some(full_email) = fetched_by_id.get(&entry.meta.id) else {
                            transport
                                .write_all(
                                    format!("{tag} NO COPY failed: message no longer accessible\r\n")
                                        .as_bytes(),
                                )
                                .await?;
                            return Ok(());
                        };
                        let raw = render_jmap_email_rfc822(full_email);
                        if let Err(e) = client
                            .email_create_from_raw(
                                &creds,
                                Some(&jmap.api_url),
                                &dest_account_id,
                                &dest_mbx.id,
                                entry.meta.keywords.clone(),
                                raw.as_bytes(),
                                Some(&entry.meta.received_at),
                            )
                            .await
                        {
                            transport
                                .write_all(format!("{tag} NO COPY failed: {e}\r\n").as_bytes())
                                .await?;
                            return Ok(());
                        }
                    }
                } else {
                    transport
                        .write_all(format!("{tag} NO COPY failed: {err}\r\n").as_bytes())
                        .await?;
                    return Ok(());
                }
            }
        }
        transport
            .write_all(format!("{tag} OK COPY completed\r\n").as_bytes())
            .await
    }
}

async fn handle_append(
    client: &TowerClient,
    state: &mut ImapSessionState,
    transport: &mut LineTransport,
    tag: &str,
    args: &str,
) -> io::Result<()> {
    let (mbx_name, mut rest) = split_mailbox_and_rest(args);
    rest = rest.trim();

    let mut keywords = HashMap::new();
    if rest.starts_with('(') {
        if let Some(close) = rest.find(')') {
            let flags_str = &rest[1..close];
            for f in flags_str.split_whitespace() {
                match f.to_ascii_lowercase().as_str() {
                    "\\seen" => {
                        keywords.insert("$seen".to_string(), true);
                    }
                    "\\flagged" => {
                        keywords.insert("$flagged".to_string(), true);
                    }
                    "\\draft" => {
                        keywords.insert("$draft".to_string(), true);
                    }
                    "\\answered" => {
                        keywords.insert("$answered".to_string(), true);
                    }
                    _ => {}
                }
            }
            rest = rest[close + 1..].trim();
        }
    }

    let mut received_at: Option<String> = None;
    if rest.starts_with('"') {
        if let Some(end_q) = rest[1..].find('"') {
            received_at = Some(rest[1..1 + end_q].to_string());
            rest = rest[2 + end_q..].trim();
        }
    }

    // Parse literal `{N}` or `{N+}`
    let (literal_size, non_sync) = match parse_literal_spec(rest) {
        Some(v) => v,
        None => {
            transport
                .write_all(format!("{tag} BAD APPEND requires literal {{N}}\r\n").as_bytes())
                .await?;
            return Ok(());
        }
    };

    if literal_size > MAX_IMAP_APPEND_BYTES {
        transport
            .write_all(
                format!(
                    "{tag} NO [TOOBIG] Message exceeds maximum size ({MAX_IMAP_APPEND_BYTES} bytes)\r\n"
                )
                .as_bytes(),
            )
            .await?;
        return Ok(());
    }

    let budget = global_append_literal_budget();
    let budget_permit = match acquire_append_literal_budget(
        &budget,
        literal_size,
        APPEND_BUDGET_WAIT_TIMEOUT,
    )
    .await
    {
        Ok(permit) => permit,
        Err(()) => {
            transport
                .write_all(
                    format!("{tag} NO [LIMIT] Server literal memory budget busy; retry shortly\r\n")
                        .as_bytes(),
                )
                .await?;
            if non_sync {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "append literal memory budget exhausted for non-synchronizing literal",
                ));
            }
            return Ok(());
        }
    };

    if !non_sync {
        transport.write_all(b"+ Ready for literal data\r\n").await?;
    }

    let literal_bytes = transport
        .read_exact_bytes_timeout(literal_size, APPEND_LITERAL_READ_TIMEOUT)
        .await?;
    // Consume the command-terminating CRLF after the literal
    let _ = transport
        .read_line_timeout(1024, APPEND_LITERAL_READ_TIMEOUT)
        .await?;

    let creds = state.creds.as_ref().unwrap().clone();
    let jmap = state.jmap.as_ref().unwrap().clone();
    let target = match resolve_mailbox(client, &creds, &jmap, &mbx_name).await {
        Ok(Some(m)) => m,
        Ok(None) => {
            drop(literal_bytes);
            drop(budget_permit);
            transport
                .write_all(format!("{tag} NO [TRYCREATE] Mailbox not found\r\n").as_bytes())
                .await?;
            return Ok(());
        }
        Err(e) => {
            drop(literal_bytes);
            drop(budget_permit);
            transport
                .write_all(format!("{tag} NO APPEND failed: {e}\r\n").as_bytes())
                .await?;
            return Ok(());
        }
    };
    if target.account_read_only {
        drop(literal_bytes);
        drop(budget_permit);
        transport
            .write_all(format!("{tag} NO Mailbox is read-only\r\n").as_bytes())
            .await?;
        return Ok(());
    }

    let append_res = client
        .email_append_raw(
            &creds,
            Some(&jmap.api_url),
            Some(&jmap.upload_url),
            &target.account_id,
            &target.mailbox.id,
            keywords,
            &literal_bytes,
            received_at.as_deref(),
        )
        .await;
    drop(literal_bytes);
    drop(budget_permit);

    match append_res {
        Ok((new_id, persistent_uid)) => {
            let new_uid = match persistent_uid.filter(|&u| u > 0) {
                Some(u) => {
                    state.uid_map.insert(new_id.clone(), u);
                    if u >= state.next_uid {
                        state.next_uid = u.saturating_add(1);
                    }
                    u
                }
                None => state.uid_for(&new_id),
            };
            let uid_validity = target.mailbox.uid_validity.filter(|&v| v > 0).unwrap_or(1);
            let mut exists_line = String::new();
            if let Some(sel) = state.selected.as_ref() {
                if sel.account_id == target.account_id && sel.jmap_id == target.mailbox.id {
                    let read_only = sel.read_only;
                    if let Ok(reloaded) = load_selected_mailbox(
                        client,
                        &creds,
                        &jmap,
                        state,
                        &target,
                        read_only,
                    )
                    .await
                    {
                        exists_line = format!("* {} EXISTS\r\n", reloaded.entries.len());
                        state.selected = Some(reloaded);
                    }
                }
            }
            transport
                .write_all(
                    format!(
                        "{exists_line}{tag} OK [APPENDUID {uid_validity} {new_uid}] APPEND completed\r\n"
                    )
                    .as_bytes(),
                )
                .await
        }
        Err(e) => {
            transport
                .write_all(format!("{tag} NO APPEND failed: {e}\r\n").as_bytes())
                .await
        }
    }
}

async fn handle_expunge(
    client: &TowerClient,
    state: &mut ImapSessionState,
    transport: &mut LineTransport,
    tag: &str,
) -> io::Result<()> {
    let creds = state.creds.as_ref().unwrap().clone();
    let jmap = state.jmap.as_ref().unwrap().clone();
    let sel = state.selected.as_mut().unwrap();

    let deleted_ids: Vec<String> = sel
        .entries
        .iter()
        .filter(|e| e.deleted)
        .map(|e| e.meta.id.clone())
        .collect();

    if !deleted_ids.is_empty() {
        if let Err(e) = client
            .email_destroy(&creds, Some(&jmap.api_url), &sel.account_id, &deleted_ids)
            .await
        {
            transport
                .write_all(format!("{tag} NO EXPUNGE failed: {e}\r\n").as_bytes())
                .await?;
            return Ok(());
        }
    }

    let deleted_set: HashSet<String> = deleted_ids.into_iter().collect();
    let mut out = String::new();
    let mut idx = 0;
    while idx < sel.entries.len() {
        if deleted_set.contains(&sel.entries[idx].meta.id) {
            sel.entries.remove(idx);
            out.push_str(&format!("* {} EXPUNGE\r\n", idx + 1));
        } else {
            idx += 1;
        }
    }
    out.push_str(&format!("{tag} OK EXPUNGE completed\r\n"));
    transport.write_all(out.as_bytes()).await
}

fn parse_idle_poll_interval(raw: Option<&str>) -> Duration {
    let ms = raw
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|v| v.clamp(MIN_IMAP_IDLE_POLL_MS, MAX_IMAP_IDLE_POLL_MS))
        .unwrap_or(DEFAULT_IMAP_IDLE_POLL_MS);
    Duration::from_millis(ms)
}

fn idle_poll_interval() -> Duration {
    parse_idle_poll_interval(std::env::var("IMAP_IDLE_POLL_MS").ok().as_deref())
}

fn next_idle_backoff(base: Duration, consecutive_errors: u32) -> Duration {
    let base_ms = (base.as_millis() as u64).max(MIN_IMAP_IDLE_POLL_MS);
    let factor = 1u64.checked_shl(consecutive_errors.min(10)).unwrap_or(1024);
    let backed_off = base_ms.saturating_mul(factor).min(MAX_IMAP_IDLE_BACKOFF_MS);
    Duration::from_millis(backed_off.max(base_ms))
}

async fn handle_idle(
    client: &TowerClient,
    state: &mut ImapSessionState,
    transport: &mut LineTransport,
    tag: &str,
) -> io::Result<bool> {
    let creds = state.creds.as_ref().unwrap().clone();
    let jmap = state.jmap.as_ref().unwrap().clone();

    // Capture baseline state snapshot BEFORE sending "+ idling" so changes made immediately
    // after "+ idling" are never missed.
    if state.last_state_json.is_none() {
        if let Ok(Some(ev)) = client
            .fetch_events_state(&creds, Some(&jmap.event_source_url))
            .await
        {
            state.last_state_json = Some(ev.to_string());
        }
    }

    transport.write_all(b"+ idling\r\n").await?;

    let base_delay = idle_poll_interval();
    let mut current_delay = base_delay;
    let mut consecutive_errors: u32 = 0;

    let poll_sleep = tokio::time::sleep(current_delay);
    tokio::pin!(poll_sleep);
    let idle_deadline = tokio::time::sleep(IDLE_TIMEOUT);
    tokio::pin!(idle_deadline);

    loop {
        tokio::select! {
            line_res = transport.read_line(MAX_COMMAND_LINE_BYTES) => {
                match line_res? {
                    Some(line) if line.trim().eq_ignore_ascii_case("DONE") => {
                        transport.write_all(format!("{tag} OK IDLE terminated\r\n").as_bytes()).await?;
                        return Ok(true);
                    }
                    Some(_) => {
                        transport.write_all(format!("{tag} BAD Expected DONE during IDLE\r\n").as_bytes()).await?;
                        return Ok(true);
                    }
                    None => return Ok(false),
                }
            }
            _ = &mut idle_deadline => {
                let _ = transport
                    .write_all(b"* BYE Autologout; IDLE timeout\r\n")
                    .await;
                return Ok(false);
            }
            _ = &mut poll_sleep => {
                match client.fetch_events_state(&creds, Some(&jmap.event_source_url)).await {
                    Ok(Some(ev)) => {
                        consecutive_errors = 0;
                        current_delay = base_delay;
                        let s = ev.to_string();
                        let state_changed = match state.last_state_json.as_deref() {
                            Some(prev) => prev != s.as_str(),
                            None => false,
                        };
                        state.last_state_json = Some(s);

                        if state_changed {
                            if let Some(sel_snapshot) = state.selected.as_ref().map(|s| {
                                (
                                    s.account_id.clone(),
                                    s.jmap_id.clone(),
                                    s.imap_name.clone(),
                                    s.read_only,
                                    s.uid_validity,
                                    s.uid_next,
                                    s.entries.iter().map(|e| e.uid).collect::<Vec<u32>>(),
                                )
                            }) {
                                let (
                                    sel_account_id,
                                    sel_id,
                                    sel_name,
                                    read_only,
                                    uid_validity,
                                    uid_next,
                                    prev_uids,
                                ) = sel_snapshot;
                                let stub_target = ResolvedMailboxTarget {
                                    account_id: sel_account_id,
                                    account_read_only: read_only,
                                    imap_name: sel_name.clone(),
                                    mailbox: JmapMailbox {
                                        id: sel_id,
                                        name: sel_name,
                                        role: None,
                                        total_emails: 0,
                                        unread_emails: 0,
                                        uid_validity: Some(uid_validity),
                                        uid_next: Some(uid_next),
                                    },
                                };
                                match load_selected_mailbox(
                                    client,
                                    &creds,
                                    &jmap,
                                    state,
                                    &stub_target,
                                    read_only,
                                )
                                .await
                                {
                                    Ok(reloaded) => {
                                        let new_uids: Vec<u32> =
                                            reloaded.entries.iter().map(|e| e.uid).collect();
                                        let (expunge_seqs, exists_count) =
                                            compute_idle_diff(&prev_uids, &new_uids);
                                        state.selected = Some(reloaded);

                                        let mut push_out = String::new();
                                        for seq in expunge_seqs {
                                            push_out.push_str(&format!("* {seq} EXPUNGE\r\n"));
                                        }
                                        if let Some(count) = exists_count {
                                            push_out.push_str(&format!("* {count} EXISTS\r\n"));
                                        }
                                        if !push_out.is_empty() {
                                            transport.write_all(push_out.as_bytes()).await?;
                                        }
                                    }
                                    Err(err) => {
                                        debug!(error = %err, "IMAP IDLE mailbox reload failed");
                                        consecutive_errors = consecutive_errors.saturating_add(1);
                                        current_delay =
                                            next_idle_backoff(base_delay, consecutive_errors);
                                    }
                                }
                            }
                        }
                    }
                    Ok(None) => {
                        consecutive_errors = 0;
                        current_delay = base_delay;
                    }
                    Err(err) => {
                        // Never reload selected mailbox on poll errors; apply exponential backoff up to 60s.
                        debug!(error = %err, consecutive_errors, "IMAP IDLE events poll failed; backing off");
                        consecutive_errors = consecutive_errors.saturating_add(1);
                        current_delay = next_idle_backoff(base_delay, consecutive_errors);
                    }
                }
                poll_sleep.as_mut().reset(tokio::time::Instant::now() + current_delay);
            }
        }
    }
}

// ============================================================================
// Clean-room RFC 3501 / RFC 9051 Parsing & Formatting Helpers
// ============================================================================

fn split_first_token(input: &str) -> Option<(&str, &str)> {
    let trimmed = input.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.find(char::is_whitespace) {
        Some(idx) => Some((&trimmed[..idx], trimmed[idx..].trim_start())),
        None => Some((trimmed, "")),
    }
}

fn split_mailbox_and_rest(input: &str) -> (String, &str) {
    let trimmed = input.trim_start();
    if let Some(after_quote) = trimmed.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = after_quote.char_indices();
        while let Some((idx, ch)) = chars.next() {
            if ch == '\\' {
                if let Some((_, next_ch)) = chars.next() {
                    out.push(next_ch);
                }
            } else if ch == '"' {
                return (out, after_quote[idx + 1..].trim_start());
            } else {
                out.push(ch);
            }
        }
        (out, "")
    } else if let Some((tok, rest)) = split_first_token(trimmed) {
        (tok.to_string(), rest)
    } else {
        (String::new(), "")
    }
}

fn parse_imap_tokens(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = input.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
            continue;
        }
        if c == '"' {
            chars.next();
            let mut s = String::new();
            while let Some(ch) = chars.next() {
                if ch == '\\' {
                    if let Some(esc) = chars.next() {
                        s.push(esc);
                    }
                } else if ch == '"' {
                    break;
                } else {
                    s.push(ch);
                }
            }
            out.push(s);
        } else {
            let mut s = String::new();
            while let Some(&ch) = chars.peek() {
                if ch.is_whitespace() {
                    break;
                }
                s.push(ch);
                chars.next();
            }
            out.push(s);
        }
    }
    out
}

fn parse_literal_spec(s: &str) -> Option<(usize, bool)> {
    let trimmed = s.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return None;
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let (num_str, non_sync) = if let Some(stripped) = inner.strip_suffix('+') {
        (stripped, true)
    } else {
        (inner, false)
    };
    let size = num_str.parse::<usize>().ok()?;
    Some((size, non_sync))
}

fn parse_fetch_items(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    let upper = trimmed.to_ascii_uppercase();
    match upper.as_str() {
        "FAST" => {
            return vec![
                "FLAGS".to_string(),
                "INTERNALDATE".to_string(),
                "RFC822.SIZE".to_string(),
            ]
        }
        "ALL" => {
            return vec![
                "FLAGS".to_string(),
                "INTERNALDATE".to_string(),
                "RFC822.SIZE".to_string(),
                "ENVELOPE".to_string(),
            ]
        }
        "FULL" => {
            return vec![
                "FLAGS".to_string(),
                "INTERNALDATE".to_string(),
                "RFC822.SIZE".to_string(),
                "ENVELOPE".to_string(),
                "BODY[]".to_string(),
            ]
        }
        _ => {}
    }

    let inner = if trimmed.starts_with('(') && trimmed.ends_with(')') {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };

    let mut items = Vec::new();
    let mut cur = String::new();
    let mut bracket_depth = 0usize;
    let mut paren_depth = 0usize;

    for ch in inner.chars() {
        match ch {
            '[' => {
                bracket_depth += 1;
                cur.push(ch);
            }
            ']' => {
                bracket_depth = bracket_depth.saturating_sub(1);
                cur.push(ch);
            }
            '(' => {
                paren_depth += 1;
                cur.push(ch);
            }
            ')' => {
                paren_depth = paren_depth.saturating_sub(1);
                cur.push(ch);
            }
            c if c.is_whitespace() && bracket_depth == 0 && paren_depth == 0 => {
                if !cur.is_empty() {
                    items.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        items.push(cur);
    }
    items
}

fn match_sequence_indices(entries: &[MailboxEntry], set_raw: &str, is_uid: bool) -> Vec<usize> {
    if entries.is_empty() {
        return Vec::new();
    }
    let max_val: u32 = if is_uid {
        entries.iter().map(|e| e.uid).max().unwrap_or(1)
    } else {
        entries.len() as u32
    };

    let mut ranges: Vec<(u32, u32)> = Vec::new();
    for part in set_raw.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((a, b)) = p.split_once(':') {
            let start = if a == "*" {
                max_val
            } else {
                a.parse::<u32>().unwrap_or(1)
            };
            let end = if b == "*" {
                max_val
            } else {
                b.parse::<u32>().unwrap_or(max_val)
            };
            ranges.push((start.min(end), start.max(end)));
        } else {
            let val = if p == "*" {
                max_val
            } else {
                p.parse::<u32>().unwrap_or(0)
            };
            if val > 0 {
                ranges.push((val, val));
            }
        }
    }

    let mut out = Vec::new();
    for (idx, entry) in entries.iter().enumerate() {
        let num = if is_uid { entry.uid } else { (idx + 1) as u32 };
        if ranges.iter().any(|&(lo, hi)| num >= lo && num <= hi) {
            out.push(idx);
        }
    }
    out
}

fn format_entry_flags(entry: &MailboxEntry) -> String {
    let mut flags = Vec::new();
    if entry.meta.keywords.get("$seen").copied().unwrap_or(false) {
        flags.push("\\Seen");
    }
    if entry
        .meta
        .keywords
        .get("$flagged")
        .copied()
        .unwrap_or(false)
    {
        flags.push("\\Flagged");
    }
    if entry
        .meta
        .keywords
        .get("$answered")
        .copied()
        .unwrap_or(false)
    {
        flags.push("\\Answered");
    }
    if entry.meta.keywords.get("$draft").copied().unwrap_or(false) {
        flags.push("\\Draft");
    }
    if entry.deleted {
        flags.push("\\Deleted");
    }
    flags.join(" ")
}

fn quote_imap(s: &str) -> String {
    // Strip NUL and normalize CR/LF and other control characters so untrusted inbound fields
    // can never corrupt IMAP quoted-string response framing.
    let mut escaped = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\0' => {}
            '\r' | '\n' => escaped.push(' '),
            c if c.is_control() => escaped.push(' '),
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            c => escaped.push(c),
        }
    }
    format!("\"{escaped}\"")
}

fn format_internaldate(iso: &str) -> String {
    // Convert YYYY-MM-DDTHH:MM:SSZ into RFC 3501 DD-Mon-YYYY HH:MM:SS +0000
    if iso.len() >= 19 && iso.as_bytes()[4] == b'-' && iso.as_bytes()[7] == b'-' {
        let year = &iso[0..4];
        let month_num: usize = iso[5..7].parse().unwrap_or(1);
        let day = &iso[8..10];
        let time = &iso[11..19];
        let months = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        let mon = months.get(month_num.saturating_sub(1)).copied().unwrap_or("Jan");
        return format!("{day}-{mon}-{year} {time} +0000");
    }
    "01-Jan-2026 00:00:00 +0000".to_string()
}

fn format_envelope(email: &MailboxEntryMeta) -> String {
    let fmt_addr_list = |list: &[EmailAddress]| -> String {
        if list.is_empty() {
            return "NIL".to_string();
        }
        let items: Vec<String> = list
            .iter()
            .map(|a| {
                let name = a
                    .name
                    .as_deref()
                    .filter(|n| !n.is_empty())
                    .map(quote_imap)
                    .unwrap_or_else(|| "NIL".to_string());
                let (mailbox, host) = a.email.split_once('@').unwrap_or((&a.email, "localhost"));
                format!("({name} NIL {} {})", quote_imap(mailbox), quote_imap(host))
            })
            .collect();
        format!("({})", items.join(" "))
    };

    let date = if email.received_at.is_empty() {
        "NIL".to_string()
    } else {
        quote_imap(&email.received_at)
    };
    let subject = quote_imap(&email.subject);
    let from = fmt_addr_list(&email.from);
    let to = fmt_addr_list(&email.to);
    let cc = fmt_addr_list(&email.cc);
    let in_reply_to = email
        .in_reply_to
        .as_ref()
        .and_then(|v| v.first())
        .map(|s| quote_imap(s))
        .unwrap_or_else(|| "NIL".to_string());
    let msg_id = email
        .message_id
        .as_ref()
        .and_then(|v| v.first())
        .map(|s| quote_imap(s))
        .unwrap_or_else(|| "NIL".to_string());

    format!("({date} {subject} {from} {from} {from} {to} {cc} NIL {in_reply_to} {msg_id})")
}

fn split_rfc822_header_body(raw: &str) -> (&str, &str) {
    if let Some(pos) = raw.find("\r\n\r\n") {
        (&raw[..pos + 4], &raw[pos + 4..])
    } else if let Some(pos) = raw.find("\n\n") {
        (&raw[..pos + 2], &raw[pos + 2..])
    } else {
        (raw, "")
    }
}

fn extract_header_fields_list(upper_item: &str) -> Vec<String> {
    if let (Some(start), Some(end)) = (upper_item.find('('), upper_item.rfind(')')) {
        if end > start {
            return upper_item[start + 1..end]
                .split_whitespace()
                .map(|s| s.to_ascii_lowercase())
                .collect();
        }
    }
    Vec::new()
}

fn filter_headers(headers: &str, fields: &[String]) -> String {
    let mut out = String::new();
    for line in headers.lines() {
        if let Some((k, _)) = line.split_once(':') {
            if fields.iter().any(|f| f.eq_ignore_ascii_case(k.trim())) {
                out.push_str(line.trim_end_matches('\r'));
                out.push_str("\r\n");
            }
        }
    }
    out.push_str("\r\n");
    out
}

fn imap_wildcard_match(pattern: &str, text: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    fn inner(p: &[char], t: &[char]) -> bool {
        match (p.first(), t.first()) {
            (None, None) => true,
            (Some('*'), _) => {
                inner(&p[1..], t) || (!t.is_empty() && inner(p, &t[1..]))
            }
            (Some('%'), _) => {
                inner(&p[1..], t)
                    || (!t.is_empty() && t[0] != '/' && inner(p, &t[1..]))
            }
            (Some(&pc), Some(&tc)) if pc.eq_ignore_ascii_case(&tc) => {
                inner(&p[1..], &t[1..])
            }
            _ => false,
        }
    }
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    inner(&p, &t)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_quote_imap_strips_framing_control_chars() {
        let evil = "Hello\r\n* 2 FETCH (FLAGS (\\Seen))\r\nEvil\0\"Quote\\";
        let quoted = quote_imap(evil);
        assert!(!quoted.contains('\r'), "CR leaked: {quoted:?}");
        assert!(!quoted.contains('\n'), "LF leaked: {quoted:?}");
        assert!(!quoted.contains('\0'), "NUL leaked: {quoted:?}");
        assert!(quoted.starts_with('"') && quoted.ends_with('"'));
        assert!(quoted.contains("\\\"Quote\\\\"));
    }

    #[test]
    fn test_deduplicate_fetch_items_prevents_body_amplification() {
        let raw = vec![
            "BODY[]".to_string(),
            "BODY[]".to_string(),
            "BODY.PEEK[]".to_string(),
            "RFC822".to_string(),
            "BODY[HEADER]".to_string(),
            "BODY.PEEK[HEADER]".to_string(),
            "FLAGS".to_string(),
            "FLAGS".to_string(),
        ];
        let (deduped, mark_seen, needs_body) = deduplicate_fetch_items(&raw);
        assert!(mark_seen);
        assert!(needs_body);
        assert_eq!(deduped.len(), 3);
    }

    #[test]
    fn test_idle_poll_interval_and_backoff() {
        assert_eq!(parse_idle_poll_interval(None), Duration::from_secs(15));
        assert_eq!(parse_idle_poll_interval(Some("250")), Duration::from_millis(250));
        assert_eq!(parse_idle_poll_interval(Some("10")), Duration::from_millis(100));
        assert_eq!(parse_idle_poll_interval(Some("999999")), Duration::from_secs(60));

        assert_eq!(next_idle_backoff(Duration::from_secs(15), 1), Duration::from_secs(30));
        assert_eq!(next_idle_backoff(Duration::from_secs(15), 2), Duration::from_secs(60));
        assert_eq!(next_idle_backoff(Duration::from_secs(15), 5), Duration::from_secs(60));
    }

    #[test]
    fn test_namespace_response_includes_shared_prefix() {
        let resp = format_namespace_response("N1");
        assert_eq!(
            resp,
            "* NAMESPACE ((\"\" \"/\")) ((\"Shared/\" \"/\")) NIL\r\nN1 OK NAMESPACE completed\r\n"
        );
    }

    #[test]
    fn test_parse_shared_mailbox_path() {
        assert_eq!(
            parse_shared_mailbox_path("INBOX"),
            ParsedImapPath::Primary {
                folder: "INBOX".to_string()
            }
        );
        assert_eq!(
            parse_shared_mailbox_path("Shared"),
            ParsedImapPath::SharedRoot
        );
        assert_eq!(
            parse_shared_mailbox_path("Shared/team@acme.io"),
            ParsedImapPath::SharedAccountContainer {
                account_key: "team@acme.io".to_string()
            }
        );
        assert_eq!(
            parse_shared_mailbox_path("Shared/team@acme.io/INBOX"),
            ParsedImapPath::Shared {
                account_key: "team@acme.io".to_string(),
                folder: "INBOX".to_string()
            }
        );
        assert_eq!(
            parse_shared_mailbox_path("shared/support@acme.io/Projects/Q4"),
            ParsedImapPath::Shared {
                account_key: "support@acme.io".to_string(),
                folder: "Projects/Q4".to_string()
            }
        );
    }

    #[test]
    fn test_parse_shared_mailbox_path_multibyte_utf8_no_panic() {
        assert_eq!(
            parse_shared_mailbox_path("日本語/Inbox"),
            ParsedImapPath::Primary {
                folder: "日本語/Inbox".to_string()
            }
        );
        assert_eq!(
            parse_shared_mailbox_path("🚀folder"),
            ParsedImapPath::Primary {
                folder: "🚀folder".to_string()
            }
        );
        // Byte index 7 falls inside the 4-byte emoji '🚀' (bytes 4..8)
        assert_eq!(
            parse_shared_mailbox_path("abcd🚀ef"),
            ParsedImapPath::Primary {
                folder: "abcd🚀ef".to_string()
            }
        );
        assert_eq!(
            parse_shared_mailbox_path("Shared/日本語/Inbox"),
            ParsedImapPath::Shared {
                account_key: "日本語".to_string(),
                folder: "Inbox".to_string()
            }
        );
    }

    #[tokio::test]
    async fn test_append_literal_budget_enforces_concurrent_cap_and_timeout() {
        assert_eq!(APPEND_LITERAL_READ_TIMEOUT, Duration::from_secs(120));

        let budget = Arc::new(Semaphore::new(1024));
        let permit1 = acquire_append_literal_budget(&budget, 600, Duration::from_millis(20))
            .await
            .expect("first 600-byte reservation should succeed");
        assert!(permit1.is_some());

        // Second 600-byte reservation exceeds 1024-byte concurrent cap and must fail cleanly
        let second = acquire_append_literal_budget(&budget, 600, Duration::from_millis(20)).await;
        assert!(second.is_err());

        // Dropping the first permit restores budget for subsequent APPENDs
        drop(permit1);
        let permit2 = acquire_append_literal_budget(&budget, 600, Duration::from_millis(20))
            .await
            .expect("reservation should succeed after earlier literal is dropped");
        assert!(permit2.is_some());
    }

    #[test]
    fn test_persistent_uid_mapping_and_sorting() {
        let mut state = ImapSessionState::new("127.0.0.1".to_string());
        let make_email = |id: &str, imap_uid: Option<u32>| JmapEmail {
            id: id.to_string(),
            imap_uid,
            mailbox_ids: HashMap::new(),
            keywords: HashMap::new(),
            size: 100,
            received_at: "2026-11-30T12:00:00Z".to_string(),
            message_id: None,
            in_reply_to: None,
            from: vec![],
            to: vec![],
            cc: vec![],
            subject: id.to_string(),
            preview: None,
            body_values: HashMap::new(),
            raw_rfc822: None,
        };

        let mut by_id = HashMap::new();
        by_id.insert("m_newer".to_string(), make_email("m_newer", Some(42)));
        by_id.insert("m_older".to_string(), make_email("m_older", Some(17)));
        by_id.insert("m_newest".to_string(), make_email("m_newest", Some(99)));

        // Even when JMAP Email/query returns newest-first, IMAP entries must be sorted by persistent UID ASC
        let ordered_ids = vec![
            "m_newest".to_string(),
            "m_newer".to_string(),
            "m_older".to_string(),
        ];
        let entries = build_mailbox_entries_with_persistent_uids(&mut state, &ordered_ids, by_id);
        assert_eq!(
            entries.iter().map(|e| (e.meta.id.as_str(), e.uid)).collect::<Vec<_>>(),
            vec![("m_older", 17), ("m_newer", 42), ("m_newest", 99)]
        );
        assert_eq!(state.next_uid, 100);
    }

    #[test]
    fn test_compute_idle_diff_expunge_descending_and_exists() {
        // UIDs 20 (seq 2) and 40 (seq 4) disappeared; UID 50 arrived
        let prev = vec![10, 20, 30, 40];
        let next = vec![10, 30, 50];
        let (expunges, exists) = compute_idle_diff(&prev, &next);
        assert_eq!(expunges, vec![4, 2]);
        assert_eq!(exists, Some(3));

        // Pure expunge without new arrivals: emits EXPUNGE only, no EXISTS
        let (expunges2, exists2) = compute_idle_diff(&[10, 20, 30], &[10, 30]);
        assert_eq!(expunges2, vec![2]);
        assert_eq!(exists2, None);

        // Pure arrival without expunges: emits EXISTS only
        let (expunges3, exists3) = compute_idle_diff(&[10, 20], &[10, 20, 30]);
        assert!(expunges3.is_empty());
        assert_eq!(exists3, Some(3));

        // Unchanged mailbox
        let (expunges4, exists4) = compute_idle_diff(&[10, 20], &[10, 20]);
        assert!(expunges4.is_empty());
        assert_eq!(exists4, None);
    }
}
