use crate::config::{max_concurrent_connections_from_env, AuthRateLimiter};
use crate::imap_server::{
    LineTransport, AUTH_READ_TIMEOUT, TLS_HANDSHAKE_TIMEOUT, UNAUTH_READ_TIMEOUT,
};
use crate::jmap_client::{AuthCredentials, TowerClient};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

const MAX_SMTP_LINE_BYTES: usize = 8192;
const MAX_RECIPIENTS: usize = 50;

pub async fn run_smtp_listener(
    listener: TcpListener,
    tls_acceptor: TlsAcceptor,
    implicit_tls: bool,
    client: Arc<TowerClient>,
    hostname: String,
    max_message_bytes: usize,
) -> io::Result<()> {
    let mode = if implicit_tls {
        "SMTPS (TLS)"
    } else {
        "SMTP (STARTTLS)"
    };
    let max_conns = max_concurrent_connections_from_env("MAX_CONCURRENT_SMTP_CONNS");
    let conn_semaphore = Arc::new(Semaphore::new(max_conns));
    let auth_limiter = Arc::new(AuthRateLimiter::from_env());
    info!(addr = %listener.local_addr()?, mode, max_conns, "SMTP listener started");

    loop {
        let (stream, peer_addr) = listener.accept().await?;
        let permit = match Arc::clone(&conn_semaphore).try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                warn!(peer = %peer_addr, mode, "SMTP concurrent connection limit reached; dropping connection");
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
            if let Err(err) = handle_smtp_connection(
                stream,
                peer_addr,
                acceptor,
                implicit_tls,
                client,
                hostname,
                max_message_bytes,
                auth_limiter,
            )
            .await
            {
                debug!(peer = %peer_addr, error = %err, "SMTP connection ended");
            }
        });
    }
}

struct SmtpSession {
    peer_ip: String,
    helo_domain: Option<String>,
    auth_creds: Option<AuthCredentials>,
    mail_from: Option<String>,
    rcpt_to: Vec<String>,
}

impl SmtpSession {
    fn new(peer_ip: String) -> Self {
        Self {
            peer_ip,
            helo_domain: None,
            auth_creds: None,
            mail_from: None,
            rcpt_to: Vec::new(),
        }
    }

    fn reset_transaction(&mut self) {
        self.mail_from = None;
        self.rcpt_to.clear();
    }
}

async fn handle_smtp_connection(
    tcp: TcpStream,
    peer_addr: SocketAddr,
    acceptor: TlsAcceptor,
    implicit_tls: bool,
    client: Arc<TowerClient>,
    hostname: String,
    max_message_bytes: usize,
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

    let mut session = SmtpSession::new(peer_addr.ip().to_string());

    transport
        .write_all(format!("220 {hostname} ESMTP tower-gateway ready\r\n").as_bytes())
        .await?;

    loop {
        let read_timeout = if session.auth_creds.is_some() {
            AUTH_READ_TIMEOUT
        } else {
            UNAUTH_READ_TIMEOUT
        };
        let raw_line = match transport
            .read_line_timeout(MAX_SMTP_LINE_BYTES, read_timeout)
            .await
        {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(err) if err.kind() == io::ErrorKind::TimedOut => {
                let _ = transport
                    .write_all(b"421 4.4.2 Connection timed out\r\n")
                    .await;
                break;
            }
            Err(err) => return Err(err),
        };
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let (cmd_raw, args) = match trimmed.find(char::is_whitespace) {
            Some(idx) => (&trimmed[..idx], trimmed[idx..].trim()),
            None => (trimmed, ""),
        };
        let cmd = cmd_raw.to_ascii_uppercase();

        match cmd.as_str() {
            "EHLO" => {
                if args.is_empty() {
                    transport
                        .write_all(b"501 5.5.4 EHLO requires domain address\r\n")
                        .await?;
                    continue;
                }
                let clean_domain = sanitize_smtp_reply_token(args);
                session.helo_domain = Some(clean_domain.clone());
                session.reset_transaction();

                let mut resp = format!("250-{hostname} Hello {clean_domain}\r\n");
                resp.push_str(&format!("250-SIZE {max_message_bytes}\r\n"));
                resp.push_str("250-8BITMIME\r\n");
                resp.push_str("250-SMTPUTF8\r\n");
                if transport.is_tls() {
                    resp.push_str("250-AUTH PLAIN LOGIN\r\n");
                } else {
                    resp.push_str("250-STARTTLS\r\n");
                }
                resp.push_str("250 ENHANCEDSTATUSCODES\r\n");
                transport.write_all(resp.as_bytes()).await?;
            }
            "HELO" => {
                if args.is_empty() {
                    transport
                        .write_all(b"501 5.5.4 HELO requires domain address\r\n")
                        .await?;
                    continue;
                }
                let clean_domain = sanitize_smtp_reply_token(args);
                session.helo_domain = Some(clean_domain.clone());
                session.reset_transaction();
                transport
                    .write_all(format!("250 {hostname} Hello {clean_domain}\r\n").as_bytes())
                    .await?;
            }
            "STARTTLS" => {
                if transport.is_tls() {
                    transport
                        .write_all(b"503 5.5.1 TLS already active\r\n")
                        .await?;
                    continue;
                }
                transport
                    .write_all(b"220 2.0.0 Ready to start TLS\r\n")
                    .await?;
                transport = transport.upgrade_to_tls(&acceptor).await?;
                // RFC 3207 §4.2: discard prior EHLO/transaction state after STARTTLS
                session.helo_domain = None;
                session.reset_transaction();
            }
            "AUTH" => {
                if !transport.is_tls() {
                    transport
                        .write_all(b"530 5.7.0 Must issue a STARTTLS command first\r\n")
                        .await?;
                    continue;
                }
                if session.auth_creds.is_some() {
                    transport
                        .write_all(b"503 5.5.1 Already authenticated\r\n")
                        .await?;
                    continue;
                }
                let mut parts = args.split_whitespace();
                let mech = parts.next().unwrap_or("").to_ascii_uppercase();
                let initial = parts.next();

                let (email, password) = match mech.as_str() {
                    "PLAIN" => {
                        let b64 = if let Some(ir) = initial {
                            ir.to_string()
                        } else {
                            transport.write_all(b"334 \r\n").await?;
                            match transport
                                .read_line_timeout(MAX_SMTP_LINE_BYTES, UNAUTH_READ_TIMEOUT)
                                .await
                            {
                                Ok(Some(l)) => l.trim().to_string(),
                                Ok(None) => break,
                                Err(err) if err.kind() == io::ErrorKind::TimedOut => {
                                    let _ = transport
                                        .write_all(b"421 4.4.2 Connection timed out\r\n")
                                        .await;
                                    break;
                                }
                                Err(err) => return Err(err),
                            }
                        };
                        if b64 == "*" {
                            transport
                                .write_all(b"501 5.7.0 Authentication cancelled\r\n")
                                .await?;
                            continue;
                        }
                        let decoded = match BASE64.decode(b64.as_bytes()) {
                            Ok(d) => d,
                            Err(_) => {
                                transport
                                    .write_all(b"501 5.5.2 Invalid base64 AUTH PLAIN data\r\n")
                                    .await?;
                                continue;
                            }
                        };
                        let fields: Vec<&[u8]> = decoded.split(|&b| b == 0).collect();
                        if fields.len() < 3 {
                            transport
                                .write_all(b"501 5.5.2 Malformed AUTH PLAIN payload\r\n")
                                .await?;
                            continue;
                        }
                        (
                            String::from_utf8_lossy(fields[1]).to_string(),
                            String::from_utf8_lossy(fields[2]).to_string(),
                        )
                    }
                    "LOGIN" => {
                        let user_b64 = if let Some(ir) = initial {
                            ir.to_string()
                        } else {
                            // "Username:" in base64
                            transport.write_all(b"334 VXNlcm5hbWU6\r\n").await?;
                            match transport
                                .read_line_timeout(MAX_SMTP_LINE_BYTES, UNAUTH_READ_TIMEOUT)
                                .await
                            {
                                Ok(Some(l)) => l.trim().to_string(),
                                Ok(None) => break,
                                Err(err) if err.kind() == io::ErrorKind::TimedOut => {
                                    let _ = transport
                                        .write_all(b"421 4.4.2 Connection timed out\r\n")
                                        .await;
                                    break;
                                }
                                Err(err) => return Err(err),
                            }
                        };
                        if user_b64 == "*" {
                            transport
                                .write_all(b"501 5.7.0 Authentication cancelled\r\n")
                                .await?;
                            continue;
                        }
                        // "Password:" in base64
                        transport.write_all(b"334 UGFzc3dvcmQ6\r\n").await?;
                        let pass_b64 = match transport
                            .read_line_timeout(MAX_SMTP_LINE_BYTES, UNAUTH_READ_TIMEOUT)
                            .await
                        {
                            Ok(Some(l)) => l.trim().to_string(),
                            Ok(None) => break,
                            Err(err) if err.kind() == io::ErrorKind::TimedOut => {
                                let _ = transport
                                    .write_all(b"421 4.4.2 Connection timed out\r\n")
                                    .await;
                                break;
                            }
                            Err(err) => return Err(err),
                        };
                        if pass_b64 == "*" {
                            transport
                                .write_all(b"501 5.7.0 Authentication cancelled\r\n")
                                .await?;
                            continue;
                        }
                        let u = match BASE64.decode(user_b64.as_bytes()) {
                            Ok(d) => String::from_utf8_lossy(&d).to_string(),
                            Err(_) => {
                                transport
                                    .write_all(b"501 5.5.2 Invalid base64 username\r\n")
                                    .await?;
                                continue;
                            }
                        };
                        let p = match BASE64.decode(pass_b64.as_bytes()) {
                            Ok(d) => String::from_utf8_lossy(&d).to_string(),
                            Err(_) => {
                                transport
                                    .write_all(b"501 5.5.2 Invalid base64 password\r\n")
                                    .await?;
                                continue;
                            }
                        };
                        (u, p)
                    }
                    _ => {
                        transport
                            .write_all(b"504 5.5.4 Unrecognized authentication mechanism\r\n")
                            .await?;
                        continue;
                    }
                };

                if auth_limiter.is_limited(&session.peer_ip) {
                    transport
                        .write_all(
                            b"535 5.7.8 Too many authentication failures; try again later\r\n",
                        )
                        .await?;
                    continue;
                }

                let creds = AuthCredentials {
                    email,
                    password,
                    client_ip: session.peer_ip.clone(),
                };
                let auth_ok = match client.get_session(&creds).await {
                    Ok(_) => Ok(()),
                    Err(crate::jmap_client::TowerClientError::Unauthorized)
                    | Err(crate::jmap_client::TowerClientError::Forbidden(_)) => {
                        // Fall back to /api/v1/gateway/smtp-submit auth verification for transactional SMTP credentials
                        client.verify_smtp_auth(&creds).await
                    }
                    Err(err) => Err(err),
                };
                match auth_ok {
                    Ok(()) => {
                        session.auth_creds = Some(creds);
                        transport
                            .write_all(b"235 2.7.0 Authentication successful\r\n")
                            .await?;
                    }
                    Err(err) => {
                        auth_limiter.record_failure(&session.peer_ip);
                        warn!(error = %err, "SMTP AUTH failed");
                        transport
                            .write_all(b"535 5.7.8 Authentication credentials invalid\r\n")
                            .await?;
                    }
                }
            }
            "MAIL" => {
                if !transport.is_tls() {
                    transport
                        .write_all(b"530 5.7.0 Must issue a STARTTLS command first\r\n")
                        .await?;
                    continue;
                }
                if session.auth_creds.is_none() {
                    transport
                        .write_all(b"530 5.7.0 Authentication required\r\n")
                        .await?;
                    continue;
                }
                match extract_envelope_address(args, "FROM:") {
                    Some(addr) => {
                        session.reset_transaction();
                        session.mail_from = Some(addr);
                        transport.write_all(b"250 2.1.0 Originator OK\r\n").await?;
                    }
                    None => {
                        transport
                            .write_all(b"501 5.1.7 Syntax: MAIL FROM:<address>\r\n")
                            .await?;
                    }
                }
            }
            "RCPT" => {
                if session.mail_from.is_none() {
                    transport
                        .write_all(b"503 5.5.1 Need MAIL command first\r\n")
                        .await?;
                    continue;
                }
                if session.rcpt_to.len() >= MAX_RECIPIENTS {
                    transport
                        .write_all(b"452 4.5.3 Too many recipients (limit 50)\r\n")
                        .await?;
                    continue;
                }
                match extract_envelope_address(args, "TO:") {
                    Some(addr) if !addr.is_empty() && addr.contains('@') => {
                        session.rcpt_to.push(addr);
                        transport.write_all(b"250 2.1.5 Recipient OK\r\n").await?;
                    }
                    _ => {
                        transport
                            .write_all(b"501 5.1.3 Syntax: RCPT TO:<address>\r\n")
                            .await?;
                    }
                }
            }
            "DATA" => {
                if session.mail_from.is_none() || session.rcpt_to.is_empty() {
                    transport
                        .write_all(b"503 5.5.1 Need MAIL and RCPT commands first\r\n")
                        .await?;
                    continue;
                }
                transport
                    .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                    .await?;

                let mut raw_mime: Vec<u8> = Vec::new();
                let mut too_large = false;

                loop {
                    match transport
                        .read_line_timeout(MAX_SMTP_LINE_BYTES * 4, AUTH_READ_TIMEOUT)
                        .await
                    {
                        Ok(Some(line)) => {
                            if line == "." {
                                break;
                            }
                            // RFC 5321 §4.5.2 dot-unstuffing: remove one leading dot
                            let unstuffed = line.strip_prefix('.').unwrap_or(&line);
                            if !too_large {
                                if raw_mime.len() + unstuffed.len() + 2 > max_message_bytes {
                                    too_large = true;
                                } else {
                                    raw_mime.extend_from_slice(unstuffed.as_bytes());
                                    raw_mime.extend_from_slice(b"\r\n");
                                }
                            }
                        }
                        Ok(None) => return Ok(()),
                        Err(err) if err.kind() == io::ErrorKind::TimedOut => {
                            let _ = transport
                                .write_all(b"421 4.4.2 Connection timed out\r\n")
                                .await;
                            return Ok(());
                        }
                        Err(err) => return Err(err),
                    }
                }

                if too_large {
                    session.reset_transaction();
                    transport
                        .write_all(
                            format!(
                                "552 5.3.4 Message size exceeds fixed maximum ({max_message_bytes} bytes)\r\n"
                            )
                            .as_bytes(),
                        )
                        .await?;
                    continue;
                }

                let creds = session.auth_creds.as_ref().unwrap();
                let mail_from = session.mail_from.as_deref().unwrap_or("");
                let rcpt_to = session.rcpt_to.clone();

                let smtp_reply = match client
                    .smtp_submit(creds, mail_from, &rcpt_to, &raw_mime)
                    .await
                {
                    Ok(res) => map_http_to_smtp_reply(res.status_code, res.message_id.as_deref(), &res.detail),
                    Err(e) => {
                        warn!(error = %e, "Upstream SMTP relay error");
                        "451 4.3.0 Temporary upstream submission failure\r\n".to_string()
                    }
                };

                session.reset_transaction();
                transport.write_all(smtp_reply.as_bytes()).await?;
            }
            "RSET" => {
                session.reset_transaction();
                transport.write_all(b"250 2.0.0 Reset OK\r\n").await?;
            }
            "NOOP" => {
                transport.write_all(b"250 2.0.0 OK\r\n").await?;
            }
            "QUIT" => {
                transport
                    .write_all(format!("221 2.0.0 {hostname} closing connection\r\n").as_bytes())
                    .await?;
                break;
            }
            _ => {
                transport
                    .write_all(format!("502 5.5.1 Command {cmd} not implemented\r\n").as_bytes())
                    .await?;
            }
        }
    }

    Ok(())
}

fn sanitize_smtp_reply_token(s: &str) -> String {
    s.chars()
        .filter(|&c| c != '\0')
        .map(|c| if c == '\r' || c == '\n' || c.is_control() { ' ' } else { c })
        .collect()
}

pub fn map_http_to_smtp_reply(status_code: u16, message_id: Option<&str>, detail: &str) -> String {
    let clean_detail = sanitize_smtp_reply_token(detail);
    match status_code {
        200 | 201 | 202 => match message_id {
            Some(id) => format!("250 2.0.0 OK queued as {}\r\n", sanitize_smtp_reply_token(id)),
            None => "250 2.0.0 OK message accepted\r\n".to_string(),
        },
        401 => format!("535 5.7.8 Authentication rejected: {clean_detail}\r\n"),
        403 => format!("550 5.7.1 Sender or mailbox not authorized: {clean_detail}\r\n"),
        400 | 422 => format!("550 5.6.0 Message rejected: {clean_detail}\r\n"),
        413 => format!("552 5.3.4 Message exceeds upstream limit: {clean_detail}\r\n"),
        507 => format!("452 4.2.2 Storage quota exceeded: {clean_detail}\r\n"),
        429 => {
            if clean_detail.to_ascii_lowercase().contains("quota") {
                format!("452 4.5.3 Quota exceeded, retry later: {clean_detail}\r\n")
            } else {
                format!("451 4.7.0 Rate limit exceeded, retry later: {clean_detail}\r\n")
            }
        }
        500..=599 => format!("451 4.3.0 Upstream temporary failure: {clean_detail}\r\n"),
        _ => format!("451 4.3.0 Unexpected upstream status {status_code}: {clean_detail}\r\n"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_map_http_to_smtp_reply_codes() {
        assert!(map_http_to_smtp_reply(401, None, "bad creds").starts_with("535 5.7.8 "));
        assert!(map_http_to_smtp_reply(403, None, "from not approved").starts_with("550 5.7.1 "));
        assert!(
            map_http_to_smtp_reply(429, None, "Transactional daily quota exceeded")
                .starts_with("452 4.5.3 ")
        );
        assert!(map_http_to_smtp_reply(507, None, "Mailbox quota exceeded").starts_with("452 4.2.2 "));
        assert!(map_http_to_smtp_reply(429, None, "Rate limit exceeded").starts_with("451 4.7.0 "));
    }
}

fn extract_envelope_address(args: &str, expected_prefix: &str) -> Option<String> {
    let upper = args.to_ascii_uppercase();
    if !upper.starts_with(expected_prefix) {
        return None;
    }
    let after = args[expected_prefix.len()..].trim();
    if let Some(rest) = after.strip_prefix('<') {
        let close = rest.find('>')?;
        return Some(rest[..close].trim().to_string());
    }
    let tok = after.split_whitespace().next()?;
    Some(tok.trim().to_string())
}
