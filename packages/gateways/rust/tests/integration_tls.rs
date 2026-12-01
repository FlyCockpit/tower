use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use hmac::{Hmac, Mac};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde_json::{json, Value};
use sha2::Sha256;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;
use tower_gateway::config::{
    validate_upstream_url, ConfigError, GatewayConfig, DEFAULT_SMTP_MAX_MESSAGE_BYTES,
};
use tower_gateway::jmap_client::TowerClient;
use tower_gateway::start_gateway;

type HmacSha256 = Hmac<Sha256>;

const TEST_USER: &str = "alice@example.com";
const TEST_PASS: &str = "device-pass-123";
const TEST_HMAC_SECRET: &str = "super-secret-gateway-hmac-key-32bytes!";

#[derive(Clone, Debug)]
struct MockEmail {
    id: String,
    imap_uid: Option<u32>,
    mailbox_id: String,
    keywords: HashMap<String, bool>,
    from: String,
    to: String,
    subject: String,
    body: String,
    raw_rfc822: Option<String>,
}

#[derive(Clone, Debug)]
struct MockMailbox {
    id: String,
    name: String,
    role: Option<String>,
    uid_validity: Option<u32>,
}

#[derive(Clone, Debug)]
struct RecordedSmtpSubmission {
    mail_from: String,
    rcpt_to: Vec<String>,
    raw_mime: String,
    gateway_auth_header: Option<String>,
    hmac_verified: bool,
}

struct MockTowerState {
    mailboxes: Vec<MockMailbox>,
    emails: Vec<MockEmail>,
    shared_account_address: Option<String>,
    shared_emails: Vec<MockEmail>,
    uploaded_blobs: HashMap<String, Vec<u8>>,
    enable_upload_endpoint: bool,
    email_state: u64,
    mailbox_state: u64,
    next_id: u64,
    smtp_submissions: Vec<RecordedSmtpSubmission>,
    auth_revoked: bool,
    fail_events: bool,
    auth_request_count: usize,
    email_query_count: usize,
}

impl MockTowerState {
    fn new() -> Self {
        let mut kw = HashMap::new();
        kw.insert("$seen".to_string(), false);
        Self {
            mailboxes: vec![
                MockMailbox {
                    id: "inbox".to_string(),
                    name: "Inbox".to_string(),
                    role: Some("inbox".to_string()),
                    uid_validity: Some(777),
                },
                MockMailbox {
                    id: "sent".to_string(),
                    name: "Sent".to_string(),
                    role: Some("sent".to_string()),
                    uid_validity: Some(777),
                },
                MockMailbox {
                    id: "archived".to_string(),
                    name: "Archive".to_string(),
                    role: Some("archive".to_string()),
                    uid_validity: Some(777),
                },
                MockMailbox {
                    id: "trashed".to_string(),
                    name: "Trash".to_string(),
                    role: Some("trash".to_string()),
                    uid_validity: Some(777),
                },
            ],
            emails: vec![MockEmail {
                id: "msg_1".to_string(),
                imap_uid: Some(101),
                mailbox_id: "inbox".to_string(),
                keywords: HashMap::new(),
                from: "sender@example.org".to_string(),
                to: TEST_USER.to_string(),
                subject: "Welcome to Cockpit Tower".to_string(),
                body: "Hello from mock Tower JMAP!\r\n".to_string(),
                raw_rfc822: None,
            }],
            shared_account_address: None,
            shared_emails: Vec::new(),
            uploaded_blobs: HashMap::new(),
            enable_upload_endpoint: false,
            email_state: 1,
            mailbox_state: 1,
            next_id: 2,
            smtp_submissions: Vec::new(),
            auth_revoked: false,
            fail_events: false,
            auth_request_count: 0,
            email_query_count: 0,
        }
    }

    fn email_to_jmap(e: &MockEmail) -> Value {
        let mut mbox_ids = serde_json::Map::new();
        mbox_ids.insert(e.mailbox_id.clone(), Value::Bool(true));
        let mut kws = serde_json::Map::new();
        for (k, &v) in &e.keywords {
            if v {
                kws.insert(k.clone(), Value::Bool(true));
            }
        }
        let mut obj = json!({
            "id": e.id,
            "mailboxIds": Value::Object(mbox_ids),
            "keywords": Value::Object(kws),
            "size": e.body.len() + 128,
            "receivedAt": "2026-11-30T18:00:00Z",
            "messageId": [format!("<{}@tower.test>", e.id)],
            "from": [{ "name": "Sender", "email": e.from }],
            "to": [{ "email": e.to }],
            "cc": [],
            "subject": e.subject,
            "preview": e.body.chars().take(60).collect::<String>(),
            "bodyValues": {
                "text": { "value": e.body }
            }
        });
        if let Some(uid) = e.imap_uid {
            obj.as_object_mut()
                .unwrap()
                .insert("imapUid".to_string(), json!(uid));
        }
        if let Some(raw) = &e.raw_rfc822 {
            obj.as_object_mut()
                .unwrap()
                .insert("rawRfc822".to_string(), Value::String(raw.clone()));
        }
        obj
    }
}

fn verify_hmac_header(header: &str, secret: &str) -> bool {
    let mut ts = "";
    let mut ip = "";
    let mut sig = "";
    for seg in header.split(';') {
        if let Some((k, v)) = seg.split_once('=') {
            match k.trim() {
                "ts" => ts = v.trim(),
                "ip" => ip = v.trim(),
                "sig" => sig = v.trim(),
                _ => {}
            }
        }
    }
    if ts.is_empty() || ip.is_empty() || sig.is_empty() {
        return false;
    }
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(format!("{ts}:{ip}").as_bytes());
    let expected = hex::encode(mac.finalize().into_bytes());
    expected.eq_ignore_ascii_case(sig)
}

async fn spawn_mock_tower(state: Arc<Mutex<MockTowerState>>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                handle_mock_http(&mut stream, addr, state).await;
            });
        }
    });

    addr
}

async fn handle_mock_http(
    stream: &mut TcpStream,
    listen_addr: SocketAddr,
    state: Arc<Mutex<MockTowerState>>,
) {
    let mut raw = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let Ok(n) = stream.read(&mut tmp).await else {
            return;
        };
        if n == 0 {
            return;
        }
        raw.extend_from_slice(&tmp[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }

    let head_str = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let mut lines = head_str.lines();
    let req_line = lines.next().unwrap_or("");
    let mut req_parts = req_line.split_whitespace();
    let method = req_parts.next().unwrap_or("GET");
    let path = req_parts.next().unwrap_or("/");

    let mut headers: HashMap<String, String> = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    while raw.len() < header_end + content_len {
        let Ok(n) = stream.read(&mut tmp).await else {
            return;
        };
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&tmp[..n]);
    }
    let body = &raw[header_end..raw.len().min(header_end + content_len)];

    // Track session auth attempts and enforce revocation
    let revoked = {
        let mut st = state.lock().await;
        if method == "GET" && path == "/jmap/session" {
            st.auth_request_count += 1;
        }
        st.auth_revoked
    };

    // Verify Basic Auth (normal user or transactional SMTP user tx_smtp:tx-secret-123)
    let expected_basic = format!("Basic {}", BASE64.encode(format!("{TEST_USER}:{TEST_PASS}")));
    let tx_basic = format!("Basic {}", BASE64.encode("tx_smtp:tx-secret-123"));
    let auth_header = headers.get("authorization").map(String::as_str);
    let is_tx_auth = auth_header == Some(tx_basic.as_str());
    let is_user_auth = auth_header == Some(expected_basic.as_str());
    if revoked || (!is_user_auth && !(is_tx_auth && path == "/api/v1/gateway/smtp-submit")) {
        write_http(stream, 401, "application/json", r#"{"error":"unauthorized"}"#).await;
        return;
    }

    if method == "GET" && path == "/jmap/session" {
        let base = format!("http://{listen_addr}");
        let st = state.lock().await;
        let mut accounts = serde_json::Map::new();
        accounts.insert(
            "mbx_1".to_string(),
            json!({ "name": TEST_USER, "address": TEST_USER, "isPersonal": true, "isReadOnly": false }),
        );
        if let Some(shared_addr) = &st.shared_account_address {
            accounts.insert(
                "mbx_shared".to_string(),
                json!({ "name": "Team Shared", "address": shared_addr, "isPersonal": false, "isReadOnly": false }),
            );
        }
        let resp = json!({
            "username": TEST_USER,
            "apiUrl": format!("{base}/jmap"),
            "uploadUrl": format!("{base}/jmap/upload/{{accountId}}/"),
            "eventSourceUrl": format!("{base}/jmap/events"),
            "primaryAccounts": {
                "urn:ietf:params:jmap:core": "mbx_1",
                "urn:ietf:params:jmap:mail": "mbx_1"
            },
            "accounts": Value::Object(accounts)
        });
        write_http(stream, 200, "application/json", &resp.to_string()).await;
        return;
    }

    if method == "POST" && path.starts_with("/jmap/upload/") {
        let mut st = state.lock().await;
        if !st.enable_upload_endpoint {
            write_http(stream, 404, "application/json", r#"{"error":"not_found"}"#).await;
            return;
        }
        let blob_id = format!("blob_{}", st.next_id);
        st.next_id += 1;
        st.uploaded_blobs.insert(blob_id.clone(), body.to_vec());
        write_http(
            stream,
            201,
            "application/json",
            &json!({ "blobId": blob_id, "size": body.len(), "type": "message/rfc822" }).to_string(),
        )
        .await;
        return;
    }

    if method == "GET" && path.starts_with("/jmap/events") {
        let st = state.lock().await;
        if st.fail_events {
            write_http(stream, 500, "application/json", r#"{"error":"events_down"}"#).await;
            return;
        }
        let payload = json!({
            "@type": "StateChange",
            "changed": {
                "mbx_1": {
                    "Email": format!("e{}", st.email_state),
                    "Mailbox": format!("m{}", st.mailbox_state)
                }
            }
        });
        let sse = format!("event: state\ndata: {payload}\n\n");
        write_http(stream, 200, "text/event-stream; charset=utf-8", &sse).await;
        return;
    }

    if method == "POST" && path == "/jmap" {
        let req_json: Value = serde_json::from_slice(body).unwrap_or_else(|_| json!({}));
        let calls = req_json
            .get("methodCalls")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut responses = Vec::new();
        let mut st = state.lock().await;

        for call in calls {
            let Some(arr) = call.as_array() else { continue };
            let name = arr[0].as_str().unwrap_or("");
            let args = &arr[1];
            let call_id = arr[2].as_str().unwrap_or("c0");

            let account_id = args
                .get("accountId")
                .and_then(Value::as_str)
                .unwrap_or("mbx_1");
            let is_shared = account_id == "mbx_shared";

            match name {
                "Mailbox/get" => {
                    let email_slice = if is_shared {
                        &st.shared_emails
                    } else {
                        &st.emails
                    };
                    let list: Vec<Value> = st
                        .mailboxes
                        .iter()
                        .map(|m| {
                            let total = email_slice.iter().filter(|e| e.mailbox_id == m.id).count();
                            let unread = email_slice
                                .iter()
                                .filter(|e| {
                                    e.mailbox_id == m.id
                                        && !e.keywords.get("$seen").copied().unwrap_or(false)
                                })
                                .count();
                            json!({
                                "id": m.id,
                                "name": m.name,
                                "role": m.role,
                                "totalEmails": total,
                                "unreadEmails": unread,
                                "uidValidity": m.uid_validity.unwrap_or(1)
                            })
                        })
                        .collect();
                    responses.push(json!([
                        "Mailbox/get",
                        {
                            "accountId": account_id,
                            "state": format!("m{}", st.mailbox_state),
                            "list": list,
                            "notFound": []
                        },
                        call_id
                    ]));
                }
                "Mailbox/set" => {
                    let mut created = serde_json::Map::new();
                    if let Some(create_map) = args.get("create").and_then(Value::as_object) {
                        for (cid, spec) in create_map {
                            let name = spec.get("name").and_then(Value::as_str).unwrap_or("Folder");
                            let id = format!("fld_{}", st.next_id);
                            st.next_id += 1;
                            st.mailboxes.push(MockMailbox {
                                id: id.clone(),
                                name: name.to_string(),
                                role: None,
                                uid_validity: Some(777),
                            });
                            created.insert(cid.clone(), json!({ "id": id, "name": name }));
                            st.mailbox_state += 1;
                        }
                    }
                    let mut updated = serde_json::Map::new();
                    if let Some(upd_map) = args.get("update").and_then(Value::as_object) {
                        for (id, patch) in upd_map {
                            if let Some(mbx) = st.mailboxes.iter_mut().find(|m| m.id == *id) {
                                if let Some(n) = patch.get("name").and_then(Value::as_str) {
                                    mbx.name = n.to_string();
                                }
                                updated.insert(id.clone(), Value::Null);
                                st.mailbox_state += 1;
                            }
                        }
                    }
                    let mut destroyed = Vec::new();
                    if let Some(del_arr) = args.get("destroy").and_then(Value::as_array) {
                        for idv in del_arr {
                            if let Some(id) = idv.as_str() {
                                let before = st.mailboxes.len();
                                st.mailboxes.retain(|m| m.id != id);
                                if st.mailboxes.len() < before {
                                    destroyed.push(Value::String(id.to_string()));
                                    st.mailbox_state += 1;
                                }
                            }
                        }
                    }
                    responses.push(json!([
                        "Mailbox/set",
                        {
                            "accountId": "mbx_1",
                            "created": created,
                            "notCreated": {},
                            "updated": updated,
                            "notUpdated": {},
                            "destroyed": destroyed,
                            "notDestroyed": {}
                        },
                        call_id
                    ]));
                }
                "Email/query" => {
                    st.email_query_count += 1;
                    let in_mailbox = args
                        .get("filter")
                        .and_then(|f| f.get("inMailbox"))
                        .and_then(Value::as_str);
                    let position = args.get("position").and_then(Value::as_u64).unwrap_or(0) as usize;
                    let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize;
                    let email_slice = if is_shared {
                        &st.shared_emails
                    } else {
                        &st.emails
                    };
                    let all_ids: Vec<String> = email_slice
                        .iter()
                        .filter(|e| in_mailbox.map(|m| e.mailbox_id == m).unwrap_or(true))
                        .map(|e| e.id.clone())
                        .collect();
                    let total = all_ids.len();
                    let page_ids: Vec<String> = all_ids
                        .into_iter()
                        .skip(position)
                        .take(limit)
                        .collect();
                    responses.push(json!([
                        "Email/query",
                        {
                            "accountId": account_id,
                            "queryState": format!("q{}", st.email_state),
                            "position": position,
                            "total": total,
                            "ids": page_ids
                        },
                        call_id
                    ]));
                }
                "Email/get" => {
                    let ids: Vec<String> = args
                        .get("ids")
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(Value::as_str)
                                .map(ToString::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    let email_slice = if is_shared {
                        &st.shared_emails
                    } else {
                        &st.emails
                    };
                    let list: Vec<Value> = ids
                        .iter()
                        .filter_map(|id| email_slice.iter().find(|e| e.id == *id))
                        .map(MockTowerState::email_to_jmap)
                        .collect();
                    responses.push(json!([
                        "Email/get",
                        {
                            "accountId": account_id,
                            "state": format!("e{}", st.email_state),
                            "list": list,
                            "notFound": []
                        },
                        call_id
                    ]));
                }
                "Email/import" => {
                    let mut created = serde_json::Map::new();
                    if let Some(emails_map) = args.get("emails").and_then(Value::as_object) {
                        for (cid, spec) in emails_map {
                            let blob_id = spec.get("blobId").and_then(Value::as_str).unwrap_or("");
                            if let Some(raw_bytes) = st.uploaded_blobs.get(blob_id).cloned() {
                                let id = format!("msg_{}", st.next_id);
                                let uid = (st.next_id as u32) + 600;
                                st.next_id += 1;
                                let mbox_id = spec
                                    .get("mailboxIds")
                                    .and_then(Value::as_object)
                                    .and_then(|m| m.keys().next().cloned())
                                    .unwrap_or_else(|| "inbox".to_string());
                                let raw_str = String::from_utf8_lossy(&raw_bytes).to_string();
                                let new_em = MockEmail {
                                    id: id.clone(),
                                    imap_uid: Some(uid),
                                    mailbox_id: mbox_id,
                                    keywords: HashMap::new(),
                                    from: TEST_USER.to_string(),
                                    to: TEST_USER.to_string(),
                                    subject: "Imported Blob".to_string(),
                                    body: raw_str.clone(),
                                    raw_rfc822: Some(raw_str),
                                };
                                if is_shared {
                                    st.shared_emails.push(new_em);
                                } else {
                                    st.emails.push(new_em);
                                }
                                created.insert(cid.clone(), json!({ "id": id, "imapUid": uid }));
                                st.email_state += 1;
                            }
                        }
                    }
                    responses.push(json!([
                        "Email/import",
                        {
                            "accountId": account_id,
                            "created": created,
                            "notCreated": {}
                        },
                        call_id
                    ]));
                }
                "Email/set" => {
                    let mut created = serde_json::Map::new();
                    if let Some(create_map) = args.get("create").and_then(Value::as_object) {
                        for (cid, spec) in create_map {
                            let id = format!("msg_{}", st.next_id);
                            st.next_id += 1;
                            let mbox_id = spec
                                .get("mailboxIds")
                                .and_then(Value::as_object)
                                .and_then(|m| m.keys().next().cloned())
                                .unwrap_or_else(|| "inbox".to_string());
                            let mut keywords = HashMap::new();
                            if let Some(kws) = spec.get("keywords").and_then(Value::as_object) {
                                for (k, v) in kws {
                                    if v.as_bool().unwrap_or(false) {
                                        keywords.insert(k.clone(), true);
                                    }
                                }
                            }
                            let subject = spec
                                .get("subject")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string();
                            let body_text = spec
                                .get("bodyValues")
                                .and_then(|b| b.get("text"))
                                .and_then(|t| t.get("value"))
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string();
                            let raw_rfc822 = spec
                                .get("rawRfc822")
                                .and_then(Value::as_str)
                                .map(ToString::to_string);
                            let uid = (st.next_id as u32) + 200;
                            st.emails.push(MockEmail {
                                id: id.clone(),
                                imap_uid: Some(uid),
                                mailbox_id: mbox_id,
                                keywords,
                                from: TEST_USER.to_string(),
                                to: TEST_USER.to_string(),
                                subject,
                                body: body_text,
                                raw_rfc822,
                            });
                            created.insert(cid.clone(), json!({ "id": id, "imapUid": uid }));
                            st.email_state += 1;
                        }
                    }

                    let mut updated = serde_json::Map::new();
                    if let Some(upd_map) = args.get("update").and_then(Value::as_object) {
                        for (id, patch) in upd_map {
                            if let Some(em) = st.emails.iter_mut().find(|e| e.id == *id) {
                                if let Some(kws) = patch.get("keywords").and_then(Value::as_object) {
                                    em.keywords.clear();
                                    for (k, v) in kws {
                                        if v.as_bool().unwrap_or(false) {
                                            em.keywords.insert(k.clone(), true);
                                        }
                                    }
                                }
                                if let Some(seen) = patch.get("keywords/$seen").and_then(Value::as_bool) {
                                    em.keywords.insert("$seen".to_string(), seen);
                                }
                                if let Some(mids) = patch.get("mailboxIds").and_then(Value::as_object) {
                                    if let Some((target_mbx, _)) =
                                        mids.iter().find(|(_, v)| v.as_bool().unwrap_or(false))
                                    {
                                        em.mailbox_id = target_mbx.clone();
                                    }
                                }
                                updated.insert(id.clone(), Value::Null);
                                st.email_state += 1;
                            }
                        }
                    }

                    let mut destroyed = Vec::new();
                    if let Some(del_arr) = args.get("destroy").and_then(Value::as_array) {
                        for idv in del_arr {
                            if let Some(id) = idv.as_str() {
                                let before = st.emails.len();
                                st.emails.retain(|e| e.id != id);
                                if st.emails.len() < before {
                                    destroyed.push(Value::String(id.to_string()));
                                    st.email_state += 1;
                                }
                            }
                        }
                    }

                    responses.push(json!([
                        "Email/set",
                        {
                            "accountId": "mbx_1",
                            "created": created,
                            "notCreated": {},
                            "updated": updated,
                            "notUpdated": {},
                            "destroyed": destroyed,
                            "notDestroyed": {}
                        },
                        call_id
                    ]));
                }
                _ => {
                    responses.push(json!(["error", { "type": "unknownMethod" }, call_id]));
                }
            }
        }

        write_http(
            stream,
            200,
            "application/json",
            &json!({ "methodResponses": responses }).to_string(),
        )
        .await;
        return;
    }

    if method == "POST" && path == "/api/v1/gateway/smtp-submit" {
        let gw_auth = headers.get("x-tower-gateway-auth").cloned();
        let hmac_verified = gw_auth
            .as_deref()
            .map(|h| verify_hmac_header(h, TEST_HMAC_SECRET))
            .unwrap_or(false);

        if !hmac_verified {
            write_http(
                stream,
                401,
                "application/json",
                r#"{"error":"Invalid X-Tower-Gateway-Auth HMAC attestation"}"#,
            )
            .await;
            return;
        }

        let payload: Value = serde_json::from_slice(body).unwrap_or_else(|_| json!({}));
        if payload
            .get("verifyAuthOnly")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            write_http(
                stream,
                200,
                "application/json",
                &json!({ "ok": true, "mode": if is_tx_auth { "transactional" } else { "mailbox" } }).to_string(),
            )
            .await;
            return;
        }
        let mail_from = payload
            .get("mailFrom")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let rcpt_to: Vec<String> = payload
            .get("rcptTo")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();

        if rcpt_to.iter().any(|r| r == "quota@example.com") {
            write_http(
                stream,
                429,
                "application/json",
                r#"{"error":"Transactional daily quota exceeded"}"#,
            )
            .await;
            return;
        }
        if rcpt_to.iter().any(|r| r == "ratelimit@example.com") {
            write_http(
                stream,
                429,
                "application/json",
                r#"{"error":"Rate limit exceeded"}"#,
            )
            .await;
            return;
        }
        if mail_from == "forged@evil.example" {
            write_http(
                stream,
                403,
                "application/json",
                r#"{"error":"Sender not authorized"}"#,
            )
            .await;
            return;
        }

        let raw_b64 = payload
            .get("rawMimeBase64")
            .and_then(Value::as_str)
            .unwrap_or("");
        let raw_bytes = BASE64.decode(raw_b64).unwrap_or_default();
        let raw_mime = String::from_utf8_lossy(&raw_bytes).to_string();

        let mut st = state.lock().await;
        let idx = st.smtp_submissions.len() + 1;
        st.smtp_submissions.push(RecordedSmtpSubmission {
            mail_from,
            rcpt_to,
            raw_mime,
            gateway_auth_header: gw_auth,
            hmac_verified,
        });

        write_http(
            stream,
            200,
            "application/json",
            &json!({ "ok": true, "messageId": format!("sub_{idx}"), "status": "queued" })
                .to_string(),
        )
        .await;
        return;
    }

    write_http(stream, 404, "application/json", r#"{"error":"not_found"}"#).await;
}

async fn write_http(stream: &mut TcpStream, status: u16, content_type: &str, body: &str) {
    let reason = match status {
        200 => "OK",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        429 => "Too Many Requests",
        _ => "Error",
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.flush().await;
}

fn build_test_tls_connector(cert_der: &[u8]) -> TlsConnector {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(cert_der.to_vec()))
        .expect("add ephemeral test cert");
    let cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(cfg))
}

fn test_gateway_config(upstream_addr: SocketAddr) -> GatewayConfig {
    GatewayConfig {
        experimental_enabled: true,
        allow_test_mode: true,
        upstream_url: format!("http://{upstream_addr}"),
        imap_tls_addr: "127.0.0.1:0".parse().unwrap(),
        imap_starttls_addr: "127.0.0.1:0".parse().unwrap(),
        smtp_tls_addr: "127.0.0.1:0".parse().unwrap(),
        smtp_starttls_addr: "127.0.0.1:0".parse().unwrap(),
        health_addr: "127.0.0.1:0".parse().unwrap(),
        tls_cert_path: None,
        tls_key_path: None,
        ephemeral_self_signed_tls: true,
        gateway_hmac_secret: Some(TEST_HMAC_SECRET.to_string()),
        smtp_max_message_bytes: DEFAULT_SMTP_MAX_MESSAGE_BYTES,
        server_hostname: "localhost".to_string(),
    }
}

async fn read_imap_until_tag<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    tag: &str,
) -> Vec<String> {
    let mut lines = Vec::new();
    let prefix = format!("{tag} ");
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await.expect("read imap line");
        assert!(n > 0, "unexpected EOF waiting for tag {tag}; got {lines:?}");
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]).to_string();
        let done = trimmed.starts_with(&prefix);
        lines.push(trimmed);
        if done {
            break;
        }
    }
    lines
}

#[tokio::test]
async fn test_imap_implicit_tls_full_lifecycle() {
    let state = Arc::new(Mutex::new(MockTowerState::new()));
    let mock_addr = spawn_mock_tower(Arc::clone(&state)).await;
    let gw = start_gateway(test_gateway_config(mock_addr)).await.unwrap();
    let connector = build_test_tls_connector(gw.ephemeral_cert_der.as_ref().unwrap());

    let tcp = TcpStream::connect(gw.imap_tls_addr).await.unwrap();
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let mut reader = BufReader::new(tls);

    // 1. Greeting
    let mut greeting = String::new();
    reader.read_line(&mut greeting).await.unwrap();
    assert!(greeting.starts_with("* OK [CAPABILITY"), "greeting={greeting}");

    // 2. CAPABILITY
    reader.get_mut().write_all(b"C1 CAPABILITY\r\n").await.unwrap();
    let cap_lines = read_imap_until_tag(&mut reader, "C1").await;
    assert!(cap_lines.iter().any(|l| l.contains("IDLE") && l.contains("MOVE")));

    // 3. LOGIN
    reader
        .get_mut()
        .write_all(format!("C2 LOGIN {TEST_USER} {TEST_PASS}\r\n").as_bytes())
        .await
        .unwrap();
    let login_lines = read_imap_until_tag(&mut reader, "C2").await;
    assert!(login_lines.last().unwrap().starts_with("C2 OK"));

    // 4. LIST
    reader.get_mut().write_all(b"C3 LIST \"\" \"*\"\r\n").await.unwrap();
    let list_lines = read_imap_until_tag(&mut reader, "C3").await;
    assert!(list_lines.iter().any(|l| l.contains("\"INBOX\"")));
    assert!(list_lines.iter().any(|l| l.contains("\"Archive\"")));

    // 5. CREATE / RENAME / DELETE folder
    reader.get_mut().write_all(b"C3A CREATE Projects\r\n").await.unwrap();
    assert!(read_imap_until_tag(&mut reader, "C3A").await.last().unwrap().starts_with("C3A OK"));
    reader.get_mut().write_all(b"C3B RENAME Projects Work\r\n").await.unwrap();
    assert!(read_imap_until_tag(&mut reader, "C3B").await.last().unwrap().starts_with("C3B OK"));
    reader.get_mut().write_all(b"C3C DELETE Work\r\n").await.unwrap();
    assert!(read_imap_until_tag(&mut reader, "C3C").await.last().unwrap().starts_with("C3C OK"));

    // 6. SELECT INBOX
    reader.get_mut().write_all(b"C4 SELECT INBOX\r\n").await.unwrap();
    let sel_lines = read_imap_until_tag(&mut reader, "C4").await;
    assert!(sel_lines.iter().any(|l| l == "* 1 EXISTS"));
    assert!(sel_lines.last().unwrap().contains("[READ-WRITE]"));

    // 7. FETCH 1 (FLAGS BODY[])
    reader
        .get_mut()
        .write_all(b"C5 FETCH 1 (FLAGS BODY[])\r\n")
        .await
        .unwrap();
    let fetch_lines = read_imap_until_tag(&mut reader, "C5").await;
    let joined_fetch = fetch_lines.join("\n");
    assert!(joined_fetch.contains("Subject: Welcome to Cockpit Tower"));
    assert!(joined_fetch.contains("Hello from mock Tower JMAP!"));

    // 8. STORE 1 +FLAGS (\Seen \Flagged)
    reader
        .get_mut()
        .write_all(b"C6 STORE 1 +FLAGS (\\Seen \\Flagged)\r\n")
        .await
        .unwrap();
    let store_lines = read_imap_until_tag(&mut reader, "C6").await;
    assert!(store_lines.iter().any(|l| l.contains("\\Seen") && l.contains("\\Flagged")));
    {
        let st = state.lock().await;
        assert_eq!(st.emails[0].keywords.get("$seen"), Some(&true));
        assert_eq!(st.emails[0].keywords.get("$flagged"), Some(&true));
    }

    // 9. APPEND literal message
    let appended_mime = "From: alice@example.com\r\nTo: bob@example.com\r\nSubject: Appended Note\r\n\r\nAppended body content.\r\n";
    reader
        .get_mut()
        .write_all(format!("C7 APPEND INBOX (\\Draft) {{{}}}\r\n", appended_mime.len()).as_bytes())
        .await
        .unwrap();
    let mut cont = String::new();
    reader.read_line(&mut cont).await.unwrap();
    assert!(cont.starts_with('+'), "expected continuation, got {cont}");
    reader
        .get_mut()
        .write_all(format!("{appended_mime}\r\n").as_bytes())
        .await
        .unwrap();
    let append_lines = read_imap_until_tag(&mut reader, "C7").await;
    assert!(append_lines.last().unwrap().contains("APPENDUID"));
    assert_eq!(state.lock().await.emails.len(), 2);

    // 10. MOVE 2 Archive
    reader
        .get_mut()
        .write_all(b"C8 MOVE 2 Archive\r\n")
        .await
        .unwrap();
    let move_lines = read_imap_until_tag(&mut reader, "C8").await;
    assert!(move_lines.iter().any(|l| l == "* 2 EXPUNGE"));
    assert!(move_lines.last().unwrap().starts_with("C8 OK"));
    {
        let st = state.lock().await;
        let moved = st.emails.iter().find(|e| e.subject == "Appended Note").unwrap();
        assert_eq!(moved.mailbox_id, "archived");
    }

    // 11. STORE \Deleted + EXPUNGE
    reader
        .get_mut()
        .write_all(b"C9 STORE 1 +FLAGS (\\Deleted)\r\n")
        .await
        .unwrap();
    assert!(read_imap_until_tag(&mut reader, "C9").await.last().unwrap().starts_with("C9 OK"));
    reader.get_mut().write_all(b"C10 EXPUNGE\r\n").await.unwrap();
    let exp_lines = read_imap_until_tag(&mut reader, "C10").await;
    assert!(exp_lines.iter().any(|l| l == "* 1 EXPUNGE"));
    assert_eq!(state.lock().await.emails.len(), 1);

    // 12. LOGOUT
    reader.get_mut().write_all(b"C11 LOGOUT\r\n").await.unwrap();
    let logout_lines = read_imap_until_tag(&mut reader, "C11").await;
    assert!(logout_lines.iter().any(|l| l.starts_with("* BYE")));

    gw.abort_all();
}

#[tokio::test]
async fn test_imap_starttls_rejects_plaintext_login_then_upgrades() {
    let state = Arc::new(Mutex::new(MockTowerState::new()));
    let mock_addr = spawn_mock_tower(Arc::clone(&state)).await;
    let gw = start_gateway(test_gateway_config(mock_addr)).await.unwrap();
    let connector = build_test_tls_connector(gw.ephemeral_cert_der.as_ref().unwrap());

    let tcp = TcpStream::connect(gw.imap_starttls_addr).await.unwrap();
    let mut reader = BufReader::new(tcp);

    let mut greeting = String::new();
    reader.read_line(&mut greeting).await.unwrap();
    assert!(greeting.contains("STARTTLS") && greeting.contains("LOGINDISABLED"));

    // Must refuse LOGIN before STARTTLS
    reader
        .get_mut()
        .write_all(format!("A1 LOGIN {TEST_USER} {TEST_PASS}\r\n").as_bytes())
        .await
        .unwrap();
    let login_refused = read_imap_until_tag(&mut reader, "A1").await;
    assert!(
        login_refused[0].contains("A1 NO [PRIVACYREQUIRED]"),
        "expected PRIVACYREQUIRED, got {login_refused:?}"
    );

    // Issue STARTTLS
    reader.get_mut().write_all(b"A2 STARTTLS\r\n").await.unwrap();
    let stls = read_imap_until_tag(&mut reader, "A2").await;
    assert!(stls[0].starts_with("A2 OK"));

    // Upgrade underlying TcpStream to TLS
    let raw_tcp = reader.into_inner();
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), raw_tcp)
        .await
        .unwrap();
    let mut tls_reader = BufReader::new(tls);

    // Authenticate & list folders over upgraded TLS
    tls_reader
        .get_mut()
        .write_all(format!("A3 LOGIN {TEST_USER} {TEST_PASS}\r\n").as_bytes())
        .await
        .unwrap();
    assert!(read_imap_until_tag(&mut tls_reader, "A3")
        .await
        .last()
        .unwrap()
        .starts_with("A3 OK"));

    tls_reader
        .get_mut()
        .write_all(b"A4 LIST \"\" \"*\"\r\n")
        .await
        .unwrap();
    let list_lines = read_imap_until_tag(&mut tls_reader, "A4").await;
    assert!(list_lines.iter().any(|l| l.contains("\"INBOX\"")));

    tls_reader.get_mut().write_all(b"A5 LOGOUT\r\n").await.unwrap();
    let _ = read_imap_until_tag(&mut tls_reader, "A5").await;

    gw.abort_all();
}

#[tokio::test]
async fn test_imap_idle_detects_new_mail_over_tls() {
    std::env::set_var("IMAP_IDLE_POLL_MS", "250");
    let state = Arc::new(Mutex::new(MockTowerState::new()));
    let mock_addr = spawn_mock_tower(Arc::clone(&state)).await;
    let gw = start_gateway(test_gateway_config(mock_addr)).await.unwrap();
    let connector = build_test_tls_connector(gw.ephemeral_cert_der.as_ref().unwrap());

    let tcp = TcpStream::connect(gw.imap_tls_addr).await.unwrap();
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let mut reader = BufReader::new(tls);

    let mut greeting = String::new();
    reader.read_line(&mut greeting).await.unwrap();

    reader
        .get_mut()
        .write_all(format!("I1 LOGIN {TEST_USER} {TEST_PASS}\r\n").as_bytes())
        .await
        .unwrap();
    assert!(read_imap_until_tag(&mut reader, "I1").await.last().unwrap().starts_with("I1 OK"));

    reader.get_mut().write_all(b"I2 SELECT INBOX\r\n").await.unwrap();
    let _ = read_imap_until_tag(&mut reader, "I2").await;

    reader.get_mut().write_all(b"I3 IDLE\r\n").await.unwrap();
    let mut idling = String::new();
    reader.read_line(&mut idling).await.unwrap();
    assert!(idling.starts_with("+ idling"), "got {idling}");

    // Deliver a new email in mock Tower
    {
        let mut st = state.lock().await;
        st.emails.push(MockEmail {
            id: "msg_idle_2".to_string(),
            imap_uid: Some(102),
            mailbox_id: "inbox".to_string(),
            keywords: HashMap::new(),
            from: "alerts@tower.test".to_string(),
            to: TEST_USER.to_string(),
            subject: "Live IDLE push".to_string(),
            body: "Fresh mail".to_string(),
            raw_rfc822: None,
        });
        st.email_state += 1;
    }

    let mut push_line = String::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        reader.read_line(&mut push_line),
    )
    .await
    .expect("timed out waiting for IDLE EXISTS")
    .unwrap();
    assert_eq!(push_line.trim(), "* 2 EXISTS");

    reader.get_mut().write_all(b"DONE\r\n").await.unwrap();
    let done = read_imap_until_tag(&mut reader, "I3").await;
    assert!(done.last().unwrap().starts_with("I3 OK"));

    gw.abort_all();
}

async fn read_smtp_reply<R: AsyncBufReadExt + Unpin>(reader: &mut R) -> Vec<String> {
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await.expect("read smtp line");
        assert!(n > 0, "unexpected SMTP EOF");
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]).to_string();
        let continues = trimmed.len() >= 4 && trimmed.as_bytes()[3] == b'-';
        lines.push(trimmed);
        if !continues {
            break;
        }
    }
    lines
}

#[tokio::test]
async fn test_smtp_starttls_and_implicit_tls_with_hmac_attestation() {
    let state = Arc::new(Mutex::new(MockTowerState::new()));
    let mock_addr = spawn_mock_tower(Arc::clone(&state)).await;
    let gw = start_gateway(test_gateway_config(mock_addr)).await.unwrap();
    let connector = build_test_tls_connector(gw.ephemeral_cert_der.as_ref().unwrap());

    // --- Part A: SMTP STARTTLS (587) ---
    let tcp = TcpStream::connect(gw.smtp_starttls_addr).await.unwrap();
    let mut reader = BufReader::new(tcp);

    let greet = read_smtp_reply(&mut reader).await;
    assert!(greet[0].starts_with("220 "));

    reader.get_mut().write_all(b"EHLO mail.client.test\r\n").await.unwrap();
    let ehlo = read_smtp_reply(&mut reader).await;
    assert!(ehlo.iter().any(|l| l.contains("STARTTLS")));
    assert!(!ehlo.iter().any(|l| l.contains("AUTH")));

    // Reject AUTH before STARTTLS
    let auth_plain_b64 = BASE64.encode(format!("\0{TEST_USER}\0{TEST_PASS}"));
    reader
        .get_mut()
        .write_all(format!("AUTH PLAIN {auth_plain_b64}\r\n").as_bytes())
        .await
        .unwrap();
    let auth_refused = read_smtp_reply(&mut reader).await;
    assert!(auth_refused[0].starts_with("530 "), "got {auth_refused:?}");

    // Upgrade via STARTTLS
    reader.get_mut().write_all(b"STARTTLS\r\n").await.unwrap();
    let stls = read_smtp_reply(&mut reader).await;
    assert!(stls[0].starts_with("220 "));

    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), reader.into_inner())
        .await
        .unwrap();
    let mut tls_reader = BufReader::new(tls);

    tls_reader.get_mut().write_all(b"EHLO mail.client.test\r\n").await.unwrap();
    let ehlo_tls = read_smtp_reply(&mut tls_reader).await;
    assert!(ehlo_tls.iter().any(|l| l.contains("AUTH PLAIN LOGIN")));

    tls_reader
        .get_mut()
        .write_all(format!("AUTH PLAIN {auth_plain_b64}\r\n").as_bytes())
        .await
        .unwrap();
    assert!(read_smtp_reply(&mut tls_reader).await[0].starts_with("235 "));

    tls_reader
        .get_mut()
        .write_all(format!("MAIL FROM:<{TEST_USER}>\r\n").as_bytes())
        .await
        .unwrap();
    assert!(read_smtp_reply(&mut tls_reader).await[0].starts_with("250 "));

    tls_reader
        .get_mut()
        .write_all(b"RCPT TO:<bob@example.com>\r\n")
        .await
        .unwrap();
    assert!(read_smtp_reply(&mut tls_reader).await[0].starts_with("250 "));

    tls_reader.get_mut().write_all(b"DATA\r\n").await.unwrap();
    assert!(read_smtp_reply(&mut tls_reader).await[0].starts_with("354 "));

    // Include a dot-stuffed line `..leading-dot` to verify RFC 5321 unstuffing
    let mime_wire = "From: alice@example.com\r\nTo: bob@example.com\r\nSubject: TLS SMTP Test\r\n\r\nHello Bob!\r\n..leading-dot\r\n.\r\n";
    tls_reader.get_mut().write_all(mime_wire.as_bytes()).await.unwrap();
    let data_reply = read_smtp_reply(&mut tls_reader).await;
    assert!(data_reply[0].starts_with("250 "), "got {data_reply:?}");

    // Verify mock Tower received exact dot-unstuffed MIME + verified HMAC header
    {
        let st = state.lock().await;
        assert_eq!(st.smtp_submissions.len(), 1);
        let sub = &st.smtp_submissions[0];
        assert_eq!(sub.mail_from, TEST_USER);
        assert_eq!(sub.rcpt_to, vec!["bob@example.com"]);
        assert!(sub.raw_mime.contains("\r\n.leading-dot\r\n"));
        assert!(sub.hmac_verified);
        assert!(sub
            .gateway_auth_header
            .as_deref()
            .unwrap()
            .contains("ip=127.0.0.1;sig="));
    }

    // Verify upstream 429 -> SMTP 451 translation
    tls_reader
        .get_mut()
        .write_all(format!("MAIL FROM:<{TEST_USER}>\r\n").as_bytes())
        .await
        .unwrap();
    let _ = read_smtp_reply(&mut tls_reader).await;
    tls_reader
        .get_mut()
        .write_all(b"RCPT TO:<ratelimit@example.com>\r\n")
        .await
        .unwrap();
    let _ = read_smtp_reply(&mut tls_reader).await;
    tls_reader.get_mut().write_all(b"DATA\r\n").await.unwrap();
    let _ = read_smtp_reply(&mut tls_reader).await;
    tls_reader
        .get_mut()
        .write_all(b"Subject: RL\r\n\r\nhi\r\n.\r\n")
        .await
        .unwrap();
    let rl_reply = read_smtp_reply(&mut tls_reader).await;
    assert!(rl_reply[0].starts_with("451 "), "expected 451, got {rl_reply:?}");

    tls_reader.get_mut().write_all(b"QUIT\r\n").await.unwrap();
    let _ = read_smtp_reply(&mut tls_reader).await;

    // --- Part B: SMTP Implicit TLS (465) with AUTH LOGIN ---
    let tcp2 = TcpStream::connect(gw.smtp_tls_addr).await.unwrap();
    let tls2 = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp2)
        .await
        .unwrap();
    let mut r2 = BufReader::new(tls2);
    assert!(read_smtp_reply(&mut r2).await[0].starts_with("220 "));

    r2.get_mut().write_all(b"EHLO smtps.test\r\n").await.unwrap();
    let _ = read_smtp_reply(&mut r2).await;

    r2.get_mut().write_all(b"AUTH LOGIN\r\n").await.unwrap();
    assert!(read_smtp_reply(&mut r2).await[0].starts_with("334 "));
    r2.get_mut()
        .write_all(format!("{}\r\n", BASE64.encode(TEST_USER)).as_bytes())
        .await
        .unwrap();
    assert!(read_smtp_reply(&mut r2).await[0].starts_with("334 "));
    r2.get_mut()
        .write_all(format!("{}\r\n", BASE64.encode(TEST_PASS)).as_bytes())
        .await
        .unwrap();
    assert!(read_smtp_reply(&mut r2).await[0].starts_with("235 "));

    r2.get_mut()
        .write_all(format!("MAIL FROM:<{TEST_USER}>\r\n").as_bytes())
        .await
        .unwrap();
    assert!(read_smtp_reply(&mut r2).await[0].starts_with("250 "));
    r2.get_mut()
        .write_all(b"RCPT TO:<carol@example.com>\r\n")
        .await
        .unwrap();
    assert!(read_smtp_reply(&mut r2).await[0].starts_with("250 "));
    r2.get_mut().write_all(b"DATA\r\n").await.unwrap();
    assert!(read_smtp_reply(&mut r2).await[0].starts_with("354 "));
    r2.get_mut()
        .write_all(b"From: alice@example.com\r\nTo: carol@example.com\r\nSubject: SMTPS\r\n\r\nImplicit TLS works!\r\n.\r\n")
        .await
        .unwrap();
    assert!(read_smtp_reply(&mut r2).await[0].starts_with("250 "));

    r2.get_mut().write_all(b"QUIT\r\n").await.unwrap();
    let _ = read_smtp_reply(&mut r2).await;

    assert_eq!(state.lock().await.smtp_submissions.len(), 2);

    gw.abort_all();
}

#[tokio::test]
async fn test_healthz_endpoint_and_fail_fast_flag() {
    // Verify fail-fast when TOWER_EXPERIMENTAL_GATEWAY is not set and --allow-test is absent
    std::env::remove_var("TOWER_EXPERIMENTAL_GATEWAY");
    let err = GatewayConfig::from_env_and_args(Vec::<&str>::new()).unwrap_err();
    assert!(matches!(err, ConfigError::ExperimentalFlagRequired));

    // Verify /healthz returns 200 OK JSON
    let state = Arc::new(Mutex::new(MockTowerState::new()));
    let mock_addr = spawn_mock_tower(state).await;
    let gw = start_gateway(test_gateway_config(mock_addr)).await.unwrap();

    let mut s = TcpStream::connect(gw.health_addr).await.unwrap();
    s.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 200 OK"));
    assert!(resp.contains(r#"{"ok":true,"service":"tower-gateway"}"#));

    gw.abort_all();
}

#[tokio::test]
async fn test_imap_rejects_reauth_and_revoked_creds_cannot_fetch_body() {
    let state = Arc::new(Mutex::new(MockTowerState::new()));
    let mock_addr = spawn_mock_tower(Arc::clone(&state)).await;
    let gw = start_gateway(test_gateway_config(mock_addr)).await.unwrap();
    let connector = build_test_tls_connector(gw.ephemeral_cert_der.as_ref().unwrap());

    let tcp = TcpStream::connect(gw.imap_tls_addr).await.unwrap();
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let mut reader = BufReader::new(tls);

    let mut greeting = String::new();
    reader.read_line(&mut greeting).await.unwrap();

    // Authenticate once
    reader
        .get_mut()
        .write_all(format!("R1 LOGIN {TEST_USER} {TEST_PASS}\r\n").as_bytes())
        .await
        .unwrap();
    assert!(read_imap_until_tag(&mut reader, "R1")
        .await
        .last()
        .unwrap()
        .starts_with("R1 OK"));

    // Select INBOX (caches only lightweight metadata, never full bodies)
    reader.get_mut().write_all(b"R2 SELECT INBOX\r\n").await.unwrap();
    assert!(read_imap_until_tag(&mut reader, "R2")
        .await
        .last()
        .unwrap()
        .starts_with("R2 OK"));

    // Reject re-authentication via LOGIN and AUTHENTICATE while already authenticated
    reader
        .get_mut()
        .write_all(format!("R3 LOGIN {TEST_USER} {TEST_PASS}\r\n").as_bytes())
        .await
        .unwrap();
    let reauth_login = read_imap_until_tag(&mut reader, "R3").await;
    assert!(
        reauth_login.last().unwrap().contains("R3 BAD Already authenticated"),
        "expected BAD Already authenticated, got {reauth_login:?}"
    );

    let auth_plain_b64 = BASE64.encode(format!("\0{TEST_USER}\0{TEST_PASS}"));
    reader
        .get_mut()
        .write_all(format!("R4 AUTHENTICATE PLAIN {auth_plain_b64}\r\n").as_bytes())
        .await
        .unwrap();
    let reauth_sasl = read_imap_until_tag(&mut reader, "R4").await;
    assert!(
        reauth_sasl.last().unwrap().contains("R4 BAD Already authenticated"),
        "expected BAD Already authenticated, got {reauth_sasl:?}"
    );

    // Revoke credentials upstream; on-demand FETCH BODY[] must immediately fail
    state.lock().await.auth_revoked = true;
    reader
        .get_mut()
        .write_all(b"R5 FETCH 1 (BODY[])\r\n")
        .await
        .unwrap();
    let revoked_fetch = read_imap_until_tag(&mut reader, "R5").await;
    let joined = revoked_fetch.join("\n");
    assert!(
        revoked_fetch.last().unwrap().starts_with("R5 NO"),
        "expected NO after revocation, got {revoked_fetch:?}"
    );
    assert!(
        !joined.contains("Hello from mock Tower JMAP!"),
        "revoked credentials must never read cached message body"
    );

    gw.abort_all();
}

#[tokio::test]
async fn test_imap_envelope_framing_and_fetch_deduplication() {
    let state = Arc::new(Mutex::new(MockTowerState::new()));
    {
        let mut st = state.lock().await;
        st.emails[0].subject = "Evil\r\n* 999 FETCH (FLAGS (\\Seen))\r\nInjected\0Subject".to_string();
    }
    let mock_addr = spawn_mock_tower(Arc::clone(&state)).await;
    let gw = start_gateway(test_gateway_config(mock_addr)).await.unwrap();
    let connector = build_test_tls_connector(gw.ephemeral_cert_der.as_ref().unwrap());

    let tcp = TcpStream::connect(gw.imap_tls_addr).await.unwrap();
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let mut reader = BufReader::new(tls);

    let mut greeting = String::new();
    reader.read_line(&mut greeting).await.unwrap();

    reader
        .get_mut()
        .write_all(format!("E1 LOGIN {TEST_USER} {TEST_PASS}\r\n").as_bytes())
        .await
        .unwrap();
    let _ = read_imap_until_tag(&mut reader, "E1").await;

    reader.get_mut().write_all(b"E2 SELECT INBOX\r\n").await.unwrap();
    let _ = read_imap_until_tag(&mut reader, "E2").await;

    // Fetch ENVELOPE + duplicate BODY[] items
    reader
        .get_mut()
        .write_all(b"E3 FETCH 1 (ENVELOPE BODY[] BODY[] BODY.PEEK[] RFC822)\r\n")
        .await
        .unwrap();
    let fetch_lines = read_imap_until_tag(&mut reader, "E3").await;
    assert!(fetch_lines.last().unwrap().starts_with("E3 OK"));
    // No forged untagged `* 999 FETCH` line should appear
    assert!(
        !fetch_lines.iter().any(|l| l.starts_with("* 999 FETCH")),
        "IMAP framing injection detected in {fetch_lines:?}"
    );
    // BODY[] literal should only be emitted once (deduplicated)
    let joined = fetch_lines.join("\n");
    assert_eq!(
        joined.matches("Hello from mock Tower JMAP!").count(),
        1,
        "repeated BODY[] items must be deduplicated"
    );

    gw.abort_all();
}

#[tokio::test]
async fn test_imap_auth_rate_limiter_blocks_before_upstream() {
    let state = Arc::new(Mutex::new(MockTowerState::new()));
    let mock_addr = spawn_mock_tower(Arc::clone(&state)).await;
    let gw = start_gateway(test_gateway_config(mock_addr)).await.unwrap();
    let connector = build_test_tls_connector(gw.ephemeral_cert_der.as_ref().unwrap());

    let tcp = TcpStream::connect(gw.imap_tls_addr).await.unwrap();
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let mut reader = BufReader::new(tls);

    let mut greeting = String::new();
    reader.read_line(&mut greeting).await.unwrap();

    for i in 1..=15 {
        reader
            .get_mut()
            .write_all(format!("B{i} LOGIN {TEST_USER} wrong-password\r\n").as_bytes())
            .await
            .unwrap();
        let res = read_imap_until_tag(&mut reader, &format!("B{i}")).await;
        assert!(res.last().unwrap().starts_with(&format!("B{i} NO")));
    }

    let upstream_after_15 = state.lock().await.auth_request_count;
    assert_eq!(upstream_after_15, 15);

    // 16th attempt must be rejected locally without hitting upstream Worker
    reader
        .get_mut()
        .write_all(format!("B16 LOGIN {TEST_USER} {TEST_PASS}\r\n").as_bytes())
        .await
        .unwrap();
    let blocked = read_imap_until_tag(&mut reader, "B16").await;
    assert!(
        blocked.last().unwrap().contains("Too many authentication failures"),
        "expected local rate limit rejection, got {blocked:?}"
    );
    assert_eq!(
        state.lock().await.auth_request_count,
        15,
        "rate-limited attempt must not call upstream"
    );

    gw.abort_all();
}

#[tokio::test]
async fn test_imap_idle_does_not_reload_mailbox_on_poll_errors() {
    std::env::set_var("IMAP_IDLE_POLL_MS", "150");
    let state = Arc::new(Mutex::new(MockTowerState::new()));
    let mock_addr = spawn_mock_tower(Arc::clone(&state)).await;
    let gw = start_gateway(test_gateway_config(mock_addr)).await.unwrap();
    let connector = build_test_tls_connector(gw.ephemeral_cert_der.as_ref().unwrap());

    let tcp = TcpStream::connect(gw.imap_tls_addr).await.unwrap();
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let mut reader = BufReader::new(tls);

    let mut greeting = String::new();
    reader.read_line(&mut greeting).await.unwrap();

    reader
        .get_mut()
        .write_all(format!("P1 LOGIN {TEST_USER} {TEST_PASS}\r\n").as_bytes())
        .await
        .unwrap();
    let _ = read_imap_until_tag(&mut reader, "P1").await;

    reader.get_mut().write_all(b"P2 SELECT INBOX\r\n").await.unwrap();
    let _ = read_imap_until_tag(&mut reader, "P2").await;

    let queries_before_idle = state.lock().await.email_query_count;
    state.lock().await.fail_events = true;

    reader.get_mut().write_all(b"P3 IDLE\r\n").await.unwrap();
    let mut idling = String::new();
    reader.read_line(&mut idling).await.unwrap();
    assert!(idling.starts_with("+ idling"));

    tokio::time::sleep(std::time::Duration::from_millis(500)).await;

    reader.get_mut().write_all(b"DONE\r\n").await.unwrap();
    let done = read_imap_until_tag(&mut reader, "P3").await;
    assert!(done.last().unwrap().starts_with("P3 OK"));

    assert_eq!(
        state.lock().await.email_query_count,
        queries_before_idle,
        "IDLE poll errors must never trigger mailbox reload"
    );

    gw.abort_all();
}

#[test]
fn test_upstream_url_parsing_blocks_spoofed_loopback_hosts() {
    assert!(validate_upstream_url("http://127.0.0.1.evil.com", true).is_err());
    assert!(validate_upstream_url("http://localhost.evil.com:8787", true).is_err());
    assert!(validate_upstream_url("http://127.0.0.1:8787", false).is_err());
    assert!(validate_upstream_url("http://127.0.0.1:8787", true).is_ok());
    assert!(validate_upstream_url("http://[::1]:8787", true).is_ok());
    assert!(validate_upstream_url("https://tower.example.com", false).is_ok());

    assert!(TowerClient::new("http://127.0.0.1.evil.com".to_string(), None).is_err());
    assert!(TowerClient::new("http://127.0.0.1:8787".to_string(), None).is_ok());
}

#[tokio::test]
async fn test_imap_shared_namespace_persistent_uids_upload_append_pagination_and_idle_expunge() {
    std::env::set_var("IMAP_IDLE_POLL_MS", "200");
    let state = Arc::new(Mutex::new(MockTowerState::new()));
    {
        let mut st = state.lock().await;
        st.shared_account_address = Some("team@example.com".to_string());
        st.enable_upload_endpoint = true;
        st.shared_emails.push(MockEmail {
            id: "smsg_1".to_string(),
            imap_uid: Some(555),
            mailbox_id: "inbox".to_string(),
            keywords: HashMap::new(),
            from: "partner@external.org".to_string(),
            to: "team@example.com".to_string(),
            subject: "Shared Inbox Item".to_string(),
            body: "Shared body text\r\n".to_string(),
            raw_rfc822: None,
        });
        // Add 120 more messages in primary INBOX to verify >100 pagination
        for i in 2..=121u32 {
            st.emails.push(MockEmail {
                id: format!("msg_{i}"),
                imap_uid: Some(100 + i),
                mailbox_id: "inbox".to_string(),
                keywords: HashMap::new(),
                from: "bulk@example.org".to_string(),
                to: TEST_USER.to_string(),
                subject: format!("Paginated #{i}"),
                body: format!("Body #{i}\r\n"),
                raw_rfc822: None,
            });
        }
    }

    let mock_addr = spawn_mock_tower(Arc::clone(&state)).await;
    let gw = start_gateway(test_gateway_config(mock_addr)).await.unwrap();
    let connector = build_test_tls_connector(gw.ephemeral_cert_der.as_ref().unwrap());

    let tcp = TcpStream::connect(gw.imap_tls_addr).await.unwrap();
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let mut reader = BufReader::new(tls);
    let mut greeting = String::new();
    reader.read_line(&mut greeting).await.unwrap();

    reader
        .get_mut()
        .write_all(format!("P1 LOGIN {TEST_USER} {TEST_PASS}\r\n").as_bytes())
        .await
        .unwrap();
    assert!(read_imap_until_tag(&mut reader, "P1").await.last().unwrap().starts_with("P1 OK"));

    // 1. NAMESPACE includes Shared/
    reader.get_mut().write_all(b"P2 NAMESPACE\r\n").await.unwrap();
    let ns_lines = read_imap_until_tag(&mut reader, "P2").await;
    assert!(ns_lines
        .iter()
        .any(|l| l == "* NAMESPACE ((\"\" \"/\")) ((\"Shared/\" \"/\")) NIL"));

    // 2. LIST exposes Shared/team@example.com/INBOX
    reader.get_mut().write_all(b"P3 LIST \"\" \"*\"\r\n").await.unwrap();
    let list_lines = read_imap_until_tag(&mut reader, "P3").await;
    assert!(
        list_lines.iter().any(|l| l.contains("\"Shared/team@example.com/INBOX\"")),
        "list={list_lines:?}"
    );

    // 3. SELECT primary INBOX paginates all 121 messages and exposes UIDVALIDITY 777
    reader.get_mut().write_all(b"P4 SELECT INBOX\r\n").await.unwrap();
    let sel_lines = read_imap_until_tag(&mut reader, "P4").await;
    assert!(sel_lines.iter().any(|l| l == "* 121 EXISTS"), "sel={sel_lines:?}");
    assert!(sel_lines.iter().any(|l| l.contains("[UIDVALIDITY 777]")), "sel={sel_lines:?}");

    // 4. SELECT Shared/team@example.com/INBOX & FETCH persistent UID 555
    reader
        .get_mut()
        .write_all(b"P5 SELECT \"Shared/team@example.com/INBOX\"\r\n")
        .await
        .unwrap();
    let shared_sel = read_imap_until_tag(&mut reader, "P5").await;
    assert!(shared_sel.iter().any(|l| l == "* 1 EXISTS"), "shared={shared_sel:?}");

    reader.get_mut().write_all(b"P6 FETCH 1 (UID BODY[])\r\n").await.unwrap();
    let shared_fetch = read_imap_until_tag(&mut reader, "P6").await.join("\n");
    assert!(shared_fetch.contains("UID 555"), "fetch={shared_fetch}");
    assert!(shared_fetch.contains("Shared Inbox Item"), "fetch={shared_fetch}");

    // 5. APPEND uses real POST /jmap/upload + Email/import
    let raw_msg = "From: alice@example.com\r\nSubject: Blob Uploaded\r\n\r\nUploaded via JMAP blob!\r\n";
    reader
        .get_mut()
        .write_all(format!("P7 APPEND \"Shared/team@example.com/INBOX\" {{{}}}\r\n", raw_msg.len()).as_bytes())
        .await
        .unwrap();
    let mut cont = String::new();
    reader.read_line(&mut cont).await.unwrap();
    assert!(cont.starts_with('+'));
    reader
        .get_mut()
        .write_all(format!("{raw_msg}\r\n").as_bytes())
        .await
        .unwrap();
    let app_lines = read_imap_until_tag(&mut reader, "P7").await;
    assert!(app_lines.last().unwrap().contains("[APPENDUID 777 "), "app={app_lines:?}");
    assert!(!state.lock().await.uploaded_blobs.is_empty(), "expected /jmap/upload blob");

    // 6. IDLE emits real * <seq> EXPUNGE when a message disappears
    reader.get_mut().write_all(b"P8 IDLE\r\n").await.unwrap();
    let mut idling = String::new();
    reader.read_line(&mut idling).await.unwrap();
    assert!(idling.starts_with("+ idling"));

    {
        let mut st = state.lock().await;
        st.shared_emails.retain(|e| e.id != "smsg_1");
        st.email_state += 1;
    }

    let mut expunge_line = String::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        reader.read_line(&mut expunge_line),
    )
    .await
    .expect("timed out waiting for IDLE EXPUNGE")
    .unwrap();
    assert_eq!(expunge_line.trim(), "* 1 EXPUNGE");

    reader.get_mut().write_all(b"DONE\r\n").await.unwrap();
    assert!(read_imap_until_tag(&mut reader, "P8").await.last().unwrap().starts_with("P8 OK"));

    gw.abort_all();
}

#[tokio::test]
async fn test_smtp_transactional_auth_and_quota_452_mapping() {
    let state = Arc::new(Mutex::new(MockTowerState::new()));
    let mock_addr = spawn_mock_tower(Arc::clone(&state)).await;
    let gw = start_gateway(test_gateway_config(mock_addr)).await.unwrap();
    let connector = build_test_tls_connector(gw.ephemeral_cert_der.as_ref().unwrap());

    let tcp = TcpStream::connect(gw.smtp_tls_addr).await.unwrap();
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let mut reader = BufReader::new(tls);
    assert!(read_smtp_reply(&mut reader).await[0].starts_with("220 "));

    reader.get_mut().write_all(b"EHLO app.example.com\r\n").await.unwrap();
    let _ = read_smtp_reply(&mut reader).await;

    // Transactional SMTP user (fails /jmap/session, succeeds via verifyAuthOnly on /api/v1/gateway/smtp-submit)
    let tx_auth_b64 = BASE64.encode("\0tx_smtp\0tx-secret-123");
    reader
        .get_mut()
        .write_all(format!("AUTH PLAIN {tx_auth_b64}\r\n").as_bytes())
        .await
        .unwrap();
    let auth_reply = read_smtp_reply(&mut reader).await;
    assert!(auth_reply[0].starts_with("235 "), "expected 235, got {auth_reply:?}");

    // Quota 429 maps to SMTP 452
    reader
        .get_mut()
        .write_all(b"MAIL FROM:<noreply@example.com>\r\n")
        .await
        .unwrap();
    let _ = read_smtp_reply(&mut reader).await;
    reader
        .get_mut()
        .write_all(b"RCPT TO:<quota@example.com>\r\n")
        .await
        .unwrap();
    let _ = read_smtp_reply(&mut reader).await;
    reader.get_mut().write_all(b"DATA\r\n").await.unwrap();
    let _ = read_smtp_reply(&mut reader).await;
    reader
        .get_mut()
        .write_all(b"From: noreply@example.com\r\nTo: quota@example.com\r\nSubject: Quota\r\n\r\nhi\r\n.\r\n")
        .await
        .unwrap();
    let quota_reply = read_smtp_reply(&mut reader).await;
    assert!(quota_reply[0].starts_with("452 "), "expected 452, got {quota_reply:?}");

    // 403 maps to SMTP 550
    reader
        .get_mut()
        .write_all(b"MAIL FROM:<forged@evil.example>\r\n")
        .await
        .unwrap();
    let _ = read_smtp_reply(&mut reader).await;
    reader
        .get_mut()
        .write_all(b"RCPT TO:<ok@example.com>\r\n")
        .await
        .unwrap();
    let _ = read_smtp_reply(&mut reader).await;
    reader.get_mut().write_all(b"DATA\r\n").await.unwrap();
    let _ = read_smtp_reply(&mut reader).await;
    reader
        .get_mut()
        .write_all(b"From: forged@evil.example\r\nTo: ok@example.com\r\nSubject: Denied\r\n\r\nhi\r\n.\r\n")
        .await
        .unwrap();
    let denied_reply = read_smtp_reply(&mut reader).await;
    assert!(denied_reply[0].starts_with("550 "), "expected 550, got {denied_reply:?}");

    reader.get_mut().write_all(b"QUIT\r\n").await.unwrap();
    let _ = read_smtp_reply(&mut reader).await;

    gw.abort_all();
}
