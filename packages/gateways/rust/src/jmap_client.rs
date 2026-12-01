use crate::config::is_exact_loopback_host;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use hmac::{Hmac, Mac};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Sha256;
use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone)]
pub struct AuthCredentials {
    pub email: String,
    pub password: String,
    pub client_ip: String,
}

impl AuthCredentials {
    pub fn basic_header(&self) -> String {
        let encoded = BASE64.encode(format!("{}:{}", self.email, self.password));
        format!("Basic {encoded}")
    }
}

#[derive(Debug, Clone)]
pub struct TowerClient {
    http: reqwest::Client,
    base_url: String,
    base_scheme: String,
    base_host: String,
    base_port: Option<u16>,
    hmac_secret: Option<String>,
}

#[derive(Debug)]
pub enum TowerClientError {
    Unauthorized,
    Forbidden(String),
    RateLimited(String),
    BadRequest(String),
    Upstream(u16, String),
    Network(String),
    Protocol(String),
}

impl std::fmt::Display for TowerClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unauthorized => write!(f, "unauthorized"),
            Self::Forbidden(m) => write!(f, "forbidden: {m}"),
            Self::RateLimited(m) => write!(f, "rate limited: {m}"),
            Self::BadRequest(m) => write!(f, "bad request: {m}"),
            Self::Upstream(code, m) => write!(f, "upstream HTTP {code}: {m}"),
            Self::Network(m) => write!(f, "network error: {m}"),
            Self::Protocol(m) => write!(f, "protocol error: {m}"),
        }
    }
}

impl std::error::Error for TowerClientError {}

pub const MAX_PAGINATED_MESSAGES: usize = 5_000;
const JMAP_QUERY_PAGE_SIZE: u64 = 100;

#[derive(Debug, Clone)]
pub struct JmapAccount {
    pub id: String,
    pub name: String,
    pub address: String,
    pub is_personal: bool,
    pub is_read_only: bool,
}

#[derive(Debug, Clone)]
pub struct JmapSession {
    pub account_id: String,
    pub accounts: Vec<JmapAccount>,
    pub api_url: String,
    pub upload_url: String,
    pub event_source_url: String,
    pub username: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JmapMailbox {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub total_emails: u64,
    #[serde(default)]
    pub unread_emails: u64,
    #[serde(default)]
    pub uid_validity: Option<u32>,
    #[serde(default)]
    pub uid_next: Option<u32>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct EmailAddress {
    #[serde(default)]
    pub name: Option<String>,
    pub email: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct JmapBodyValue {
    pub value: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JmapEmail {
    pub id: String,
    #[serde(default)]
    pub imap_uid: Option<u32>,
    #[serde(default)]
    pub mailbox_ids: HashMap<String, bool>,
    #[serde(default)]
    pub keywords: HashMap<String, bool>,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub received_at: String,
    #[serde(default)]
    pub message_id: Option<Vec<String>>,
    #[serde(default)]
    pub in_reply_to: Option<Vec<String>>,
    #[serde(default)]
    pub from: Vec<EmailAddress>,
    #[serde(default)]
    pub to: Vec<EmailAddress>,
    #[serde(default)]
    pub cc: Vec<EmailAddress>,
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub preview: Option<String>,
    #[serde(default)]
    pub body_values: HashMap<String, JmapBodyValue>,
    #[serde(default)]
    pub raw_rfc822: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EmailChangesResponse {
    pub old_state: String,
    pub new_state: String,
    #[serde(default)]
    pub created: Vec<String>,
    #[serde(default)]
    pub updated: Vec<String>,
    #[serde(default)]
    pub destroyed: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct SmtpSubmitResult {
    pub status_code: u16,
    pub message_id: Option<String>,
    pub detail: String,
}

/// Computes `ts=<unix>;ip=<ip>;sig=<hex>` matching Tower's `POST /api/v1/gateway/smtp-submit`
/// HMAC verification (`HMAC-SHA256(secret, "{ts}:{ip}")`).
pub fn build_gateway_auth_header(secret: &str, client_ip: &str, timestamp_secs: u64) -> String {
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC-SHA256 accepts any key length");
    mac.update(format!("{timestamp_secs}:{client_ip}").as_bytes());
    let sig_hex = hex::encode(mac.finalize().into_bytes());
    format!("ts={timestamp_secs};ip={client_ip};sig={sig_hex}")
}

impl TowerClient {
    pub fn new(base_url: String, hmac_secret: Option<String>) -> Result<Self, TowerClientError> {
        let normalized = base_url.trim().trim_end_matches('/').to_string();
        let parsed = reqwest::Url::parse(&normalized)
            .map_err(|e| TowerClientError::BadRequest(format!("invalid upstream URL: {e}")))?;

        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(TowerClientError::BadRequest(
                "upstream URL must not contain embedded userinfo credentials".to_string(),
            ));
        }

        let host = parsed
            .host_str()
            .filter(|h| !h.is_empty())
            .ok_or_else(|| {
                TowerClientError::BadRequest("upstream URL is missing host".to_string())
            })?
            .to_ascii_lowercase();

        let scheme = parsed.scheme().to_ascii_lowercase();
        match scheme.as_str() {
            "https" => {}
            "http" if is_exact_loopback_host(&host) => {}
            _ => {
                return Err(TowerClientError::BadRequest(
                    "upstream URL must use https:// (or exact loopback http:// in test mode)"
                        .to_string(),
                ));
            }
        }

        let base_port = parsed.port_or_known_default();

        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| TowerClientError::Network(e.to_string()))?;

        Ok(Self {
            http,
            base_url: normalized,
            base_scheme: scheme,
            base_host: host,
            base_port,
            hmac_secret,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn validate_same_origin_url(&self, raw_url: &str) -> Result<String, TowerClientError> {
        let parsed = reqwest::Url::parse(raw_url)
            .map_err(|e| TowerClientError::Protocol(format!("invalid upstream target URL: {e}")))?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(TowerClientError::Protocol(
                "refusing upstream URL with embedded credentials".to_string(),
            ));
        }
        let scheme = parsed.scheme().to_ascii_lowercase();
        let host = parsed
            .host_str()
            .unwrap_or("")
            .to_ascii_lowercase();
        let port = parsed.port_or_known_default();
        if scheme != self.base_scheme || host != self.base_host || port != self.base_port {
            return Err(TowerClientError::Protocol(format!(
                "refusing cross-origin upstream URL (expected {}://{}:{:?})",
                self.base_scheme, self.base_host, self.base_port
            )));
        }
        Ok(parsed.to_string())
    }

    fn apply_auth_headers(
        &self,
        mut req: reqwest::RequestBuilder,
        creds: &AuthCredentials,
    ) -> reqwest::RequestBuilder {
        req = req.header(AUTHORIZATION, creds.basic_header());
        if let Some(secret) = &self.hmac_secret {
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let header_val = build_gateway_auth_header(secret, &creds.client_ip, ts);
            req = req
                .header("X-Tower-Gateway-Auth", header_val)
                .header("X-Tower-Gateway-Timestamp", ts.to_string())
                .header("X-Tower-Gateway-Client-Ip", &creds.client_ip);
        }
        req
    }

    pub async fn get_session(
        &self,
        creds: &AuthCredentials,
    ) -> Result<JmapSession, TowerClientError> {
        let url = format!("{}/jmap/session", self.base_url);
        let resp = self
            .apply_auth_headers(self.http.get(&url), creds)
            .send()
            .await
            .map_err(|e| TowerClientError::Network(e.to_string()))?;

        let status = resp.status().as_u16();
        let body = resp
            .text()
            .await
            .map_err(|e| TowerClientError::Network(e.to_string()))?;

        if status == 401 {
            return Err(TowerClientError::Unauthorized);
        }
        if status == 403 {
            return Err(TowerClientError::Forbidden(body));
        }
        if status == 429 {
            return Err(TowerClientError::RateLimited(body));
        }
        if !(200..300).contains(&status) {
            return Err(TowerClientError::Upstream(status, body));
        }

        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| TowerClientError::Protocol(e.to_string()))?;

        let account_id = parsed
            .get("primaryAccounts")
            .and_then(|p| {
                p.get("urn:ietf:params:jmap:mail")
                    .or_else(|| p.get("urn:ietf:params:jmap:core"))
            })
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| {
                parsed
                    .get("accounts")
                    .and_then(Value::as_object)
                    .and_then(|map| map.keys().next().cloned())
            })
            .ok_or_else(|| {
                TowerClientError::Protocol("JMAP session missing primaryAccounts".to_string())
            })?;

        let api_url = match parsed
            .get("apiUrl")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            Some(candidate) => self.validate_same_origin_url(candidate)?,
            None => format!("{}/jmap", self.base_url),
        };

        let event_source_url = match parsed
            .get("eventSourceUrl")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && !s.contains('{'))
        {
            Some(candidate) => self.validate_same_origin_url(candidate)?,
            None => format!(
                "{}/jmap/events?types=Email,Mailbox&closeafter=state",
                self.base_url
            ),
        };

        let username = parsed
            .get("username")
            .and_then(Value::as_str)
            .unwrap_or(&creds.email)
            .to_string();

        let upload_url = match parsed
            .get("uploadUrl")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            Some(candidate) => {
                let sample = candidate.replace("{accountId}", &account_id);
                let _ = self.validate_same_origin_url(&sample)?;
                candidate.to_string()
            }
            None => format!("{}/jmap/upload/{{accountId}}/", self.base_url),
        };

        let mut accounts = Vec::new();
        if let Some(acct_map) = parsed.get("accounts").and_then(Value::as_object) {
            for (id, meta) in acct_map {
                let name = meta
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or(id.as_str())
                    .to_string();
                let address = meta
                    .get("address")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .map(ToString::to_string)
                    .unwrap_or_else(|| {
                        if name.contains('@') {
                            name.clone()
                        } else {
                            id.clone()
                        }
                    });
                let is_personal = meta
                    .get("isPersonal")
                    .and_then(Value::as_bool)
                    .unwrap_or(id == &account_id);
                let is_read_only = meta
                    .get("isReadOnly")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                accounts.push(JmapAccount {
                    id: id.clone(),
                    name,
                    address,
                    is_personal,
                    is_read_only,
                });
            }
        }
        if !accounts.iter().any(|a| a.id == account_id) {
            accounts.insert(
                0,
                JmapAccount {
                    id: account_id.clone(),
                    name: username.clone(),
                    address: username.clone(),
                    is_personal: true,
                    is_read_only: false,
                },
            );
        }
        accounts.sort_by(|a, b| {
            (a.id != account_id)
                .cmp(&(b.id != account_id))
                .then_with(|| a.address.cmp(&b.address))
                .then_with(|| a.id.cmp(&b.id))
        });

        Ok(JmapSession {
            account_id,
            accounts,
            api_url,
            upload_url,
            event_source_url,
            username,
        })
    }

    pub async fn jmap_call(
        &self,
        creds: &AuthCredentials,
        api_url: Option<&str>,
        method_calls: Value,
    ) -> Result<Vec<(String, Value, String)>, TowerClientError> {
        let url = match api_url {
            Some(candidate) => self.validate_same_origin_url(candidate)?,
            None => format!("{}/jmap", self.base_url),
        };

        let payload = json!({
            "using": [
                "urn:ietf:params:jmap:core",
                "urn:ietf:params:jmap:mail"
            ],
            "methodCalls": method_calls
        });

        let resp = self
            .apply_auth_headers(self.http.post(&url).json(&payload), creds)
            .send()
            .await
            .map_err(|e| TowerClientError::Network(e.to_string()))?;

        let status = resp.status().as_u16();
        let body = resp
            .text()
            .await
            .map_err(|e| TowerClientError::Network(e.to_string()))?;

        if status == 401 {
            return Err(TowerClientError::Unauthorized);
        }
        if status == 403 {
            return Err(TowerClientError::Forbidden(body));
        }
        if status == 429 {
            return Err(TowerClientError::RateLimited(body));
        }
        if !(200..300).contains(&status) {
            return Err(TowerClientError::Upstream(status, body));
        }

        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| TowerClientError::Protocol(e.to_string()))?;
        let responses = parsed
            .get("methodResponses")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                TowerClientError::Protocol("JMAP response missing methodResponses".to_string())
            })?;

        let mut out = Vec::with_capacity(responses.len());
        for entry in responses {
            let arr = entry.as_array().ok_or_else(|| {
                TowerClientError::Protocol("Invalid JMAP methodResponse tuple".to_string())
            })?;
            if arr.len() < 3 {
                return Err(TowerClientError::Protocol(
                    "Truncated JMAP methodResponse tuple".to_string(),
                ));
            }
            let name = arr[0].as_str().unwrap_or("error").to_string();
            let args = arr[1].clone();
            let call_id = arr[2].as_str().unwrap_or("").to_string();
            out.push((name, args, call_id));
        }
        Ok(out)
    }

    pub async fn mailbox_get(
        &self,
        creds: &AuthCredentials,
        api_url: Option<&str>,
        account_id: &str,
    ) -> Result<(String, Vec<JmapMailbox>), TowerClientError> {
        let responses = self
            .jmap_call(
                creds,
                api_url,
                json!([["Mailbox/get", { "accountId": account_id }, "m0"]]),
            )
            .await?;
        let (name, args, _) = responses
            .into_iter()
            .next()
            .ok_or_else(|| TowerClientError::Protocol("Empty Mailbox/get response".to_string()))?;
        if name == "error" {
            return Err(TowerClientError::Protocol(args.to_string()));
        }
        let state = args
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("m0")
            .to_string();
        let list: Vec<JmapMailbox> = serde_json::from_value(
            args.get("list").cloned().unwrap_or_else(|| Value::Array(vec![])),
        )
        .map_err(|e| TowerClientError::Protocol(e.to_string()))?;
        Ok((state, list))
    }

    pub async fn mailbox_create(
        &self,
        creds: &AuthCredentials,
        api_url: Option<&str>,
        account_id: &str,
        name: &str,
    ) -> Result<String, TowerClientError> {
        let responses = self
            .jmap_call(
                creds,
                api_url,
                json!([[
                    "Mailbox/set",
                    {
                        "accountId": account_id,
                        "create": { "c0": { "name": name } }
                    },
                    "mc0"
                ]]),
            )
            .await?;
        let (resp_name, args, _) = responses
            .into_iter()
            .next()
            .ok_or_else(|| TowerClientError::Protocol("Empty Mailbox/set response".to_string()))?;
        if resp_name == "error" {
            return Err(TowerClientError::Protocol(args.to_string()));
        }
        if let Some(id) = args
            .get("created")
            .and_then(|c| c.get("c0"))
            .and_then(|v| v.get("id"))
            .and_then(Value::as_str)
        {
            return Ok(id.to_string());
        }
        Err(TowerClientError::BadRequest(
            args.get("notCreated")
                .map(ToString::to_string)
                .unwrap_or_else(|| "failed to create mailbox".to_string()),
        ))
    }

    pub async fn mailbox_rename(
        &self,
        creds: &AuthCredentials,
        api_url: Option<&str>,
        account_id: &str,
        mailbox_id: &str,
        new_name: &str,
    ) -> Result<(), TowerClientError> {
        let mut update = serde_json::Map::new();
        update.insert(mailbox_id.to_string(), json!({ "name": new_name }));
        let responses = self
            .jmap_call(
                creds,
                api_url,
                json!([[
                    "Mailbox/set",
                    {
                        "accountId": account_id,
                        "update": Value::Object(update)
                    },
                    "mr0"
                ]]),
            )
            .await?;
        let (resp_name, args, _) = responses
            .into_iter()
            .next()
            .ok_or_else(|| TowerClientError::Protocol("Empty Mailbox/set response".to_string()))?;
        if resp_name == "error" {
            return Err(TowerClientError::Protocol(args.to_string()));
        }
        if args
            .get("notUpdated")
            .and_then(Value::as_object)
            .map(|m| !m.is_empty())
            .unwrap_or(false)
        {
            return Err(TowerClientError::BadRequest(args["notUpdated"].to_string()));
        }
        Ok(())
    }

    pub async fn mailbox_destroy(
        &self,
        creds: &AuthCredentials,
        api_url: Option<&str>,
        account_id: &str,
        mailbox_id: &str,
    ) -> Result<(), TowerClientError> {
        let responses = self
            .jmap_call(
                creds,
                api_url,
                json!([[
                    "Mailbox/set",
                    {
                        "accountId": account_id,
                        "destroy": [mailbox_id]
                    },
                    "md0"
                ]]),
            )
            .await?;
        let (resp_name, args, _) = responses
            .into_iter()
            .next()
            .ok_or_else(|| TowerClientError::Protocol("Empty Mailbox/set response".to_string()))?;
        if resp_name == "error" {
            return Err(TowerClientError::Protocol(args.to_string()));
        }
        if args
            .get("notDestroyed")
            .and_then(Value::as_object)
            .map(|m| !m.is_empty())
            .unwrap_or(false)
        {
            return Err(TowerClientError::BadRequest(
                args["notDestroyed"].to_string(),
            ));
        }
        Ok(())
    }

    pub async fn email_query_page(
        &self,
        creds: &AuthCredentials,
        api_url: Option<&str>,
        account_id: &str,
        filter: Value,
        position: u64,
        limit: u64,
    ) -> Result<(String, Vec<String>, Option<u64>), TowerClientError> {
        let responses = self
            .jmap_call(
                creds,
                api_url,
                json!([[
                    "Email/query",
                    {
                        "accountId": account_id,
                        "filter": filter,
                        "position": position,
                        "limit": limit,
                        "calculateTotal": true
                    },
                    "eq0"
                ]]),
            )
            .await?;
        let (resp_name, args, _) = responses
            .into_iter()
            .next()
            .ok_or_else(|| TowerClientError::Protocol("Empty Email/query response".to_string()))?;
        if resp_name == "error" {
            return Err(TowerClientError::Protocol(args.to_string()));
        }
        let state = args
            .get("queryState")
            .and_then(Value::as_str)
            .unwrap_or("q0")
            .to_string();
        let total = args.get("total").and_then(Value::as_u64);
        let ids: Vec<String> = args
            .get("ids")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();
        Ok((state, ids, total))
    }

    pub async fn email_query(
        &self,
        creds: &AuthCredentials,
        api_url: Option<&str>,
        account_id: &str,
        filter: Value,
        limit: u64,
    ) -> Result<(String, Vec<String>), TowerClientError> {
        let (state, ids, _) = self
            .email_query_page(creds, api_url, account_id, filter, 0, limit)
            .await?;
        Ok((state, ids))
    }

    /// Paginates `Email/query` (`position` + `limit` loop) up to `max_messages` (default 5000).
    pub async fn email_query_all(
        &self,
        creds: &AuthCredentials,
        api_url: Option<&str>,
        account_id: &str,
        filter: Value,
        max_messages: usize,
    ) -> Result<(String, Vec<String>), TowerClientError> {
        let cap = max_messages.min(MAX_PAGINATED_MESSAGES);
        let mut all_ids: Vec<String> = Vec::new();
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut last_state = "q0".to_string();
        let mut position: u64 = 0;

        while all_ids.len() < cap {
            let remaining = (cap - all_ids.len()) as u64;
            let page_limit = remaining.min(JMAP_QUERY_PAGE_SIZE);
            let (state, page_ids, total) = self
                .email_query_page(
                    creds,
                    api_url,
                    account_id,
                    filter.clone(),
                    position,
                    page_limit,
                )
                .await?;
            last_state = state;
            let fetched_len = page_ids.len();
            if fetched_len == 0 {
                break;
            }
            let mut added = 0usize;
            for id in page_ids {
                if seen.insert(id.clone()) {
                    all_ids.push(id);
                    added += 1;
                }
            }
            if added == 0 {
                break;
            }
            position = position.saturating_add(fetched_len as u64);
            if (fetched_len as u64) < page_limit {
                break;
            }
            if let Some(t) = total {
                if position >= t {
                    break;
                }
            }
        }

        Ok((last_state, all_ids))
    }

    pub async fn email_get(
        &self,
        creds: &AuthCredentials,
        api_url: Option<&str>,
        account_id: &str,
        ids: &[String],
        include_body: bool,
    ) -> Result<(String, Vec<JmapEmail>), TowerClientError> {
        if ids.is_empty() {
            return Ok(("e0".to_string(), Vec::new()));
        }
        let responses = self
            .jmap_call(
                creds,
                api_url,
                json!([[
                    "Email/get",
                    {
                        "accountId": account_id,
                        "ids": ids,
                        "fetchTextBodyValues": include_body,
                        "fetchHTMLBodyValues": include_body
                    },
                    "eg0"
                ]]),
            )
            .await?;
        let (resp_name, args, _) = responses
            .into_iter()
            .next()
            .ok_or_else(|| TowerClientError::Protocol("Empty Email/get response".to_string()))?;
        if resp_name == "error" {
            return Err(TowerClientError::Protocol(args.to_string()));
        }
        let state = args
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("e0")
            .to_string();
        let list: Vec<JmapEmail> = serde_json::from_value(
            args.get("list").cloned().unwrap_or_else(|| Value::Array(vec![])),
        )
        .map_err(|e| TowerClientError::Protocol(e.to_string()))?;
        Ok((state, list))
    }

    pub async fn upload_blob(
        &self,
        creds: &AuthCredentials,
        upload_url_template: Option<&str>,
        account_id: &str,
        content_type: &str,
        bytes: &[u8],
    ) -> Result<String, TowerClientError> {
        let raw_url = match upload_url_template {
            Some(tpl) if !tpl.is_empty() => tpl.replace("{accountId}", account_id),
            _ => format!("{}/jmap/upload/{account_id}/", self.base_url),
        };
        let url = self.validate_same_origin_url(&raw_url)?;
        let resp = self
            .apply_auth_headers(
                self.http
                    .post(&url)
                    .header(CONTENT_TYPE, content_type)
                    .body(bytes.to_vec()),
                creds,
            )
            .send()
            .await
            .map_err(|e| TowerClientError::Network(e.to_string()))?;

        let status = resp.status().as_u16();
        let body = resp
            .text()
            .await
            .map_err(|e| TowerClientError::Network(e.to_string()))?;

        if status == 401 {
            return Err(TowerClientError::Unauthorized);
        }
        if status == 403 {
            return Err(TowerClientError::Forbidden(body));
        }
        if status == 429 {
            return Err(TowerClientError::RateLimited(body));
        }
        if !(200..300).contains(&status) {
            return Err(TowerClientError::Upstream(status, body));
        }

        let parsed: Value =
            serde_json::from_str(&body).map_err(|e| TowerClientError::Protocol(e.to_string()))?;
        parsed
            .get("blobId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .ok_or_else(|| {
                TowerClientError::Protocol("JMAP upload response missing blobId".to_string())
            })
    }

    pub async fn email_import(
        &self,
        creds: &AuthCredentials,
        api_url: Option<&str>,
        account_id: &str,
        blob_id: &str,
        mailbox_id: &str,
        keywords: HashMap<String, bool>,
        received_at: Option<&str>,
    ) -> Result<(String, Option<u32>), TowerClientError> {
        let mut mbox_map = serde_json::Map::new();
        mbox_map.insert(mailbox_id.to_string(), Value::Bool(true));

        let mut kw_map = serde_json::Map::new();
        for (k, v) in keywords {
            if v {
                kw_map.insert(k, Value::Bool(true));
            }
        }

        let mut spec = json!({
            "blobId": blob_id,
            "mailboxIds": Value::Object(mbox_map),
            "keywords": Value::Object(kw_map),
        });
        if let Some(dt) = received_at {
            if let Some(obj) = spec.as_object_mut() {
                obj.insert("receivedAt".to_string(), Value::String(dt.to_string()));
            }
        }

        let responses = self
            .jmap_call(
                creds,
                api_url,
                json!([[
                    "Email/import",
                    {
                        "accountId": account_id,
                        "emails": { "i0": spec }
                    },
                    "ei0"
                ]]),
            )
            .await?;
        let (resp_name, args, _) = responses
            .into_iter()
            .next()
            .ok_or_else(|| TowerClientError::Protocol("Empty Email/import response".to_string()))?;
        if resp_name == "error" {
            return Err(TowerClientError::Protocol(args.to_string()));
        }
        if let Some(created) = args.get("created").and_then(|c| c.get("i0")) {
            if let Some(id) = created.get("id").and_then(Value::as_str) {
                let imap_uid = created
                    .get("imapUid")
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok());
                return Ok((id.to_string(), imap_uid));
            }
        }
        Err(TowerClientError::BadRequest(
            args.get("notCreated")
                .map(ToString::to_string)
                .unwrap_or_else(|| "Email/import failed".to_string()),
        ))
    }

    /// Uploads raw RFC 5322 bytes via `POST /jmap/upload` and calls `Email/import`.
    /// Falls back gracefully to `Email/set` create only if upload returns unsupported (404/405/501).
    pub async fn email_append_raw(
        &self,
        creds: &AuthCredentials,
        api_url: Option<&str>,
        upload_url_template: Option<&str>,
        account_id: &str,
        mailbox_id: &str,
        keywords: HashMap<String, bool>,
        raw_mime: &[u8],
        received_at: Option<&str>,
    ) -> Result<(String, Option<u32>), TowerClientError> {
        match self
            .upload_blob(
                creds,
                upload_url_template,
                account_id,
                "message/rfc822",
                raw_mime,
            )
            .await
        {
            Ok(blob_id) => {
                self.email_import(
                    creds,
                    api_url,
                    account_id,
                    &blob_id,
                    mailbox_id,
                    keywords,
                    received_at,
                )
                .await
            }
            Err(TowerClientError::Upstream(code, _)) if matches!(code, 404 | 405 | 501) => {
                self.email_create_from_raw(
                    creds,
                    api_url,
                    account_id,
                    mailbox_id,
                    keywords,
                    raw_mime,
                    received_at,
                )
                .await
            }
            Err(err) => Err(err),
        }
    }

    pub async fn email_copy(
        &self,
        creds: &AuthCredentials,
        api_url: Option<&str>,
        from_account_id: &str,
        to_account_id: &str,
        dest_mailbox_id: &str,
        email_ids: &[String],
        destroy_original: bool,
    ) -> Result<Vec<(String, Option<u32>)>, TowerClientError> {
        if email_ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut create_map = serde_json::Map::new();
        let mut mbox_map = serde_json::Map::new();
        mbox_map.insert(dest_mailbox_id.to_string(), Value::Bool(true));
        let mbox_val = Value::Object(mbox_map);

        for (i, id) in email_ids.iter().enumerate() {
            create_map.insert(
                format!("cp{i}"),
                json!({
                    "id": id,
                    "mailboxIds": mbox_val
                }),
            );
        }

        let responses = self
            .jmap_call(
                creds,
                api_url,
                json!([[
                    "Email/copy",
                    {
                        "fromAccountId": from_account_id,
                        "accountId": to_account_id,
                        "create": Value::Object(create_map),
                        "onSuccessDestroyOriginal": destroy_original
                    },
                    "ecp0"
                ]]),
            )
            .await?;
        let (resp_name, args, _) = responses
            .into_iter()
            .next()
            .ok_or_else(|| TowerClientError::Protocol("Empty Email/copy response".to_string()))?;
        if resp_name == "error" {
            return Err(TowerClientError::Protocol(args.to_string()));
        }
        if args
            .get("notCreated")
            .and_then(Value::as_object)
            .map(|m| !m.is_empty())
            .unwrap_or(false)
        {
            return Err(TowerClientError::BadRequest(args["notCreated"].to_string()));
        }
        let mut out = Vec::new();
        if let Some(created) = args.get("created").and_then(Value::as_object) {
            for i in 0..email_ids.len() {
                if let Some(entry) = created.get(&format!("cp{i}")) {
                    if let Some(id) = entry.get("id").and_then(Value::as_str) {
                        let uid = entry
                            .get("imapUid")
                            .and_then(Value::as_u64)
                            .and_then(|v| u32::try_from(v).ok());
                        out.push((id.to_string(), uid));
                    }
                }
            }
        }
        Ok(out)
    }

    pub async fn email_create_from_raw(
        &self,
        creds: &AuthCredentials,
        api_url: Option<&str>,
        account_id: &str,
        mailbox_id: &str,
        keywords: HashMap<String, bool>,
        raw_mime: &[u8],
        received_at: Option<&str>,
    ) -> Result<(String, Option<u32>), TowerClientError> {
        let parsed = parse_simple_rfc5322(raw_mime);
        let mut mbox_map = serde_json::Map::new();
        mbox_map.insert(mailbox_id.to_string(), Value::Bool(true));

        let mut kw_map = serde_json::Map::new();
        for (k, v) in keywords {
            if v {
                kw_map.insert(k, Value::Bool(true));
            }
        }

        let mut spec = json!({
            "mailboxIds": Value::Object(mbox_map),
            "keywords": Value::Object(kw_map),
            "subject": parsed.subject,
            "from": parsed.from,
            "to": parsed.to,
            "cc": parsed.cc,
            "bodyValues": {
                "text": { "value": parsed.body }
            },
            "rawRfc822": String::from_utf8_lossy(raw_mime).to_string()
        });
        if let Some(dt) = received_at {
            if let Some(obj) = spec.as_object_mut() {
                obj.insert("receivedAt".to_string(), Value::String(dt.to_string()));
            }
        }

        let responses = self
            .jmap_call(
                creds,
                api_url,
                json!([[
                    "Email/set",
                    {
                        "accountId": account_id,
                        "create": { "c0": spec }
                    },
                    "ec0"
                ]]),
            )
            .await?;
        let (resp_name, args, _) = responses
            .into_iter()
            .next()
            .ok_or_else(|| TowerClientError::Protocol("Empty Email/set response".to_string()))?;
        if resp_name == "error" {
            return Err(TowerClientError::Protocol(args.to_string()));
        }
        if let Some(created) = args.get("created").and_then(|c| c.get("c0")) {
            if let Some(id) = created.get("id").and_then(Value::as_str) {
                let imap_uid = created
                    .get("imapUid")
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok());
                return Ok((id.to_string(), imap_uid));
            }
        }
        Err(TowerClientError::BadRequest(
            args.get("notCreated")
                .map(ToString::to_string)
                .unwrap_or_else(|| "Email/set create failed".to_string()),
        ))
    }

    pub async fn email_update(
        &self,
        creds: &AuthCredentials,
        api_url: Option<&str>,
        account_id: &str,
        updates: Value,
    ) -> Result<(), TowerClientError> {
        let responses = self
            .jmap_call(
                creds,
                api_url,
                json!([[
                    "Email/set",
                    {
                        "accountId": account_id,
                        "update": updates
                    },
                    "eu0"
                ]]),
            )
            .await?;
        let (resp_name, args, _) = responses
            .into_iter()
            .next()
            .ok_or_else(|| TowerClientError::Protocol("Empty Email/set response".to_string()))?;
        if resp_name == "error" {
            return Err(TowerClientError::Protocol(args.to_string()));
        }
        if args
            .get("notUpdated")
            .and_then(Value::as_object)
            .map(|m| !m.is_empty())
            .unwrap_or(false)
        {
            return Err(TowerClientError::BadRequest(args["notUpdated"].to_string()));
        }
        Ok(())
    }

    pub async fn email_destroy(
        &self,
        creds: &AuthCredentials,
        api_url: Option<&str>,
        account_id: &str,
        ids: &[String],
    ) -> Result<Vec<String>, TowerClientError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let responses = self
            .jmap_call(
                creds,
                api_url,
                json!([[
                    "Email/set",
                    {
                        "accountId": account_id,
                        "destroy": ids
                    },
                    "ed0"
                ]]),
            )
            .await?;
        let (resp_name, args, _) = responses
            .into_iter()
            .next()
            .ok_or_else(|| TowerClientError::Protocol("Empty Email/set response".to_string()))?;
        if resp_name == "error" {
            return Err(TowerClientError::Protocol(args.to_string()));
        }
        let destroyed = args
            .get("destroyed")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();
        Ok(destroyed)
    }

    pub async fn email_changes(
        &self,
        creds: &AuthCredentials,
        api_url: Option<&str>,
        account_id: &str,
        since_state: &str,
    ) -> Result<EmailChangesResponse, TowerClientError> {
        let responses = self
            .jmap_call(
                creds,
                api_url,
                json!([[
                    "Email/changes",
                    {
                        "accountId": account_id,
                        "sinceState": since_state,
                        "maxChanges": 100
                    },
                    "ech0"
                ]]),
            )
            .await?;
        let (resp_name, args, _) = responses
            .into_iter()
            .next()
            .ok_or_else(|| {
                TowerClientError::Protocol("Empty Email/changes response".to_string())
            })?;
        if resp_name == "error" {
            return Err(TowerClientError::Protocol(args.to_string()));
        }
        serde_json::from_value(args).map_err(|e| TowerClientError::Protocol(e.to_string()))
    }

    /// Reads the latest JMAP `StateChange` payload from `GET /jmap/events`.
    pub async fn fetch_events_state(
        &self,
        creds: &AuthCredentials,
        event_source_url: Option<&str>,
    ) -> Result<Option<Value>, TowerClientError> {
        let url = match event_source_url.filter(|u| !u.contains('{')) {
            Some(candidate) => self.validate_same_origin_url(candidate)?,
            None => format!(
                "{}/jmap/events?types=Email,Mailbox&closeafter=state",
                self.base_url
            ),
        };

        let resp = self
            .apply_auth_headers(
                self.http
                    .get(&url)
                    .header("Accept", "text/event-stream")
                    .timeout(Duration::from_secs(5)),
                creds,
            )
            .send()
            .await
            .map_err(|e| TowerClientError::Network(e.to_string()))?;

        if !resp.status().is_success() {
            return Err(TowerClientError::Upstream(
                resp.status().as_u16(),
                "events endpoint returned non-2xx".to_string(),
            ));
        }

        let text = resp
            .text()
            .await
            .map_err(|e| TowerClientError::Network(e.to_string()))?;

        for line in text.lines() {
            if let Some(json_str) = line.strip_prefix("data:") {
                if let Ok(v) = serde_json::from_str::<Value>(json_str.trim()) {
                    return Ok(Some(v));
                }
            }
        }
        Ok(None)
    }

    pub async fn verify_smtp_auth(
        &self,
        creds: &AuthCredentials,
    ) -> Result<(), TowerClientError> {
        let url = format!("{}/api/v1/gateway/smtp-submit", self.base_url);
        let payload = json!({ "verifyAuthOnly": true });
        let resp = self
            .apply_auth_headers(
                self.http
                    .post(&url)
                    .header(CONTENT_TYPE, "application/json")
                    .json(&payload),
                creds,
            )
            .send()
            .await
            .map_err(|e| TowerClientError::Network(e.to_string()))?;

        let status = resp.status().as_u16();
        let body = resp
            .text()
            .await
            .map_err(|e| TowerClientError::Network(e.to_string()))?;
        match status {
            200..=299 => Ok(()),
            401 => Err(TowerClientError::Unauthorized),
            403 => Err(TowerClientError::Forbidden(body)),
            429 => Err(TowerClientError::RateLimited(body)),
            _ => Err(TowerClientError::Upstream(status, body)),
        }
    }

    pub async fn smtp_submit(
        &self,
        creds: &AuthCredentials,
        mail_from: &str,
        rcpt_to: &[String],
        raw_mime: &[u8],
    ) -> Result<SmtpSubmitResult, TowerClientError> {
        let url = format!("{}/api/v1/gateway/smtp-submit", self.base_url);
        let payload = json!({
            "mailFrom": mail_from,
            "rcptTo": rcpt_to,
            "rawMimeBase64": BASE64.encode(raw_mime),
        });

        let resp = self
            .apply_auth_headers(
                self.http
                    .post(&url)
                    .header(CONTENT_TYPE, "application/json")
                    .json(&payload),
                creds,
            )
            .send()
            .await
            .map_err(|e| TowerClientError::Network(e.to_string()))?;

        let status_code = resp.status().as_u16();
        let body = resp
            .text()
            .await
            .map_err(|e| TowerClientError::Network(e.to_string()))?;

        let parsed: Option<Value> = serde_json::from_str(&body).ok();
        let message_id = parsed
            .as_ref()
            .and_then(|v| {
                v.get("messageId")
                    .or_else(|| v.get("jobId"))
                    .and_then(Value::as_str)
            })
            .map(ToString::to_string);
        let detail = parsed
            .as_ref()
            .and_then(|v| v.get("error").or_else(|| v.get("status")).and_then(Value::as_str))
            .map(ToString::to_string)
            .unwrap_or_else(|| {
                if body.trim().is_empty() {
                    format!("HTTP {status_code}")
                } else {
                    body.chars().take(160).collect()
                }
            });

        Ok(SmtpSubmitResult {
            status_code,
            message_id,
            detail,
        })
    }
}

struct SimpleParsedMime {
    from: Vec<Value>,
    to: Vec<Value>,
    cc: Vec<Value>,
    subject: String,
    body: String,
}

fn parse_simple_rfc5322(raw: &[u8]) -> SimpleParsedMime {
    let text = String::from_utf8_lossy(raw);
    let (headers_part, body_part) = if let Some(idx) = text.find("\r\n\r\n") {
        (&text[..idx], &text[idx + 4..])
    } else if let Some(idx) = text.find("\n\n") {
        (&text[..idx], &text[idx + 2..])
    } else {
        ("", text.as_ref())
    };

    let mut from = Vec::new();
    let mut to = Vec::new();
    let mut cc = Vec::new();
    let mut subject = String::new();

    for line in headers_part.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match key.as_str() {
                "subject" => subject = val.to_string(),
                "from" => from = parse_addr_list(val),
                "to" => to = parse_addr_list(val),
                "cc" => cc = parse_addr_list(val),
                _ => {}
            }
        }
    }

    SimpleParsedMime {
        from,
        to,
        cc,
        subject,
        body: body_part.to_string(),
    }
}

fn parse_addr_list(val: &str) -> Vec<Value> {
    val.split(',')
        .filter_map(|part| {
            let p = part.trim();
            if p.is_empty() {
                return None;
            }
            if let (Some(lt), Some(gt)) = (p.find('<'), p.find('>')) {
                if gt > lt + 1 {
                    let name = p[..lt].trim().trim_matches('"');
                    let email = p[lt + 1..gt].trim();
                    return Some(if name.is_empty() {
                        json!({ "email": email })
                    } else {
                        json!({ "name": name, "email": email })
                    });
                }
            }
            Some(json!({ "email": p }))
        })
        .collect()
}

fn sanitize_mime_header_value(value: &str) -> String {
    value
        .chars()
        .filter(|&c| c != '\0')
        .map(|c| match c {
            '\r' | '\n' => ' ',
            c if c.is_control() && c != '\t' => ' ',
            _ => c,
        })
        .collect()
}

/// Renders a `JmapEmail` into a canonical RFC 5322 message (headers + body) for IMAP `FETCH`.
pub fn render_jmap_email_rfc822(email: &JmapEmail) -> String {
    if let Some(raw) = &email.raw_rfc822 {
        if !raw.is_empty() {
            return raw.clone();
        }
    }

    let format_addrs = |addrs: &[EmailAddress]| -> String {
        addrs
            .iter()
            .map(|a| {
                let clean_email = sanitize_mime_header_value(&a.email);
                match &a.name {
                    Some(name) if !name.trim().is_empty() => {
                        let clean_name = sanitize_mime_header_value(name).replace('"', "");
                        format!("\"{clean_name}\" <{clean_email}>")
                    }
                    _ => clean_email,
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    };

    let mut headers = String::new();
    let from_str = format_addrs(&email.from);
    if !from_str.is_empty() {
        headers.push_str(&format!("From: {from_str}\r\n"));
    }
    let to_str = format_addrs(&email.to);
    if !to_str.is_empty() {
        headers.push_str(&format!("To: {to_str}\r\n"));
    }
    let cc_str = format_addrs(&email.cc);
    if !cc_str.is_empty() {
        headers.push_str(&format!("Cc: {cc_str}\r\n"));
    }
    headers.push_str(&format!(
        "Subject: {}\r\n",
        sanitize_mime_header_value(&email.subject)
    ));
    if !email.received_at.is_empty() {
        headers.push_str(&format!(
            "Date: {}\r\n",
            sanitize_mime_header_value(&email.received_at)
        ));
    }
    if let Some(mids) = &email.message_id {
        if let Some(first) = mids.first() {
            let clean_first = sanitize_mime_header_value(first);
            let mid = if clean_first.starts_with('<') {
                clean_first
            } else {
                format!("<{clean_first}>")
            };
            headers.push_str(&format!("Message-ID: {mid}\r\n"));
        }
    }
    headers.push_str("MIME-Version: 1.0\r\n");
    headers.push_str("Content-Type: text/plain; charset=utf-8\r\n");
    headers.push_str("\r\n");

    let body = email
        .body_values
        .get("text")
        .or_else(|| email.body_values.values().next())
        .map(|b| b.value.as_str())
        .or(email.preview.as_deref())
        .unwrap_or("");

    format!("{headers}{body}")
}
