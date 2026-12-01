use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::collections::{HashMap, VecDeque};
use std::env;
use std::fs::File;
use std::io::BufReader;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio_rustls::TlsAcceptor;

pub const DEFAULT_IMAP_TLS_ADDR: &str = "0.0.0.0:993";
pub const DEFAULT_IMAP_STARTTLS_ADDR: &str = "0.0.0.0:143";
pub const DEFAULT_SMTP_TLS_ADDR: &str = "0.0.0.0:465";
pub const DEFAULT_SMTP_STARTTLS_ADDR: &str = "0.0.0.0:587";
pub const DEFAULT_HEALTH_ADDR: &str = "127.0.0.1:8080";
pub const MIN_SMTP_MAX_MESSAGE_BYTES: usize = 256 * 1024;
pub const DEFAULT_SMTP_MAX_MESSAGE_BYTES: usize = 10 * 1024 * 1024;
pub const MAX_SMTP_MAX_MESSAGE_BYTES: usize = 10 * 1024 * 1024;
pub const MAX_IMAP_APPEND_BYTES: usize = 10 * 1024 * 1024;
pub const MIN_IMAP_APPEND_BUDGET_BYTES: usize = MAX_IMAP_APPEND_BYTES;
pub const DEFAULT_IMAP_APPEND_BUDGET_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_IMAP_APPEND_BUDGET_BYTES: usize = 512 * 1024 * 1024;
pub const DEFAULT_MAX_CONCURRENT_CONNECTIONS: usize = 512;
pub const DEFAULT_AUTH_RATE_LIMIT_MAX_FAILURES: usize = 15;
pub const DEFAULT_AUTH_RATE_LIMIT_WINDOW_SECS: u64 = 60;
const MAX_TRACKED_AUTH_LIMITER_IPS: usize = 10_000;

/// Sliding-window in-memory per-peer-IP authentication failure rate limiter.
/// Rejects brute-force attempts locally before making upstream Worker/D1 requests.
pub struct AuthRateLimiter {
    max_failures: usize,
    window: Duration,
    failures_by_ip: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl AuthRateLimiter {
    pub fn new(max_failures: usize, window: Duration) -> Self {
        Self {
            max_failures: max_failures.max(1),
            window,
            failures_by_ip: Mutex::new(HashMap::new()),
        }
    }

    pub fn from_env() -> Self {
        let max_failures = env::var("GATEWAY_AUTH_MAX_FAILURES")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .map(|v| v.clamp(1, 1000))
            .unwrap_or(DEFAULT_AUTH_RATE_LIMIT_MAX_FAILURES);
        let window_secs = env::var("GATEWAY_AUTH_WINDOW_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(|v| v.clamp(1, 3600))
            .unwrap_or(DEFAULT_AUTH_RATE_LIMIT_WINDOW_SECS);
        Self::new(max_failures, Duration::from_secs(window_secs))
    }

    pub fn is_limited(&self, peer_ip: &str) -> bool {
        let now = Instant::now();
        let mut map = self
            .failures_by_ip
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(entries) = map.get_mut(peer_ip) else {
            return false;
        };
        while let Some(&front) = entries.front() {
            if now.saturating_duration_since(front) >= self.window {
                entries.pop_front();
            } else {
                break;
            }
        }
        if entries.is_empty() {
            map.remove(peer_ip);
            return false;
        }
        entries.len() >= self.max_failures
    }

    pub fn record_failure(&self, peer_ip: &str) {
        let now = Instant::now();
        let mut map = self
            .failures_by_ip
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if map.len() >= MAX_TRACKED_AUTH_LIMITER_IPS && !map.contains_key(peer_ip) {
            map.retain(|_, q| {
                while let Some(&front) = q.front() {
                    if now.saturating_duration_since(front) >= self.window {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                !q.is_empty()
            });
            if map.len() >= MAX_TRACKED_AUTH_LIMITER_IPS {
                if let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, q)| q.back().copied())
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest_key);
                }
            }
        }

        let entries = map.entry(peer_ip.to_string()).or_default();
        while let Some(&front) = entries.front() {
            if now.saturating_duration_since(front) >= self.window {
                entries.pop_front();
            } else {
                break;
            }
        }
        entries.push_back(now);
    }
}

impl Default for AuthRateLimiter {
    fn default() -> Self {
        Self::from_env()
    }
}

pub fn max_concurrent_connections_from_env(env_name: &str) -> usize {
    env::var(env_name)
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|v| v.clamp(1, 4096))
        .unwrap_or(DEFAULT_MAX_CONCURRENT_CONNECTIONS)
}

pub fn imap_append_budget_bytes_from_env() -> usize {
    env::var("MAX_IMAP_APPEND_BUDGET_BYTES")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|v| v.clamp(MIN_IMAP_APPEND_BUDGET_BYTES, MAX_IMAP_APPEND_BUDGET_BYTES))
        .unwrap_or(DEFAULT_IMAP_APPEND_BUDGET_BYTES)
}

#[derive(Debug, Clone)]
pub struct GatewayConfig {
    pub experimental_enabled: bool,
    pub allow_test_mode: bool,
    pub upstream_url: String,
    pub imap_tls_addr: SocketAddr,
    pub imap_starttls_addr: SocketAddr,
    pub smtp_tls_addr: SocketAddr,
    pub smtp_starttls_addr: SocketAddr,
    pub health_addr: SocketAddr,
    pub tls_cert_path: Option<PathBuf>,
    pub tls_key_path: Option<PathBuf>,
    pub ephemeral_self_signed_tls: bool,
    pub gateway_hmac_secret: Option<String>,
    pub smtp_max_message_bytes: usize,
    pub server_hostname: String,
}

#[derive(Debug)]
pub enum ConfigError {
    ExperimentalFlagRequired,
    MissingUpstreamUrl,
    InvalidUpstreamUrl(String),
    InvalidAddress { field: &'static str, value: String },
    MissingTlsConfig,
    TlsLoadError(String),
    InvalidMaxMessageSize(String),
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::ExperimentalFlagRequired => write!(
                f,
                "Refusing to start: set TOWER_EXPERIMENTAL_GATEWAY=true (or pass --allow-test for local test mode). Core Cockpit Tower is serverless; this gateway is strictly optional."
            ),
            ConfigError::MissingUpstreamUrl => {
                write!(f, "Missing required TOWER_UPSTREAM_URL environment variable.")
            }
            ConfigError::InvalidUpstreamUrl(msg) => write!(f, "Invalid TOWER_UPSTREAM_URL: {msg}"),
            ConfigError::InvalidAddress { field, value } => {
                write!(f, "Invalid socket address for {field}: {value}")
            }
            ConfigError::MissingTlsConfig => write!(
                f,
                "TLS_CERT_PATH and TLS_KEY_PATH are required (unless running in test mode with ephemeral self-signed TLS)."
            ),
            ConfigError::TlsLoadError(msg) => write!(f, "Failed to initialize TLS: {msg}"),
            ConfigError::InvalidMaxMessageSize(msg) => {
                write!(f, "Invalid SMTP_MAX_MESSAGE_BYTES: {msg}")
            }
        }
    }
}

impl std::error::Error for ConfigError {}

impl GatewayConfig {
    pub fn from_env_and_args<I, S>(args: I) -> Result<Self, ConfigError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let allow_test_mode = args.into_iter().any(|a| a.as_ref() == "--allow-test");
        let experimental_enabled = env::var("TOWER_EXPERIMENTAL_GATEWAY")
            .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
            .unwrap_or(false);

        if !experimental_enabled && !allow_test_mode {
            return Err(ConfigError::ExperimentalFlagRequired);
        }

        let upstream_url = env::var("TOWER_UPSTREAM_URL")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| {
                env::var("TOWER_WORKER_URL")
                    .ok()
                    .filter(|v| !v.trim().is_empty())
            })
            .ok_or(ConfigError::MissingUpstreamUrl)?;

        let upstream_url = upstream_url.trim().trim_end_matches('/').to_string();
        validate_upstream_url(&upstream_url, allow_test_mode)?;

        let imap_tls_addr = parse_addr("IMAP_TLS_ADDR", DEFAULT_IMAP_TLS_ADDR)?;
        let imap_starttls_addr = parse_addr("IMAP_STARTTLS_ADDR", DEFAULT_IMAP_STARTTLS_ADDR)?;
        let smtp_tls_addr = parse_addr("SMTP_TLS_ADDR", DEFAULT_SMTP_TLS_ADDR)?;
        let smtp_starttls_addr = parse_addr("SMTP_STARTTLS_ADDR", DEFAULT_SMTP_STARTTLS_ADDR)?;
        let health_addr = parse_addr("HEALTH_ADDR", DEFAULT_HEALTH_ADDR)?;

        let tls_cert_path = env::var("TLS_CERT_PATH")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from);
        let tls_key_path = env::var("TLS_KEY_PATH")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from);

        let ephemeral_self_signed_tls = match (&tls_cert_path, &tls_key_path) {
            (Some(_), Some(_)) => false,
            (None, None) if allow_test_mode => true,
            _ => return Err(ConfigError::MissingTlsConfig),
        };

        let gateway_hmac_secret = env::var("TOWER_GATEWAY_SHARED_SECRET")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| {
                env::var("GATEWAY_HMAC_SECRET")
                    .ok()
                    .filter(|v| !v.trim().is_empty())
            })
            .or_else(|| {
                env::var("TOWER_GATEWAY_HMAC_SECRET")
                    .ok()
                    .filter(|v| !v.trim().is_empty())
            });

        let smtp_max_message_bytes = match env::var("SMTP_MAX_MESSAGE_BYTES") {
            Ok(raw) if !raw.trim().is_empty() => {
                let parsed = raw.trim().parse::<usize>().map_err(|_| {
                    ConfigError::InvalidMaxMessageSize(format!("not a valid integer: {raw}"))
                })?;
                if !(MIN_SMTP_MAX_MESSAGE_BYTES..=MAX_SMTP_MAX_MESSAGE_BYTES).contains(&parsed) {
                    return Err(ConfigError::InvalidMaxMessageSize(format!(
                        "must be between {MIN_SMTP_MAX_MESSAGE_BYTES} and {MAX_SMTP_MAX_MESSAGE_BYTES} bytes"
                    )));
                }
                parsed
            }
            _ => DEFAULT_SMTP_MAX_MESSAGE_BYTES,
        };

        let server_hostname = env::var("GATEWAY_HOSTNAME")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "tower-gateway.local".to_string());

        Ok(Self {
            experimental_enabled,
            allow_test_mode,
            upstream_url,
            imap_tls_addr,
            imap_starttls_addr,
            smtp_tls_addr,
            smtp_starttls_addr,
            health_addr,
            tls_cert_path,
            tls_key_path,
            ephemeral_self_signed_tls,
            gateway_hmac_secret,
            smtp_max_message_bytes,
            server_hostname,
        })
    }

    pub fn build_tls_acceptor(&self) -> Result<(TlsAcceptor, Option<Vec<u8>>), ConfigError> {
        let _ = rustls::crypto::ring::default_provider().install_default();

        if self.ephemeral_self_signed_tls {
            let (certs, key, cert_der) = generate_ephemeral_self_signed(&[
                "localhost".to_string(),
                "127.0.0.1".to_string(),
                self.server_hostname.clone(),
            ])?;
            let server_config = rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .map_err(|e| ConfigError::TlsLoadError(e.to_string()))?;
            return Ok((TlsAcceptor::from(Arc::new(server_config)), Some(cert_der)));
        }

        let cert_path = self
            .tls_cert_path
            .as_ref()
            .ok_or(ConfigError::MissingTlsConfig)?;
        let key_path = self
            .tls_key_path
            .as_ref()
            .ok_or(ConfigError::MissingTlsConfig)?;

        let cert_file = File::open(cert_path).map_err(|e| {
            ConfigError::TlsLoadError(format!("cannot open cert {}: {e}", cert_path.display()))
        })?;
        let mut cert_reader = BufReader::new(cert_file);
        let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| ConfigError::TlsLoadError(format!("invalid cert PEM: {e}")))?;
        if certs.is_empty() {
            return Err(ConfigError::TlsLoadError(
                "no certificates found in TLS_CERT_PATH".to_string(),
            ));
        }

        let key_file = File::open(key_path).map_err(|e| {
            ConfigError::TlsLoadError(format!("cannot open key {}: {e}", key_path.display()))
        })?;
        let mut key_reader = BufReader::new(key_file);
        let key = rustls_pemfile::private_key(&mut key_reader)
            .map_err(|e| ConfigError::TlsLoadError(format!("invalid key PEM: {e}")))?
            .ok_or_else(|| {
                ConfigError::TlsLoadError("no private key found in TLS_KEY_PATH".to_string())
            })?;

        let server_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| ConfigError::TlsLoadError(e.to_string()))?;

        Ok((TlsAcceptor::from(Arc::new(server_config)), None))
    }
}

pub fn generate_ephemeral_self_signed(
    subject_alt_names: &[String],
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>, Vec<u8>), ConfigError> {
    let certified = rcgen::generate_simple_self_signed(subject_alt_names.to_vec())
        .map_err(|e| ConfigError::TlsLoadError(format!("rcgen error: {e}")))?;
    let cert_der = certified.cert.der().to_vec();
    let key_der = certified.key_pair.serialize_der();
    let certs = vec![CertificateDer::from(cert_der.clone())];
    let key = PrivateKeyDer::try_from(key_der)
        .map_err(|e| ConfigError::TlsLoadError(format!("key der error: {e}")))?;
    Ok((certs, key, cert_der))
}

fn parse_addr(env_name: &'static str, default: &str) -> Result<SocketAddr, ConfigError> {
    let raw = env::var(env_name)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| default.to_string());
    raw.trim()
        .parse::<SocketAddr>()
        .map_err(|_| ConfigError::InvalidAddress {
            field: env_name,
            value: raw,
        })
}

pub fn is_exact_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "[::1]"
}

pub fn validate_upstream_url(url: &str, allow_test_mode: bool) -> Result<(), ConfigError> {
    let parsed = reqwest::Url::parse(url)
        .map_err(|e| ConfigError::InvalidUpstreamUrl(format!("malformed URL: {e}")))?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ConfigError::InvalidUpstreamUrl(
            "must not contain embedded userinfo credentials".to_string(),
        ));
    }

    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(ConfigError::InvalidUpstreamUrl(
            "must not include query string or fragment".to_string(),
        ));
    }

    let host = parsed.host_str().filter(|h| !h.is_empty()).ok_or_else(|| {
        ConfigError::InvalidUpstreamUrl("missing host in TOWER_UPSTREAM_URL".to_string())
    })?;

    match parsed.scheme() {
        "https" => Ok(()),
        "http" => {
            if allow_test_mode && is_exact_loopback_host(host) {
                Ok(())
            } else if !allow_test_mode {
                Err(ConfigError::InvalidUpstreamUrl(
                    "plaintext http:// requires --allow-test on exact loopback host (127.0.0.1, [::1], or localhost)".to_string(),
                ))
            } else {
                Err(ConfigError::InvalidUpstreamUrl(
                    "plaintext http:// upstream must target exact loopback host (127.0.0.1, [::1], or localhost)".to_string(),
                ))
            }
        }
        other => Err(ConfigError::InvalidUpstreamUrl(format!(
            "unsupported scheme '{other}'; must use https:// (or http:// on loopback with --allow-test)"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_upstream_url_strict() {
        assert!(validate_upstream_url("https://tower.example.com", false).is_ok());
        assert!(validate_upstream_url("https://tower.example.com:8443/prefix", false).is_ok());
        assert!(validate_upstream_url("http://127.0.0.1:8787", true).is_ok());
        assert!(validate_upstream_url("http://localhost:8787", true).is_ok());
        assert!(validate_upstream_url("http://[::1]:8787", true).is_ok());

        // Must reject plaintext http:// when allow_test_mode is false, even on loopback
        assert!(validate_upstream_url("http://127.0.0.1:8787", false).is_err());
        assert!(validate_upstream_url("http://localhost:8787", false).is_err());
        assert!(validate_upstream_url("http://[::1]:8787", false).is_err());

        // Must reject prefix-spoofed loopback hosts even in test mode
        assert!(validate_upstream_url("http://127.0.0.1.evil.com", true).is_err());
        assert!(validate_upstream_url("http://localhost.evil.com", true).is_err());
        assert!(validate_upstream_url("http://127.0.0.1@evil.com", true).is_err());
        assert!(validate_upstream_url("http://example.com", true).is_err());
        assert!(validate_upstream_url("https://user:pass@tower.example.com", false).is_err());
        assert!(validate_upstream_url("ftp://tower.example.com", false).is_err());
    }
}
