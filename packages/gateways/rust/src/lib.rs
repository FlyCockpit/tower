pub mod config;
pub mod imap_server;
pub mod jmap_client;
pub mod smtp_server;

use config::GatewayConfig;
use imap_server::run_imap_listener;
use jmap_client::TowerClient;
use smtp_server::run_smtp_listener;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tracing::{debug, info};

pub struct RunningGateway {
    pub imap_tls_addr: SocketAddr,
    pub imap_starttls_addr: SocketAddr,
    pub smtp_tls_addr: SocketAddr,
    pub smtp_starttls_addr: SocketAddr,
    pub health_addr: SocketAddr,
    pub ephemeral_cert_der: Option<Vec<u8>>,
    tasks: Vec<JoinHandle<()>>,
}

impl RunningGateway {
    pub fn abort_all(self) {
        for task in self.tasks {
            task.abort();
        }
    }
}

pub async fn start_gateway(cfg: GatewayConfig) -> Result<RunningGateway, Box<dyn std::error::Error + Send + Sync>> {
    let (tls_acceptor, ephemeral_cert_der) = cfg.build_tls_acceptor()?;
    let client = Arc::new(TowerClient::new(
        cfg.upstream_url.clone(),
        cfg.gateway_hmac_secret.clone(),
    )?);

    let imap_tls_listener = TcpListener::bind(cfg.imap_tls_addr).await?;
    let imap_starttls_listener = TcpListener::bind(cfg.imap_starttls_addr).await?;
    let smtp_tls_listener = TcpListener::bind(cfg.smtp_tls_addr).await?;
    let smtp_starttls_listener = TcpListener::bind(cfg.smtp_starttls_addr).await?;
    let health_listener = TcpListener::bind(cfg.health_addr).await?;

    let imap_tls_addr = imap_tls_listener.local_addr()?;
    let imap_starttls_addr = imap_starttls_listener.local_addr()?;
    let smtp_tls_addr = smtp_tls_listener.local_addr()?;
    let smtp_starttls_addr = smtp_starttls_listener.local_addr()?;
    let health_addr = health_listener.local_addr()?;

    let mut tasks = Vec::with_capacity(5);

    {
        let acc = tls_acceptor.clone();
        let cli = Arc::clone(&client);
        let host = cfg.server_hostname.clone();
        tasks.push(tokio::spawn(async move {
            let _ = run_imap_listener(imap_tls_listener, acc, true, cli, host).await;
        }));
    }

    {
        let acc = tls_acceptor.clone();
        let cli = Arc::clone(&client);
        let host = cfg.server_hostname.clone();
        tasks.push(tokio::spawn(async move {
            let _ = run_imap_listener(imap_starttls_listener, acc, false, cli, host).await;
        }));
    }

    {
        let acc = tls_acceptor.clone();
        let cli = Arc::clone(&client);
        let host = cfg.server_hostname.clone();
        let max_bytes = cfg.smtp_max_message_bytes;
        tasks.push(tokio::spawn(async move {
            let _ = run_smtp_listener(smtp_tls_listener, acc, true, cli, host, max_bytes).await;
        }));
    }

    {
        let acc = tls_acceptor.clone();
        let cli = Arc::clone(&client);
        let host = cfg.server_hostname.clone();
        let max_bytes = cfg.smtp_max_message_bytes;
        tasks.push(tokio::spawn(async move {
            let _ = run_smtp_listener(smtp_starttls_listener, acc, false, cli, host, max_bytes).await;
        }));
    }

    tasks.push(tokio::spawn(async move {
        let _ = run_health_listener(health_listener).await;
    }));

    Ok(RunningGateway {
        imap_tls_addr,
        imap_starttls_addr,
        smtp_tls_addr,
        smtp_starttls_addr,
        health_addr,
        ephemeral_cert_der,
        tasks,
    })
}

pub async fn run_health_listener(listener: TcpListener) -> io::Result<()> {
    info!(addr = %listener.local_addr()?, "Health endpoint listening on /healthz");
    loop {
        let (mut stream, peer) = listener.accept().await?;
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            match stream.read(&mut buf).await {
                Ok(n) if n > 0 => {
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let is_health = first_line.starts_with("GET /healthz")
                        || first_line.starts_with("HEAD /healthz");
                    if is_health {
                        let body = r#"{"ok":true,"service":"tower-gateway"}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            if first_line.starts_with("HEAD") { "" } else { body }
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else {
                        let body = r#"{"error":"not_found"}"#;
                        let resp = format!(
                            "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                    let _ = stream.flush().await;
                }
                Ok(_) => {}
                Err(e) => {
                    debug!(peer = %peer, error = %e, "Health socket read error");
                }
            }
        });
    }
}
