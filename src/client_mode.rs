use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use futures_util::TryStreamExt;
use reqwest::{Body as ReqwestBody, Client, StatusCode};
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;
use tokio::sync::{mpsc, watch};
use tokio_util::io::{ReaderStream, StreamReader};

use crate::crypto::{
    ConnectionKeyFile, EphemeralPeerIdentity, build_pinned_ca_client_config,
    cert_pem_fingerprint, compute_pairing_code,
};
use crate::local_net::{PairRequestPayload, PairResponsePayload, PairServerInfo};
use crate::server::{HealthResponse, ListInResponse, PeerPermissions};
use crate::vault::{UploadReceipt, Vault};

#[derive(Debug, Clone)]
pub enum ClientEvent {
    Status(String),
    PairingCodeReady {
        remote_name: String,
        verification_code: String,
    },
    Connected {
        remote_name: String,
        endpoint: String,
        permissions: PeerPermissions,
    },
    FileSent {
        local_path: String,
        receipt: UploadReceipt,
    },
    FileReceived {
        receipt: UploadReceipt,
    },
    Error(String),
    Disconnected(String),
}

#[derive(Debug, Clone)]
pub enum ClientCommand {
    /// Immediately check remote `IN/` and push any settled newly dropped local `IN/` files.
    SyncNow,
    /// Push ALL files currently in local `IN/` (including files that existed prior to connecting).
    SendAllIn,
}

pub struct ClientSessionHandle {
    pub remote_name: String,
    pub endpoint: String,
    pub permissions: PeerPermissions,
    cmd_tx: mpsc::UnboundedSender<ClientCommand>,
    shutdown_tx: watch::Sender<bool>,
}

impl ClientSessionHandle {
    pub fn sync_now(&self) {
        let _ = self.cmd_tx.send(ClientCommand::SyncNow);
    }

    pub fn send_all_in(&self) {
        let _ = self.cmd_tx.send(ClientCommand::SendAllIn);
    }

    pub fn disconnect(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Result of an approved local pairing exchange, ready to start a crosswired mTLS 1.3 session.
#[derive(Debug, Clone)]
pub struct ApprovedPairing {
    pub remote_name: String,
    pub key_file: ConnectionKeyFile,
    pub permissions: PeerPermissions,
}

/// Contacts a nearby Cloudmaker host's pairing port, displays the 6-digit verification code via
/// `events_tx`, pins `server_ca_pem` across the approval exchange so no MITM can swap the server
/// certificate after user verification, and returns the ephemeral in-memory `ConnectionKeyFile`.
pub async fn request_local_pairing(
    host: &str,
    pairing_port: u16,
    my_machine_name: &str,
    known_server_ca_pem: Option<String>,
    known_remote_name: Option<String>,
    events_tx: mpsc::UnboundedSender<ClientEvent>,
    repaint_cb: Option<Arc<dyn Fn() + Send + Sync>>,
) -> Result<ApprovedPairing> {
    let emit = |ev: ClientEvent| {
        let _ = events_tx.send(ev);
        if let Some(cb) = &repaint_cb {
            cb();
        }
    };

    let (server_ca_pem, remote_name) = match (known_server_ca_pem, known_remote_name) {
        (Some(pem), Some(name)) if !pem.is_empty() => (pem, name),
        _ => {
            let bootstrap_client = Client::builder()
                .no_proxy()
                .use_rustls_tls()
                .danger_accept_invalid_certs(true)
                .min_tls_version(reqwest::tls::Version::TLS_1_3)
                .connect_timeout(Duration::from_secs(5))
                .timeout(Duration::from_secs(10))
                .build()
                .context("failed building pairing discovery TLS client")?;

            let info_url = format!(
                "https://{}:{}/api/v1/pair/info",
                format_url_host(host),
                pairing_port
            );
            let info: PairServerInfo = bootstrap_client
                .get(&info_url)
                .send()
                .await
                .with_context(|| {
                    format!(
                        "Could not reach local host at {host}:{pairing_port} (ensure Host on Local Network is enabled on that machine)"
                    )
                })?
                .error_for_status()
                .context("host returned an error on /api/v1/pair/info")?
                .json()
                .await
                .context("invalid /api/v1/pair/info response")?;
            (info.server_ca_cert_pem, info.machine_name)
        }
    };

    let expected_server_fp = cert_pem_fingerprint(&server_ca_pem)
        .context("host presented an invalid Server CA certificate")?;

    let my_peer_id = EphemeralPeerIdentity::generate(my_machine_name)?;
    let sas_code = compute_pairing_code(&server_ca_pem, &my_peer_id.client_leaf_cert_pem)?;

    emit(ClientEvent::PairingCodeReady {
        remote_name: remote_name.clone(),
        verification_code: sas_code,
    });

    // Pin the exact `server_ca_pem` that produced `sas_code` on the `/api/v1/pair/request` TLS connection
    // so an active LAN MITM cannot intercept or tamper with `PairResponsePayload`.
    let pinned_tls = build_pinned_ca_client_config(&server_ca_pem, None)?;
    let pinned_pair_client = Client::builder()
        .no_proxy()
        .use_preconfigured_tls(pinned_tls)
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(65))
        .build()
        .context("failed building pinned pairing TLS client")?;

    let pair_url = format!(
        "https://{}:{}/api/v1/pair/request",
        format_url_host(host),
        pairing_port
    );
    let req_payload = PairRequestPayload {
        requester_name: my_machine_name.to_string(),
        client_ca_cert_pem: my_peer_id.client_ca_cert_pem.clone(),
        client_leaf_cert_pem: my_peer_id.client_leaf_cert_pem.clone(),
    };

    let resp = pinned_pair_client
        .post(&pair_url)
        .json(&req_payload)
        .send()
        .await
        .context("pairing request failed while waiting for host approval")?;

    let status = resp.status();
    let body: PairResponsePayload = resp
        .json()
        .await
        .context("invalid pairing response from host")?;

    if !status.is_success() || !body.approved {
        bail!("{}", body.message);
    }

    // Defense-in-depth: verify response server CA fingerprint matches the SAS-verified Server CA
    let resp_fp = cert_pem_fingerprint(&body.server_ca_cert_pem)
        .context("invalid Server CA certificate in pairing response")?;
    if resp_fp != expected_server_fp {
        bail!("Security error: server certificate fingerprint changed during pairing");
    }

    let key_file = ConnectionKeyFile {
        version: 1,
        host: host.trim().to_string(),
        port: body.main_port,
        key_id: "local-session".to_string(),
        server_cert_pem: server_ca_pem,
        client_cert_pem: my_peer_id.client_leaf_cert_pem,
        client_key_pem: my_peer_id.client_leaf_key_pem,
    };

    Ok(ApprovedPairing {
        remote_name: body.machine_name,
        key_file,
        permissions: body.permissions,
    })
}

/// Starts a background Mutual-TLS 1.3 client session that crosswires local `IN/` -> remote `OUT/`
/// and remote `IN/` -> local `OUT/`.
pub async fn start_client_session(
    key_file: ConnectionKeyFile,
    remote_name: String,
    my_machine_name: String,
    initial_permissions: PeerPermissions,
    vault: Arc<Vault>,
    events_tx: mpsc::UnboundedSender<ClientEvent>,
    repaint_cb: Option<Arc<dyn Fn() + Send + Sync>>,
) -> Result<ClientSessionHandle> {
    let mtls_client = build_strict_mtls_client(&key_file)?;
    let url_host = format_url_host(&key_file.host);
    let base_url = format!("https://{url_host}:{}", key_file.port);
    let endpoint = format!("{url_host}:{}", key_file.port);
    let safe_host_header = sanitize_header_ascii(&my_machine_name);

    // Verify Mutual-TLS 1.3 handshake immediately before starting background sync loop
    let health_resp = mtls_client
        .get(format!("{base_url}/api/v1/health"))
        .header("X-Client-Host", &safe_host_header)
        .header("X-Client-Gpu", "Cloudmaker Desktop")
        .send()
        .await
        .with_context(|| format!("mTLS 1.3 connection to {endpoint} failed"))?;

    if !health_resp.status().is_success() {
        bail!(
            "Remote server rejected health check (HTTP {})",
            health_resp.status()
        );
    }
    let _health: HealthResponse = health_resp.json().await?;

    // Snapshot pre-existing files in local `IN/` so old leftover files are only pushed if user clicks "Send All IN/"
    let mut pushed_local_in: HashSet<(String, u64, i64)> = vault
        .list_in()
        .unwrap_or_default()
        .into_iter()
        .map(|e| (e.path, e.size, e.mtime_ms))
        .collect();
    let mut seen_candidate_in: HashMap<String, (u64, i64)> = HashMap::new();
    let mut seen_candidate_remote_in: HashMap<String, (u64, i64)> = HashMap::new();
    let mut pulled_remote_in: HashSet<(String, u64, i64)> = HashSet::new();

    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel();
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let emit = {
        let tx = events_tx.clone();
        let cb = repaint_cb.clone();
        move |ev: ClientEvent| {
            let _ = tx.send(ev);
            if let Some(c) = &cb {
                c();
            }
        }
    };

    emit(ClientEvent::Connected {
        remote_name: remote_name.clone(),
        endpoint: endpoint.clone(),
        permissions: initial_permissions,
    });

    let remote_label = remote_name.clone();
    let ep_clone = endpoint.clone();
    tokio::spawn(async move {
        let mut can_download = initial_permissions.allow_download;
        let mut can_upload = initial_permissions.allow_upload;
        let mut last_heartbeat = Instant::now();
        let mut force_send_all = false;
        let mut immediate_sync = false;
        let mut pending_settle = false;
        let mut first_tick = true;

        loop {
            if !first_tick {
                let wait_dur = if pending_settle {
                    Duration::from_millis(500)
                } else {
                    Duration::from_secs(2)
                };
                tokio::select! {
                    biased;
                    _ = wait_for_shutdown(&mut shutdown_rx) => {
                        emit(ClientEvent::Disconnected(format!("Disconnected from {remote_label}")));
                        break;
                    }
                    maybe_cmd = cmd_rx.recv() => {
                        match maybe_cmd {
                            Some(ClientCommand::SyncNow) => {
                                immediate_sync = true;
                            }
                            Some(ClientCommand::SendAllIn) => {
                                force_send_all = true;
                                immediate_sync = true;
                            }
                            None => break,
                        }
                    }
                    _ = tokio::time::sleep(wait_dur) => {}
                }
            }
            first_tick = false;

            if *shutdown_rx.borrow() {
                emit(ClientEvent::Disconnected(format!(
                    "Disconnected from {remote_label}"
                )));
                break;
            }

            let mut fatal_conn_lost = false;
            let require_settled = !immediate_sync && !force_send_all;
            immediate_sync = false;
            pending_settle = false;

            // Run the entire sync cycle inside `tokio::select!` against `shutdown_rx` so clicking
            // Disconnect immediately cancels any in-flight multi-GB HTTP upload or download!
            let mut cancel_watch = shutdown_rx.clone();
            let cycle_aborted = tokio::select! {
                biased;
                _ = wait_for_shutdown(&mut cancel_watch) => true,
                () = async {
                    if last_heartbeat.elapsed() >= Duration::from_secs(10) {
                        last_heartbeat = Instant::now();
                        if let Err(err) = mtls_client
                            .get(format!("{base_url}/api/v1/health"))
                            .header("X-Client-Host", &safe_host_header)
                            .header("X-Client-Gpu", "Cloudmaker Desktop")
                            .send()
                            .await
                        {
                            emit(ClientEvent::Error(format!(
                                "Lost connection to {remote_label} ({ep_clone}): {err}"
                            )));
                            fatal_conn_lost = true;
                            return;
                        }
                    }

                    // 1. Outbound Crosswire: Local `IN/` -> Remote `OUT/`
                    if can_upload {
                        if force_send_all {
                            pushed_local_in.clear();
                            force_send_all = false;
                        }
                        if let Ok(local_entries) = vault.list_in() {
                            for entry in local_entries {
                                if entry.path.ends_with(".part") || entry.path.ends_with(".tmp") {
                                    continue;
                                }
                                let sig = (entry.path.clone(), entry.size, entry.mtime_ms);
                                if pushed_local_in.contains(&sig) {
                                    continue;
                                }
                                let cand_sig = (entry.size, entry.mtime_ms);
                                if require_settled
                                    && seen_candidate_in.get(&entry.path).copied() != Some(cand_sig)
                                {
                                    seen_candidate_in.insert(entry.path.clone(), cand_sig);
                                    pending_settle = true;
                                    continue;
                                }

                                match upload_file_to_remote(
                                    &mtls_client,
                                    &base_url,
                                    &entry.path,
                                    &entry.full_path,
                                    entry.mtime_ms,
                                )
                                .await
                                {
                                    Ok(UploadOutcome::Uploaded(receipt)) => {
                                        seen_candidate_in.remove(&entry.path);
                                        pushed_local_in.insert(sig);
                                        emit(ClientEvent::FileSent {
                                            local_path: entry.path,
                                            receipt,
                                        });
                                    }
                                    Ok(UploadOutcome::Forbidden) => {
                                        can_upload = false;
                                        emit(ClientEvent::Status(format!(
                                            "{remote_label} does not allow uploads to its OUT/ folder."
                                        )));
                                        break;
                                    }
                                    Err(err) => {
                                        emit(ClientEvent::Error(format!(
                                            "Upload failed for '{}': {err}",
                                            entry.path
                                        )));
                                    }
                                }
                            }
                        }
                    }

                    // 2. Inbound Crosswire: Remote `IN/` -> Local `OUT/`
                    if can_download {
                        match mtls_client.get(format!("{base_url}/api/v1/in")).send().await {
                            Ok(resp) if resp.status() == StatusCode::FORBIDDEN => {
                                can_download = false;
                                emit(ClientEvent::Status(format!(
                                    "{remote_label} does not allow downloads from its IN/ folder."
                                )));
                            }
                            Ok(resp) if resp.status().is_success() => {
                                if let Ok(listing) = resp.json::<ListInResponse>().await {
                                    for remote_entry in listing.files {
                                        if remote_entry.path.ends_with(".part")
                                            || remote_entry.path.ends_with(".tmp")
                                        {
                                            continue;
                                        }
                                        let sig = (
                                            remote_entry.path.clone(),
                                            remote_entry.size,
                                            remote_entry.mtime_ms,
                                        );
                                        if pulled_remote_in.contains(&sig) {
                                            continue;
                                        }
                                        let cand_sig = (remote_entry.size, remote_entry.mtime_ms);
                                        if require_settled
                                            && seen_candidate_remote_in
                                                .get(&remote_entry.path)
                                                .copied()
                                                != Some(cand_sig)
                                        {
                                            seen_candidate_remote_in
                                                .insert(remote_entry.path.clone(), cand_sig);
                                            pending_settle = true;
                                            continue;
                                        }
                                        match download_remote_file_into_out(
                                            &mtls_client,
                                            &base_url,
                                            &vault,
                                            &remote_entry.path,
                                            remote_entry.mtime_ms,
                                        )
                                        .await
                                        {
                                            Ok(receipt) => {
                                                seen_candidate_remote_in
                                                    .remove(&remote_entry.path);
                                                pulled_remote_in.insert(sig);
                                                emit(ClientEvent::FileReceived { receipt });
                                            }
                                            Err(err) => {
                                                emit(ClientEvent::Error(format!(
                                                    "Download failed for '{}': {err}",
                                                    remote_entry.path
                                                )));
                                            }
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                } => false,
            };

            if cycle_aborted {
                emit(ClientEvent::Disconnected(format!(
                    "Disconnected from {remote_label}"
                )));
                break;
            }
            if fatal_conn_lost {
                emit(ClientEvent::Disconnected(format!(
                    "Connection to {remote_label} closed"
                )));
                break;
            }
        }
    });

    Ok(ClientSessionHandle {
        remote_name,
        endpoint,
        permissions: initial_permissions,
        cmd_tx,
        shutdown_tx,
    })
}

async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

/// Converts an arbitrary UTF-8 machine name into a safe printable-ASCII HTTP `HeaderValue` string.
pub fn sanitize_header_ascii(raw: &str) -> String {
    let mapped: String = raw
        .trim()
        .chars()
        .map(|c| match c {
            '’' | '‘' => '\'',
            '“' | '”' => '"',
            '–' | '—' => '-',
            c if (' '..='~').contains(&c) => c,
            _ => '_',
        })
        .take(64)
        .collect();
    let trimmed = mapped.trim();
    if trimmed.is_empty() {
        "Cloudmaker-Desktop".to_string()
    } else {
        trimmed.to_string()
    }
}

enum UploadOutcome {
    Uploaded(UploadReceipt),
    Forbidden,
}

async fn upload_file_to_remote(
    client: &Client,
    base_url: &str,
    rel_path: &str,
    full_path: &Path,
    mtime_ms: i64,
) -> Result<UploadOutcome> {
    let sha_hex = compute_file_sha256(full_path).await?;
    let file = tokio::fs::File::open(full_path).await?;
    let size = file.metadata().await?.len();
    let stream = ReaderStream::with_capacity(file, 64 * 1024);

    let encoded = encode_url_segments(rel_path);
    let resp = client
        .post(format!("{base_url}/api/v1/out/{encoded}"))
        .header("Content-Type", "application/octet-stream")
        .header("Content-Length", size.to_string())
        .header("X-Source-Mtime", mtime_ms.to_string())
        .header("X-Content-Sha256", sha_hex)
        .body(ReqwestBody::wrap_stream(stream))
        .send()
        .await?;

    if resp.status() == StatusCode::FORBIDDEN {
        return Ok(UploadOutcome::Forbidden);
    }
    if !resp.status().is_success() {
        let status = resp.status();
        let txt = resp.text().await.unwrap_or_default();
        bail!("HTTP {status}: {txt}");
    }
    let receipt: UploadReceipt = resp.json().await?;
    Ok(UploadOutcome::Uploaded(receipt))
}

async fn download_remote_file_into_out(
    client: &Client,
    base_url: &str,
    vault: &Vault,
    rel_path: &str,
    fallback_mtime_ms: i64,
) -> Result<UploadReceipt> {
    let encoded = encode_url_segments(rel_path);
    let resp = client
        .get(format!("{base_url}/api/v1/in/{encoded}"))
        .send()
        .await?;
    if !resp.status().is_success() {
        bail!("HTTP {}", resp.status());
    }
    let mtime_ms = resp
        .headers()
        .get("x-source-mtime")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(fallback_mtime_ms);

    let byte_stream = resp
        .bytes_stream()
        .map_err(|e| std::io::Error::other(e.to_string()));
    let reader = StreamReader::new(byte_stream);
    vault
        .store_out_stream(rel_path, reader, Some(mtime_ms), None, |_| {})
        .await
}

async fn compute_file_sha256(path: &Path) -> Result<String> {
    let mut f = tokio::fs::File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn build_strict_mtls_client(key: &ConnectionKeyFile) -> Result<Client> {
    let rustls_cfg = build_pinned_ca_client_config(
        &key.server_cert_pem,
        Some((&key.client_cert_pem, &key.client_key_pem)),
    )?;

    Client::builder()
        .no_proxy()
        .use_preconfigured_tls(rustls_cfg)
        .connect_timeout(Duration::from_secs(8))
        .build()
        .context("failed building mTLS 1.3 client")
}

fn encode_url_segments(rel_path: &str) -> String {
    rel_path
        .replace('\\', "/")
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|seg| {
            let mut out = String::with_capacity(seg.len());
            for b in seg.bytes() {
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                    out.push(b as char);
                } else {
                    out.push_str(&format!("%{b:02X}"));
                }
            }
            out
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn format_url_host(host: &str) -> String {
    let h = host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or_else(|| host.trim());
    if h.contains(':') {
        format!("[{h}]")
    } else {
        h.to_string()
    }
}
