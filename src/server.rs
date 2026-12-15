use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Path as AxumPath, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::TryStreamExt;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use hyper_util::service::TowerToHyperService;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, mpsc, watch};
use tokio_rustls::TlsAcceptor;
use tokio_util::io::{ReaderStream, StreamReader};
use uuid::Uuid;

use crate::crypto::StoredIdentity;
use crate::vault::{FileEntry, MAX_LOG_CHUNK_BYTES, UploadReceipt, Vault};

/// Minimum delay enforced between accepting new incoming TCP connections to prevent connection spam.
pub const MIN_ACCEPT_DELAY: Duration = Duration::from_millis(250);
/// Maximum simultaneous in-flight TLS handshakes; excess flood sockets are dropped immediately.
const MAX_CONCURRENT_HANDSHAKES: usize = 4;
/// Maximum time allowed for a client to complete the TLS 1.3 handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Base per-IP backoff applied after a failed TLS handshake (doubles on repeated failures up to 10s).
const BASE_FAILURE_BACKOFF: Duration = Duration::from_millis(500);
const MAX_FAILURE_BACKOFF: Duration = Duration::from_secs(10);

#[derive(Default)]
struct IpThrottleState {
    entries: HashMap<IpAddr, IpRecord>,
}

struct IpRecord {
    failures: u32,
    next_allowed: Instant,
    last_seen: Instant,
}

impl IpThrottleState {
    fn required_delay(&mut self, ip: IpAddr) -> Duration {
        let now = Instant::now();
        if self.entries.len() > 256 {
            self.entries
                .retain(|_, rec| now.duration_since(rec.last_seen) < Duration::from_secs(600));
        }
        if let Some(rec) = self.entries.get_mut(&ip) {
            rec.last_seen = now;
            if rec.next_allowed > now {
                return rec.next_allowed - now;
            }
        }
        Duration::ZERO
    }

    fn record_failure(&mut self, ip: IpAddr) -> Duration {
        let now = Instant::now();
        let rec = self.entries.entry(ip).or_insert(IpRecord {
            failures: 0,
            next_allowed: now,
            last_seen: now,
        });
        rec.failures = rec.failures.saturating_add(1);
        rec.last_seen = now;
        let shift = rec.failures.saturating_sub(1).min(5);
        let backoff = (BASE_FAILURE_BACKOFF * (1u32 << shift)).min(MAX_FAILURE_BACKOFF);
        rec.next_allowed = now + backoff;
        backoff
    }

    fn record_success(&mut self, ip: IpAddr) {
        self.entries.remove(&ip);
    }
}

#[derive(Debug, Clone)]
pub enum ServerEvent {
    Audit(String),
    ClientHeartbeat {
        peer: SocketAddr,
        host: String,
        gpu: String,
    },
    FilePulled {
        peer: SocketAddr,
        path: String,
    },
    UploadStarted {
        transfer_id: Uuid,
        path: String,
        total_bytes: Option<u64>,
    },
    UploadProgress {
        transfer_id: Uuid,
        bytes_received: u64,
    },
    UploadFinished {
        transfer_id: Uuid,
        receipt: Result<UploadReceipt, String>,
    },
    LogChunk {
        stream: String,
        stored_path: String,
        text: String,
    },
}

#[derive(Clone)]
struct AppState {
    vault: Arc<Vault>,
    active_key_id: Arc<RwLock<String>>,
    events_tx: mpsc::UnboundedSender<ServerEvent>,
    repaint_cb: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl AppState {
    fn emit(&self, ev: ServerEvent) {
        let _ = self.events_tx.send(ev);
        if let Some(cb) = &self.repaint_cb {
            cb();
        }
    }
}

pub struct ServerHandle {
    pub local_addr: SocketAddr,
    acceptor: Arc<RwLock<TlsAcceptor>>,
    active_key_id: Arc<RwLock<String>>,
    shutdown_tx: watch::Sender<bool>,
}

impl ServerHandle {
    /// Hot-swaps the active mTLS identity (used by "Rotate Key" without restarting the socket).
    pub fn update_identity(&self, identity: &StoredIdentity) -> Result<()> {
        let tls_cfg = identity.build_rustls_server_config()?;
        let new_acceptor = TlsAcceptor::from(tls_cfg);
        {
            let mut guard = self
                .acceptor
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *guard = new_acceptor;
        }
        {
            let mut key_guard = self
                .active_key_id
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *key_guard = identity.key_id.clone();
        }
        Ok(())
    }

    pub fn stop(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct HealthResponse {
    pub ok: bool,
    pub key_id: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ListInResponse {
    pub files: Vec<FileEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct LogAckResponse {
    pub ok: bool,
    pub stored_path: String,
}

/// Starts the Mutual-TLS 1.3 server on `bind_addr` (e.g. `0.0.0.0:9443`).
pub async fn start_mtls_server(
    bind_addr: SocketAddr,
    identity: &StoredIdentity,
    vault: Arc<Vault>,
    events_tx: mpsc::UnboundedSender<ServerEvent>,
    repaint_cb: Option<Arc<dyn Fn() + Send + Sync>>,
) -> Result<ServerHandle> {
    let tls_cfg = identity.build_rustls_server_config()?;
    let acceptor = Arc::new(RwLock::new(TlsAcceptor::from(tls_cfg)));
    let active_key_id = Arc::new(RwLock::new(identity.key_id.clone()));

    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("failed to bind TCP listener on {bind_addr}"))?;
    let local_addr = listener.local_addr()?;

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let app_state = AppState {
        vault,
        active_key_id: active_key_id.clone(),
        events_tx,
        repaint_cb,
    };

    let acceptor_loop = acceptor.clone();
    let handshake_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES));
    let ip_throttle = Arc::new(Mutex::new(IpThrottleState::default()));

    tokio::spawn(async move {
        let mut last_accept_at: Option<Instant> = None;

        loop {
            // Enforce global minimum spacing between connection attempts so the listener cannot be spammed
            if let Some(prev) = last_accept_at {
                let elapsed = prev.elapsed();
                if elapsed < MIN_ACCEPT_DELAY {
                    tokio::select! {
                        changed = shutdown_rx.changed() => {
                            if changed.is_err() || *shutdown_rx.borrow() {
                                break;
                            }
                        }
                        _ = tokio::time::sleep(MIN_ACCEPT_DELAY - elapsed) => {}
                    }
                }
            }

            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    last_accept_at = Some(Instant::now());
                    let (tcp_stream, peer_addr) = match accept_res {
                        Ok(pair) => pair,
                        Err(err) => {
                            app_state.emit(ServerEvent::Audit(format!("TCP accept error: {err}")));
                            continue;
                        }
                    };

                    // Drop excess simultaneous handshake floods immediately without spawning tasks
                    let Ok(permit) = handshake_sem.clone().try_acquire_owned() else {
                        drop(tcp_stream);
                        continue;
                    };

                    let _ = tcp_stream.set_nodelay(true);

                    let tls_acceptor = acceptor_loop
                        .read()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .clone();
                    let conn_state = app_state.clone();
                    let throttle = ip_throttle.clone();

                    tokio::spawn(async move {
                        let peer_ip = peer_addr.ip();
                        let penalty_wait = {
                            throttle
                                .lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .required_delay(peer_ip)
                        };
                        if !penalty_wait.is_zero() {
                            tokio::time::sleep(penalty_wait).await;
                        }

                        let handshake_res =
                            tokio::time::timeout(HANDSHAKE_TIMEOUT, tls_acceptor.accept(tcp_stream))
                                .await;
                        // Release handshake concurrency slot once TLS handshake completes or fails
                        drop(permit);

                        let tls_stream = match handshake_res {
                            Ok(Ok(s)) => {
                                throttle
                                    .lock()
                                    .unwrap_or_else(|p| p.into_inner())
                                    .record_success(peer_ip);
                                s
                            }
                            Ok(Err(err)) => {
                                let next_backoff = throttle
                                    .lock()
                                    .unwrap_or_else(|p| p.into_inner())
                                    .record_failure(peer_ip);
                                conn_state.emit(ServerEvent::Audit(format!(
                                    "Rejected TLS handshake from {peer_addr} (cooldown {:.1}s): {err}",
                                    next_backoff.as_secs_f32()
                                )));
                                return;
                            }
                            Err(_) => {
                                let next_backoff = throttle
                                    .lock()
                                    .unwrap_or_else(|p| p.into_inner())
                                    .record_failure(peer_ip);
                                conn_state.emit(ServerEvent::Audit(format!(
                                    "TLS handshake timed out from {peer_addr} (cooldown {:.1}s)",
                                    next_backoff.as_secs_f32()
                                )));
                                return;
                            }
                        };

                        let router = build_router(conn_state, peer_addr);
                        let hyper_service = TowerToHyperService::new(router);
                        let io = TokioIo::new(tls_stream);

                        if let Err(err) = AutoConnBuilder::new(TokioExecutor::new())
                            .serve_connection(io, hyper_service)
                            .await
                        {
                            // Normal client disconnects during idle keep-alive need not spam errors
                            let _ = err;
                        }
                    });
                }
            }
        }
    });

    Ok(ServerHandle {
        local_addr,
        acceptor,
        active_key_id,
        shutdown_tx,
    })
}

fn build_router(state: AppState, peer_addr: SocketAddr) -> Router {
    Router::new()
        .route(
            "/api/v1/health",
            get(move |State(st): State<AppState>, headers: HeaderMap| async move {
                handle_health(st, peer_addr, headers).await
            }),
        )
        .route("/api/v1/in", get(handle_list_in))
        .route(
            "/api/v1/in/{*path}",
            get(
                move |State(st): State<AppState>, AxumPath(path): AxumPath<String>| async move {
                    handle_download_in(st, peer_addr, path).await
                },
            ),
        )
        .route(
            "/api/v1/out/{*path}",
            post(
                move |State(st): State<AppState>,
                      AxumPath(path): AxumPath<String>,
                      headers: HeaderMap,
                      body: Body| async move {
                    handle_upload_out(st, peer_addr, path, headers, body).await
                },
            ),
        )
        .route(
            "/api/v1/logs/{stream}",
            post(
                move |State(st): State<AppState>,
                      AxumPath(stream): AxumPath<String>,
                      headers: HeaderMap,
                      body: axum::body::Bytes| async move {
                    handle_append_log(st, peer_addr, stream, headers, body).await
                },
            )
            // Bound buffered log POST payloads in RAM to 4 MiB per chunk
            .layer(DefaultBodyLimit::max(MAX_LOG_CHUNK_BYTES)),
        )
        // Disable default 2 MiB body cap on streamed `/out` uploads (bounded instead by vault disk quota)
        .layer(DefaultBodyLimit::disable())
        .with_state(state)
}

async fn handle_health(
    state: AppState,
    peer: SocketAddr,
    headers: HeaderMap,
) -> impl IntoResponse {
    let client_host = header_str(&headers, "x-client-host")
        .unwrap_or("remote-worker")
        .to_string();
    let client_gpu = header_str(&headers, "x-client-gpu")
        .unwrap_or("unknown")
        .to_string();

    state.emit(ServerEvent::ClientHeartbeat {
        peer,
        host: client_host,
        gpu: client_gpu,
    });

    let key_id = state
        .active_key_id
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();

    Json(HealthResponse { ok: true, key_id })
}

async fn handle_list_in(State(state): State<AppState>) -> Response {
    match state.vault.list_in() {
        Ok(files) => Json(ListInResponse { files }).into_response(),
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, &err.to_string()),
    }
}

async fn handle_download_in(state: AppState, peer: SocketAddr, rel_path: String) -> Response {
    let (canonical_file, mtime_ms) = match state.vault.resolve_in_file(&rel_path) {
        Ok(v) => v,
        Err(err) => {
            let msg = err.to_string();
            let code = if msg.contains("not found") {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::BAD_REQUEST
            };
            return json_error(code, &msg);
        }
    };

    let file = match tokio::fs::File::open(&canonical_file).await {
        Ok(f) => f,
        Err(err) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, &err.to_string()),
    };
    let len = file.metadata().await.map(|m| m.len()).ok();

    state.emit(ServerEvent::FilePulled {
        peer,
        path: rel_path.clone(),
    });

    let stream = ReaderStream::with_capacity(file, 64 * 1024);
    let body = Body::from_stream(stream);

    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Some(size) = len {
        if let Ok(hv) = HeaderValue::from_str(&size.to_string()) {
            resp.headers_mut().insert(header::CONTENT_LENGTH, hv);
        }
    }
    if let Ok(hv) = HeaderValue::from_str(&mtime_ms.to_string()) {
        resp.headers_mut().insert("x-source-mtime", hv);
    }
    resp
}

async fn handle_upload_out(
    state: AppState,
    peer: SocketAddr,
    rel_path: String,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let source_mtime_ms = header_str(&headers, "x-source-mtime").and_then(|s| s.parse::<i64>().ok());
    let expected_sha = header_str(&headers, "x-content-sha256").map(|s| s.to_string());
    let total_bytes = header_str(&headers, "content-length").and_then(|s| s.parse::<u64>().ok());

    let transfer_id = Uuid::new_v4();
    state.emit(ServerEvent::UploadStarted {
        transfer_id,
        path: rel_path.clone(),
        total_bytes,
    });

    let byte_stream = body
        .into_data_stream()
        .map_err(|err| std::io::Error::other(err.to_string()));
    let reader = StreamReader::new(byte_stream);

    let progress_state = state.clone();
    let mut last_reported: u64 = 0;
    let res = state
        .vault
        .store_out_stream(
            &rel_path,
            reader,
            source_mtime_ms,
            expected_sha.as_deref(),
            |received| {
                // Throttle UI progress updates to ~256 KiB increments
                if received.saturating_sub(last_reported) >= 256 * 1024 {
                    last_reported = received;
                    progress_state.emit(ServerEvent::UploadProgress {
                        transfer_id,
                        bytes_received: received,
                    });
                }
            },
        )
        .await;

    match res {
        Ok(receipt) => {
            state.emit(ServerEvent::Audit(format!(
                "Stored '{}' (v{}, {} bytes) from {peer}",
                receipt.stored_path, receipt.version, receipt.size
            )));
            state.emit(ServerEvent::UploadFinished {
                transfer_id,
                receipt: Ok(receipt.clone()),
            });
            (StatusCode::CREATED, Json(receipt)).into_response()
        }
        Err(err) => {
            let msg = err.to_string();
            state.emit(ServerEvent::Audit(format!(
                "Upload failed for '{rel_path}' from {peer}: {msg}"
            )));
            state.emit(ServerEvent::UploadFinished {
                transfer_id,
                receipt: Err(msg.clone()),
            });
            let code = if msg.contains("quota exceeded") {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::BAD_REQUEST
            };
            json_error(code, &msg)
        }
    }
}

async fn handle_append_log(
    state: AppState,
    _peer: SocketAddr,
    stream_name: String,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let session_id = header_str(&headers, "x-session-id").unwrap_or("default");
    match state
        .vault
        .append_log_chunk(&stream_name, session_id, &body)
    {
        Ok(stored_path) => {
            let text = String::from_utf8_lossy(&body).into_owned();
            if !text.is_empty() {
                state.emit(ServerEvent::LogChunk {
                    stream: stream_name,
                    stored_path: stored_path.clone(),
                    text,
                });
            }
            Json(LogAckResponse {
                ok: true,
                stored_path,
            })
            .into_response()
        }
        Err(err) => json_error(StatusCode::BAD_REQUEST, &err.to_string()),
    }
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

fn json_error(status: StatusCode, message: &str) -> Response {
    let payload = serde_json::json!({
        "ok": false,
        "error": message,
    });
    (status, Json(payload)).into_response()
}
