use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use hyper_util::service::TowerToHyperService;
use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;

use crate::crypto::{StoredIdentity, compute_pairing_code, parse_certs};
use crate::server::PeerPermissions;
use crate::upnp::{bind_dual_stack_tcp_listener, detect_lan_ip, normalize_peer_addr};

pub const DISCOVERY_PROBE: &[u8] = b"CLOUDMAKER_DISCOVER_V1";
pub const DISCOVERY_MAGIC: &str = "CLOUDMAKER_LAN_V1";
pub const UDP_DISCOVERY_PORTS: &[u16] = &[19444, 19445, 19446, 19447];
const PAIRING_WAIT_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_PENDING_PAIR_REQUESTS: usize = 8;

/// Returns a sensible default machine display name from OS environment variables.
pub fn default_machine_name() -> String {
    for var in ["COMPUTERNAME", "HOSTNAME"] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    "Cloudmaker-PC".to_string()
}

/// Checks whether an IP belongs to a private LAN, loopback, link-local, or Tailscale/CGNAT mesh
/// (`100.64.0.0/10`), rejecting arbitrary public internet IPs from the local pairing service.
pub fn is_local_or_mesh_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            let is_cgnat_or_tailscale = oct[0] == 100 && (oct[1] & 0b1100_0000) == 64;
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || is_cgnat_or_tailscale
        }
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_local_or_mesh_ip(IpAddr::V4(mapped_v4));
            }
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            v6.is_loopback() || is_ula || is_link_local
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredServer {
    pub magic: String,
    pub server_id: String,
    pub machine_name: String,
    /// Filled by scanner from the actual responding IP (or explicit host).
    pub host: String,
    pub port: u16,
    pub pairing_port: u16,
    pub allow_download: bool,
    pub allow_upload: bool,
    pub server_ca_cert_pem: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairServerInfo {
    pub machine_name: String,
    pub main_port: u16,
    pub allow_download: bool,
    pub allow_upload: bool,
    pub server_ca_cert_pem: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairRequestPayload {
    pub requester_name: String,
    pub client_ca_cert_pem: String,
    pub client_leaf_cert_pem: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairResponsePayload {
    pub approved: bool,
    pub machine_name: String,
    pub main_port: u16,
    pub permissions: PeerPermissions,
    pub server_ca_cert_pem: String,
    pub message: String,
}

/// Delivered to the host UI so Person One can review & approve/deny an incoming local connection.
pub struct PendingPairRequest {
    pub request_id: Uuid,
    pub requester_name: String,
    pub peer_addr: SocketAddr,
    pub verification_code: String,
    pub suggested_permissions: PeerPermissions,
    pub client_ca_cert_pem: String,
    pub client_leaf_cert_pem: String,
    pub responder: oneshot::Sender<Option<PeerPermissions>>,
}

#[derive(Clone)]
struct PairingAppState {
    machine_name: String,
    main_port: u16,
    default_permissions: PeerPermissions,
    server_ca_cert_pem: String,
    pending_ips: Arc<Mutex<HashSet<IpAddr>>>,
    approval_tx: mpsc::UnboundedSender<PendingPairRequest>,
    repaint_cb: Option<Arc<dyn Fn() + Send + Sync>>,
}

pub struct LocalDiscoveryHostHandle {
    pub pairing_port: u16,
    pub udp_port: Option<u16>,
    shutdown_tx: watch::Sender<bool>,
}

impl LocalDiscoveryHostHandle {
    pub fn stop(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Starts the LAN UDP discovery responder and TLS 1.3 Pairing Request listener.
/// Only accepts packets and connections from local/LAN/mesh IP addresses.
pub async fn start_local_discovery_host(
    machine_name: String,
    main_port: u16,
    default_permissions: PeerPermissions,
    identity: &StoredIdentity,
    approval_tx: mpsc::UnboundedSender<PendingPairRequest>,
    repaint_cb: Option<Arc<dyn Fn() + Send + Sync>>,
) -> Result<LocalDiscoveryHostHandle> {
    let tls_cfg = identity.build_rustls_pairing_server_config()?;
    let acceptor = TlsAcceptor::from(tls_cfg);

    // Prefer `main_port + 1` so manual `IP:Port` entry can infer the pairing port deterministically,
    // falling back to an OS-assigned port if `main_port + 1` is already taken.
    let preferred_pair_port = main_port.saturating_add(1);
    let tcp_listener = match bind_dual_stack_tcp_listener(SocketAddr::from((
        [0, 0, 0, 0],
        preferred_pair_port,
    ))) {
        Ok(l) => l,
        Err(_) => bind_dual_stack_tcp_listener(SocketAddr::from(([0, 0, 0, 0], 0)))
            .context("failed to bind local pairing TCP listener")?,
    };
    let pairing_port = tcp_listener.local_addr()?.port();

    // Bind one of the known UDP discovery ports (`19444..=19447`)
    let mut bound_udp: Option<(UdpSocket, u16)> = None;
    for &uport in UDP_DISCOVERY_PORTS {
        if let Ok(sock) = UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], uport))).await {
            bound_udp = Some((sock, uport));
            break;
        }
    }
    let udp_port = bound_udp.as_ref().map(|(_, p)| *p);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // Spawn UDP discovery responder
    if let Some((udp_sock, _)) = bound_udp {
        let mut udp_shutdown = shutdown_rx.clone();
        let announcement = DiscoveredServer {
            magic: DISCOVERY_MAGIC.to_string(),
            server_id: identity.key_id.clone(),
            machine_name: machine_name.clone(),
            host: String::new(),
            port: main_port,
            pairing_port,
            allow_download: default_permissions.allow_download,
            allow_upload: default_permissions.allow_upload,
            server_ca_cert_pem: identity.server_ca_cert_pem.clone(),
        };
        let reply_bytes = Arc::new(serde_json::to_vec(&announcement)?);

        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                tokio::select! {
                    changed = udp_shutdown.changed() => {
                        if changed.is_err() || *udp_shutdown.borrow() {
                            break;
                        }
                    }
                    recv_res = udp_sock.recv_from(&mut buf) => {
                        let Ok((n, peer)) = recv_res else { continue; };
                        if !is_local_or_mesh_ip(peer.ip()) {
                            continue;
                        }
                        if &buf[..n] == DISCOVERY_PROBE {
                            let _ = udp_sock.send_to(&reply_bytes, peer).await;
                        }
                    }
                }
            }
        });
    }

    // Spawn TLS 1.3 Pairing Request server (LAN-only + rate-limited)
    let state = PairingAppState {
        machine_name,
        main_port,
        default_permissions,
        server_ca_cert_pem: identity.server_ca_cert_pem.clone(),
        pending_ips: Arc::new(Mutex::new(HashSet::new())),
        approval_tx,
        repaint_cb,
    };
    let mut tcp_shutdown = shutdown_rx;
    let sem = Arc::new(Semaphore::new(4));

    tokio::spawn(async move {
        let mut last_accept: Option<Instant> = None;
        loop {
            if let Some(prev) = last_accept {
                let elapsed = prev.elapsed();
                if elapsed < Duration::from_millis(250) {
                    tokio::time::sleep(Duration::from_millis(250) - elapsed).await;
                }
            }

            tokio::select! {
                changed = tcp_shutdown.changed() => {
                    if changed.is_err() || *tcp_shutdown.borrow() {
                        break;
                    }
                }
                accept_res = tcp_listener.accept() => {
                    last_accept = Some(Instant::now());
                    let Ok((stream, raw_peer_addr)) = accept_res else { continue; };
                    let peer_addr = normalize_peer_addr(raw_peer_addr);
                    if !is_local_or_mesh_ip(peer_addr.ip()) {
                        drop(stream);
                        continue;
                    }

                    let Ok(permit) = sem.clone().try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };

                    let tls_acc = acceptor.clone();
                    let st = state.clone();
                    tokio::spawn(async move {
                        let Ok(Ok(tls_stream)) =
                            tokio::time::timeout(Duration::from_secs(10), tls_acc.accept(stream)).await
                        else {
                            drop(permit);
                            return;
                        };
                        drop(permit);

                        let router = Router::new()
                            .route("/api/v1/pair/info", get(handle_pair_info))
                            .route(
                                "/api/v1/pair/request",
                                post(move |State(s): State<PairingAppState>, Json(req): Json<PairRequestPayload>| async move {
                                    handle_pair_request(s, peer_addr, req).await
                                }),
                            )
                            .layer(DefaultBodyLimit::max(16 * 1024))
                            .with_state(st);

                        let service = TowerToHyperService::new(router);
                        let _ = AutoConnBuilder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(tls_stream), service)
                            .await;
                    });
                }
            }
        }
    });

    Ok(LocalDiscoveryHostHandle {
        pairing_port,
        udp_port,
        shutdown_tx,
    })
}

async fn handle_pair_info(State(state): State<PairingAppState>) -> impl IntoResponse {
    Json(PairServerInfo {
        machine_name: state.machine_name,
        main_port: state.main_port,
        allow_download: state.default_permissions.allow_download,
        allow_upload: state.default_permissions.allow_upload,
        server_ca_cert_pem: state.server_ca_cert_pem,
    })
}

async fn handle_pair_request(
    state: PairingAppState,
    peer_addr: SocketAddr,
    payload: PairRequestPayload,
) -> Response {
    let peer_ip = peer_addr.ip();

    // Validate both client CA and leaf certificate PEMs upfront
    if let Err(err) =
        parse_certs(&payload.client_ca_cert_pem).and_then(|_| parse_certs(&payload.client_leaf_cert_pem))
    {
        return pair_error_response(
            StatusCode::BAD_REQUEST,
            &state,
            format!("Invalid client certificate PEM: {err}"),
        );
    }

    // Prevent HTTP/2 multiplexing or repeated requests from queueing multiple prompts per IP
    {
        let mut set = state.pending_ips.lock().unwrap_or_else(|p| p.into_inner());
        if set.contains(&peer_ip) || set.len() >= MAX_PENDING_PAIR_REQUESTS {
            return pair_error_response(
                StatusCode::TOO_MANY_REQUESTS,
                &state,
                "A connection request from this address is already awaiting approval".to_string(),
            );
        }
        set.insert(peer_ip);
    }

    struct PendingIpGuard {
        set: Arc<Mutex<HashSet<IpAddr>>>,
        ip: IpAddr,
    }
    impl Drop for PendingIpGuard {
        fn drop(&mut self) {
            self.set
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&self.ip);
        }
    }
    let _ip_guard = PendingIpGuard {
        set: state.pending_ips.clone(),
        ip: peer_ip,
    };

    let clean_name: String = payload
        .requester_name
        .trim()
        .chars()
        .take(48)
        .collect();
    let requester_name = if clean_name.is_empty() {
        peer_ip.to_string()
    } else {
        clean_name
    };

    let code = match compute_pairing_code(&state.server_ca_cert_pem, &payload.client_leaf_cert_pem) {
        Ok(c) => c,
        Err(err) => {
            return pair_error_response(
                StatusCode::BAD_REQUEST,
                &state,
                format!("Invalid client certificate: {err}"),
            );
        }
    };

    let (tx, rx) = oneshot::channel();
    let pending = PendingPairRequest {
        request_id: Uuid::new_v4(),
        requester_name,
        peer_addr,
        verification_code: code,
        suggested_permissions: state.default_permissions,
        client_ca_cert_pem: payload.client_ca_cert_pem,
        client_leaf_cert_pem: payload.client_leaf_cert_pem,
        responder: tx,
    };

    if state.approval_tx.send(pending).is_err() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(PairResponsePayload {
                approved: false,
                machine_name: state.machine_name,
                main_port: state.main_port,
                permissions: PeerPermissions {
                    allow_download: false,
                    allow_upload: false,
                },
                server_ca_cert_pem: String::new(),
                message: "Host is not accepting connection requests".to_string(),
            }),
        )
            .into_response();
    }
    if let Some(cb) = &state.repaint_cb {
        cb();
    }

    match tokio::time::timeout(PAIRING_WAIT_TIMEOUT, rx).await {
        Ok(Ok(Some(granted_perms))) => Json(PairResponsePayload {
            approved: true,
            machine_name: state.machine_name,
            main_port: state.main_port,
            permissions: granted_perms,
            server_ca_cert_pem: state.server_ca_cert_pem,
            message: "Approved".to_string(),
        })
        .into_response(),
        Ok(Ok(None)) | Ok(Err(_)) => (
            StatusCode::FORBIDDEN,
            Json(PairResponsePayload {
                approved: false,
                machine_name: state.machine_name,
                main_port: state.main_port,
                permissions: PeerPermissions {
                    allow_download: false,
                    allow_upload: false,
                },
                server_ca_cert_pem: String::new(),
                message: "Connection request was declined by host".to_string(),
            }),
        )
            .into_response(),
        Err(_) => pair_error_response(
            StatusCode::REQUEST_TIMEOUT,
            &state,
            "Connection request timed out waiting for approval".to_string(),
        ),
    }
}

fn pair_error_response(status: StatusCode, state: &PairingAppState, message: String) -> Response {
    (
        status,
        Json(PairResponsePayload {
            approved: false,
            machine_name: state.machine_name.clone(),
            main_port: state.main_port,
            permissions: PeerPermissions {
                allow_download: false,
                allow_upload: false,
            },
            server_ca_cert_pem: String::new(),
            message,
        }),
    )
        .into_response()
}

/// Broadcasts UDP discovery probes across LAN & loopback interfaces and collects responding Cloudmaker hosts.
pub async fn scan_local_servers(timeout: Duration) -> Result<Vec<DiscoveredServer>> {
    let sock = UdpSocket::bind("0.0.0.0:0")
        .await
        .context("failed to bind UDP discovery scanner socket")?;
    sock.set_broadcast(true)?;

    let mut target_ips = vec![
        Ipv4Addr::BROADCAST,
        Ipv4Addr::LOCALHOST,
    ];
    if let Some(IpAddr::V4(lan_v4)) = detect_lan_ip() {
        let oct = lan_v4.octets();
        let subnet_bcast = Ipv4Addr::new(oct[0], oct[1], oct[2], 255);
        if !target_ips.contains(&subnet_bcast) {
            target_ips.push(subnet_bcast);
        }
    }

    for ip in &target_ips {
        for &port in UDP_DISCOVERY_PORTS {
            let _ = sock
                .send_to(DISCOVERY_PROBE, SocketAddr::from((*ip, port)))
                .await;
        }
    }

    let deadline = Instant::now() + timeout;
    let mut found: HashMap<(String, u16), DiscoveredServer> = HashMap::new();
    let mut buf = [0u8; 4096];

    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let rem = deadline - now;
        match tokio::time::timeout(rem, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, src_addr))) => {
                if let Ok(mut srv) = serde_json::from_slice::<DiscoveredServer>(&buf[..n])
                    && srv.magic == DISCOVERY_MAGIC
                {
                    srv.host = src_addr.ip().to_string();
                    found.insert((srv.host.clone(), srv.port), srv);
                }
            }
            // On Windows, Winsock surfaces ICMP Port Unreachable from unoccupied UDP ports as
            // ConnectionReset (os error 10054) on recv_from; ignore and keep listening until timeout.
            Ok(Err(_)) => continue,
            Err(_) => break,
        }
    }

    let mut list: Vec<DiscoveredServer> = found.into_values().collect();
    list.sort_by(|a, b| a.machine_name.cmp(&b.machine_name).then(a.host.cmp(&b.host)));
    Ok(list)
}
