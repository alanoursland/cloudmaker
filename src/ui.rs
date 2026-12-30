use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use chrono::{Local, TimeZone};
use eframe::egui::{
    self, Color32, CornerRadius, Pos2, Rect, RichText, ScrollArea, Sense, Stroke, Vec2,
};
use serde::{Deserialize, Serialize};
use tokio::runtime::Handle as TokioHandle;
use tokio::sync::mpsc;
use tokio::task::AbortHandle;
use uuid::Uuid;

use crate::EMBEDDED_PYTHON_CLIENT;
use crate::client_mode::{
    ClientEvent, ClientSessionHandle, request_local_pairing, start_client_session,
};
use crate::crypto::{ConnectionKeyFile, StoredIdentity};
use crate::local_net::{
    DiscoveredServer, LocalDiscoveryHostHandle, PendingPairRequest, default_machine_name,
    scan_local_servers, start_local_discovery_host,
};
use crate::server::{PeerPermissions, ServerEvent, ServerHandle, start_mtls_server};
use crate::updater::{
    CURRENT_VERSION, RELEASES_PAGE_URL, ReleaseUpdateInfo, UpdateCheckOutcome, check_for_updates,
};
use crate::upnp::{UpnpLease, detect_lan_ip, map_upnp_port, unmap_upnp_port};
use crate::vault::{FileEntry, Vault};
use crate::win_drag::{
    default_config_dir, default_vault_dir, reveal_in_explorer, start_external_file_drag,
};

// Warm low-glare palette (Choice C)
const BG_CANVAS: Color32 = Color32::from_rgb(10, 11, 15);
const BG_CARD: Color32 = Color32::from_rgb(20, 22, 31);
const BG_PANEL: Color32 = Color32::from_rgb(18, 20, 28);
const BG_ROW: Color32 = Color32::from_rgb(25, 28, 39);
const BG_PILL: Color32 = Color32::from_rgb(27, 30, 42);
const STROKE_SUBTLE: Color32 = Color32::from_rgb(36, 40, 54);

const TEXT_PRIMARY: Color32 = Color32::from_rgb(230, 222, 200);
const TEXT_MUTED: Color32 = Color32::from_rgb(148, 143, 132);
const INK_DARK: Color32 = Color32::from_rgb(18, 12, 5);

const ACCENT_GREEN: Color32 = Color32::from_rgb(101, 196, 158);
const ACCENT_BLUE: Color32 = Color32::from_rgb(110, 158, 207);
const ACCENT_BLUE_BRIGHT: Color32 = Color32::from_rgb(133, 180, 226);
const ACCENT_AMBER: Color32 = Color32::from_rgb(232, 168, 90);
const ACCENT_COPPER: Color32 = Color32::from_rgb(217, 145, 72);
const ACCENT_GOLD: Color32 = Color32::from_rgb(240, 202, 125);
const ACCENT_RED: Color32 = Color32::from_rgb(198, 98, 86);
const ACCENT_UPDATE_CYAN: Color32 = Color32::from_rgb(84, 192, 235);
const ACCENT_CHECK_FAILED: Color32 = Color32::from_rgb(214, 108, 122);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub external_host: String,
    pub port: u16,
    pub enable_upnp: bool,
    pub vault_dir: PathBuf,
    #[serde(default = "default_max_out_gb")]
    pub max_out_gb: u64,
    #[serde(default = "default_machine_name")]
    pub machine_name: String,
    #[serde(default = "default_true")]
    pub local_allow_download: bool,
    #[serde(default = "default_true")]
    pub local_allow_upload: bool,
    #[serde(default = "default_true")]
    pub check_updates_automatically: bool,
    #[serde(default)]
    pub skipped_update_version: Option<String>,
}

fn default_max_out_gb() -> u64 {
    50
}

fn default_true() -> bool {
    true
}

impl Default for AppConfig {
    fn default() -> Self {
        let host = detect_lan_ip()
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "127.0.0.1".to_string());
        let vault_dir = if Self::is_portable_mode() {
            std::env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join("vault")
        } else {
            default_vault_dir()
        };
        Self {
            external_host: host,
            port: 9443,
            enable_upnp: false,
            vault_dir,
            max_out_gb: default_max_out_gb(),
            machine_name: default_machine_name(),
            local_allow_download: true,
            local_allow_upload: true,
            check_updates_automatically: true,
            skipped_update_version: None,
        }
    }
}

impl AppConfig {
    fn is_portable_mode() -> bool {
        if let Ok(cwd) = std::env::current_dir()
            && (cwd.join("portable.txt").exists() || cwd.join("cloudmaker_config.json").exists())
        {
            return true;
        }
        false
    }

    fn config_path() -> PathBuf {
        if Self::is_portable_mode() {
            return std::env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join("cloudmaker_config.json");
        }
        default_config_dir().join("cloudmaker_config.json")
    }

    pub fn load() -> Self {
        let path = Self::config_path();
        if let Ok(raw) = std::fs::read_to_string(&path)
            && let Ok(cfg) = serde_json::from_str::<Self>(&raw)
        {
            return cfg;
        }
        Self::default()
    }

    pub fn save(&self) {
        let path = Self::config_path();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(raw) = serde_json::to_string_pretty(self) {
            let _ = std::fs::write(path, raw);
        }
    }
}

#[derive(Debug, Clone)]
struct ActiveUpload {
    path: String,
    bytes_received: u64,
    total_bytes: Option<u64>,
}

#[derive(Debug, Clone)]
struct ConnectedWorker {
    peer: String,
    host: String,
    gpu: String,
    seen_at: Instant,
}

#[derive(Debug, Clone)]
struct LastSavedInfo {
    stored_path: String,
    version: u32,
    saved_at: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConsoleTab {
    LiveLogs,
    ConnectionLog,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActivityUpdateAlert {
    None,
    UpdateAvailable,
    CheckFailed,
}

struct CompletedUpdateCheck {
    is_manual: bool,
    result: Result<UpdateCheckOutcome, String>,
}

struct ApprovalPromptItem {
    req: PendingPairRequest,
    allow_download: bool,
    allow_upload: bool,
}

struct PendingOutgoingPair {
    target_label: String,
    verification_code: Option<String>,
    abort_handle: AbortHandle,
}

pub struct CloudmakerApp {
    rt: TokioHandle,
    config: AppConfig,
    identity_path: PathBuf,
    identity: StoredIdentity,
    vault: Arc<Vault>,

    server_handle: Option<ServerHandle>,
    upnp_lease: Option<UpnpLease>,
    events_tx: mpsc::UnboundedSender<ServerEvent>,
    events_rx: mpsc::UnboundedReceiver<ServerEvent>,

    // Local Discovery, Pairing & GUI-to-GUI Client Mode
    local_panel_open: bool,
    local_host_handle: Option<LocalDiscoveryHostHandle>,
    pair_req_tx: mpsc::UnboundedSender<PendingPairRequest>,
    pair_req_rx: mpsc::UnboundedReceiver<PendingPairRequest>,
    approval_queue: VecDeque<ApprovalPromptItem>,

    scan_results: Vec<DiscoveredServer>,
    scanning: bool,
    scan_tx: mpsc::UnboundedSender<Result<Vec<DiscoveredServer>, String>>,
    scan_rx: mpsc::UnboundedReceiver<Result<Vec<DiscoveredServer>, String>>,
    manual_peer_addr: String,

    outgoing_pair: Option<PendingOutgoingPair>,
    pair_done_tx: mpsc::UnboundedSender<Result<ClientSessionHandle, String>>,
    pair_done_rx: mpsc::UnboundedReceiver<Result<ClientSessionHandle, String>>,
    client_session: Option<ClientSessionHandle>,
    client_events_tx: mpsc::UnboundedSender<ClientEvent>,
    client_events_rx: mpsc::UnboundedReceiver<ClientEvent>,

    in_files: Vec<FileEntry>,
    out_files: Vec<FileEntry>,
    pull_counts: HashMap<String, u32>,
    sent_counts: HashMap<String, u32>,
    active_uploads: HashMap<Uuid, ActiveUpload>,
    last_worker: Option<ConnectedWorker>,
    last_saved: Option<LastSavedInfo>,

    activity_bars: [f32; 6],
    last_activity_bump: Instant,
    recent_log_timestamps: VecDeque<Instant>,

    live_log_text: String,
    last_log_line: String,
    audit_lines: Vec<String>,
    console_tab: ConsoleTab,
    logs_expanded: bool,
    settings_open: bool,
    auto_scroll: bool,
    status_banner: Option<(String, bool)>,
    last_refresh: Instant,

    // Software Update Checker state
    checking_updates: bool,
    update_dialog_open: bool,
    activity_update_alert: ActivityUpdateAlert,
    available_update: Option<ReleaseUpdateInfo>,
    last_update_status_msg: Option<(String, bool)>,
    update_tx: mpsc::UnboundedSender<CompletedUpdateCheck>,
    update_rx: mpsc::UnboundedReceiver<CompletedUpdateCheck>,
}

impl CloudmakerApp {
    pub fn new(cc: &eframe::CreationContext<'_>, rt: TokioHandle) -> Result<Self> {
        configure_theme(&cc.egui_ctx);

        let config = AppConfig::load();
        let vault = Arc::new(Vault::open(&config.vault_dir)?);
        vault.set_max_out_bytes(config.max_out_gb.saturating_mul(1024 * 1024 * 1024));
        let identity_path = config.vault_dir.join(".identity.json");
        let identity = StoredIdentity::load_or_generate(&identity_path, &config.external_host)?;

        let (events_tx, events_rx) = mpsc::unbounded_channel();
        let (pair_req_tx, pair_req_rx) = mpsc::unbounded_channel();
        let (scan_tx, scan_rx) = mpsc::unbounded_channel();
        let (pair_done_tx, pair_done_rx) = mpsc::unbounded_channel();
        let (client_events_tx, client_events_rx) = mpsc::unbounded_channel();
        let (update_tx, update_rx) = mpsc::unbounded_channel();

        let default_manual = format!(
            "{}:{}",
            detect_lan_ip()
                .map(|ip| ip.to_string())
                .unwrap_or_else(|| "192.168.1.10".to_string()),
            config.port
        );

        let auto_check_on_launch = config.check_updates_automatically;

        let mut app = Self {
            rt,
            config,
            identity_path,
            identity,
            vault,
            server_handle: None,
            upnp_lease: None,
            events_tx,
            events_rx,
            local_panel_open: false,
            local_host_handle: None,
            pair_req_tx,
            pair_req_rx,
            approval_queue: VecDeque::new(),
            scan_results: Vec::new(),
            scanning: false,
            scan_tx,
            scan_rx,
            manual_peer_addr: default_manual,
            outgoing_pair: None,
            pair_done_tx,
            pair_done_rx,
            client_session: None,
            client_events_tx,
            client_events_rx,
            in_files: Vec::new(),
            out_files: Vec::new(),
            pull_counts: HashMap::new(),
            sent_counts: HashMap::new(),
            active_uploads: HashMap::new(),
            last_worker: None,
            last_saved: None,
            activity_bars: [0.18, 0.18, 0.18, 0.18, 0.18, 0.18],
            last_activity_bump: Instant::now(),
            recent_log_timestamps: VecDeque::new(),
            live_log_text: String::new(),
            last_log_line: String::new(),
            audit_lines: Vec::new(),
            console_tab: ConsoleTab::LiveLogs,
            logs_expanded: false,
            settings_open: false,
            auto_scroll: true,
            status_banner: None,
            last_refresh: Instant::now() - Duration::from_secs(10),
            checking_updates: false,
            update_dialog_open: false,
            activity_update_alert: ActivityUpdateAlert::None,
            available_update: None,
            last_update_status_msg: None,
            update_tx,
            update_rx,
        };
        app.push_audit(format!(
            "Vault ready at {} (key: {})",
            app.config.vault_dir.display(),
            app.identity.key_id
        ));
        app.refresh_file_lists();
        let _ = app.write_staging_bundle();

        if auto_check_on_launch {
            app.trigger_update_check(&cc.egui_ctx, false);
        }

        Ok(app)
    }

    fn trigger_update_check(&mut self, ctx: &egui::Context, is_manual: bool) {
        if is_manual {
            self.update_dialog_open = true;
            self.last_update_status_msg = None;
        }
        if self.checking_updates {
            return;
        }
        self.checking_updates = true;
        let tx = self.update_tx.clone();
        let egui_ctx = ctx.clone();

        self.rt.spawn(async move {
            let result = check_for_updates().await.map_err(|e| format!("{e:#}"));
            let _ = tx.send(CompletedUpdateCheck { is_manual, result });
            egui_ctx.request_repaint();
        });
    }

    fn record_activity(&mut self, intensity: f32) {
        self.activity_bars.rotate_left(1);
        self.activity_bars[5] = intensity.clamp(0.25, 1.0);
        self.last_activity_bump = Instant::now();
    }

    fn decay_activity(&mut self) {
        if self.last_activity_bump.elapsed() >= Duration::from_millis(900) {
            let baseline = if self.server_handle.is_some() || self.client_session.is_some() {
                0.24
            } else {
                0.15
            };
            for bar in &mut self.activity_bars {
                *bar = (*bar * 0.82).max(baseline);
            }
            self.last_activity_bump = Instant::now();
        }
        let cutoff = Instant::now() - Duration::from_secs(60);
        while self
            .recent_log_timestamps
            .front()
            .is_some_and(|&t| t < cutoff)
        {
            self.recent_log_timestamps.pop_front();
        }
    }

    fn push_audit(&mut self, msg: impl Into<String>) {
        let ts = Local::now().format("%H:%M:%S");
        let formatted = format!("[{ts}] {}", msg.into());
        if self.last_log_line.is_empty() {
            self.last_log_line = formatted.clone();
        }
        self.audit_lines.push(formatted);
        if self.audit_lines.len() > 500 {
            let excess = self.audit_lines.len() - 500;
            self.audit_lines.drain(0..excess);
        }
    }

    fn set_banner(&mut self, msg: impl Into<String>, is_error: bool) {
        let text = msg.into();
        self.push_audit(text.clone());
        self.status_banner = Some((text, is_error));
    }

    fn refresh_file_lists(&mut self) {
        if let Ok(list) = self.vault.list_in() {
            self.in_files = list;
        }
        if let Ok(list) = self.vault.list_out() {
            self.out_files = list;
        }
        self.last_refresh = Instant::now();
    }

    fn effective_machine_name(&self) -> String {
        let trimmed = self.config.machine_name.trim();
        if trimmed.is_empty() {
            default_machine_name()
        } else {
            trimmed.to_string()
        }
    }

    fn export_bundle_to_dir(&mut self, target_dir: &Path) -> Result<(PathBuf, PathBuf)> {
        if self
            .identity
            .ensure_network_coverage(&self.config.external_host)?
        {
            self.identity.save(&self.identity_path)?;
            if let Some(handle) = &self.server_handle {
                handle.refresh_server_certificate(&self.identity)?;
            }
            self.push_audit(format!(
                "Updated server certificate SANs for host '{}' (key {} preserved)",
                self.config.external_host.trim(),
                &self.identity.key_id[..8]
            ));
        }

        std::fs::create_dir_all(target_dir)?;
        let key_obj = self
            .identity
            .to_connection_key_file(&self.config.external_host, self.config.port);
        let key_json = serde_json::to_string_pretty(&key_obj)?;

        let key_path = target_dir.join("cloudmaker.key");
        let py_path = target_dir.join("cloumalib.py");
        std::fs::write(&key_path, key_json)
            .with_context(|| format!("failed writing {}", key_path.display()))?;
        std::fs::write(&py_path, EMBEDDED_PYTHON_CLIENT)
            .with_context(|| format!("failed writing {}", py_path.display()))?;

        Ok((key_path, py_path))
    }

    fn write_staging_bundle(&mut self) -> Result<(PathBuf, PathBuf)> {
        let bundle_dir = self.config.vault_dir.join(".bundle");
        self.export_bundle_to_dir(&bundle_dir)
    }

    fn start_server(&mut self, ctx: &egui::Context) {
        if self.server_handle.is_some() {
            return;
        }
        self.config.save();

        match self
            .identity
            .ensure_network_coverage(&self.config.external_host)
        {
            Ok(true) => {
                let _ = self.identity.save(&self.identity_path);
            }
            Ok(false) => {}
            Err(err) => {
                self.set_banner(format!("Certificate error: {err}"), true);
                return;
            }
        }

        if self.config.enable_upnp {
            match map_upnp_port(self.config.port) {
                Ok(lease) => {
                    self.config.external_host = lease.external_ip.to_string();
                    self.config.save();
                    if self
                        .identity
                        .ensure_network_coverage(&self.config.external_host)
                        .unwrap_or(false)
                    {
                        let _ = self.identity.save(&self.identity_path);
                    }
                    self.push_audit(format!(
                        "UPnP mapped WAN {}:{} -> {}",
                        lease.external_ip, lease.external_port, lease.local_addr
                    ));
                    self.upnp_lease = Some(lease);
                }
                Err(err) => {
                    self.set_banner(
                        format!("UPnP unavailable (continuing without UPnP): {err}"),
                        true,
                    );
                }
            }
        }

        let bind_addr = std::net::SocketAddr::from(([0, 0, 0, 0], self.config.port));
        let egui_ctx = ctx.clone();
        let repaint_cb: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            egui_ctx.request_repaint();
        });

        let vault = self.vault.clone();
        let events_tx = self.events_tx.clone();
        let identity_clone = self.identity.clone();

        let res = self.rt.block_on(async move {
            start_mtls_server(
                bind_addr,
                &identity_clone,
                vault,
                events_tx,
                Some(repaint_cb),
            )
            .await
        });

        match res {
            Ok(handle) => {
                let addr = handle.local_addr;
                self.server_handle = Some(handle);
                self.settings_open = false;
                self.record_activity(0.55);
                let _ = self.write_staging_bundle();
                self.set_banner(
                    format!(
                        "Server running on {addr} (external {}:{} · key {})",
                        self.config.external_host,
                        self.config.port,
                        &self.identity.key_id[..8]
                    ),
                    false,
                );
            }
            Err(err) => {
                self.set_banner(format!("Failed to start server: {err}"), true);
            }
        }
    }

    fn stop_server(&mut self) {
        self.stop_local_hosting();
        if let Some(handle) = self.server_handle.take() {
            handle.stop();
            self.push_audit("Stopped server");
        }
        if let Some(lease) = self.upnp_lease.take() {
            unmap_upnp_port(lease.external_port);
            self.push_audit(format!("Removed UPnP port mapping :{}", lease.external_port));
        }
        self.status_banner = Some(("Server stopped.".to_string(), false));
    }

    fn start_local_hosting(&mut self, ctx: &egui::Context) {
        if self.server_handle.is_none() {
            self.start_server(ctx);
        }
        if self.server_handle.is_none() || self.local_host_handle.is_some() {
            return;
        }
        self.config.save();

        let machine_name = self.effective_machine_name();
        let banner_name = machine_name.clone();
        let main_port = self.config.port;
        let perms = PeerPermissions {
            allow_download: self.config.local_allow_download,
            allow_upload: self.config.local_allow_upload,
        };
        let id_clone = self.identity.clone();
        let approval_tx = self.pair_req_tx.clone();
        let egui_ctx = ctx.clone();
        let repaint_cb: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            egui_ctx.request_repaint();
        });

        let res = self.rt.block_on(async move {
            start_local_discovery_host(
                machine_name,
                main_port,
                perms,
                &id_clone,
                approval_tx,
                Some(repaint_cb),
            )
            .await
        });

        match res {
            Ok(h) => {
                let pport = h.pairing_port;
                self.local_host_handle = Some(h);
                self.set_banner(
                    format!(
                        "Hosting on local network as '{}' (port :{}, pairing :{}).",
                        banner_name, self.config.port, pport
                    ),
                    false,
                );
            }
            Err(err) => {
                self.set_banner(format!("Failed starting local discovery: {err}"), true);
            }
        }
    }

    fn stop_local_hosting(&mut self) {
        if let Some(h) = self.local_host_handle.take() {
            h.stop();
            self.approval_queue.clear();
            self.push_audit("Stopped local network discovery & pairing");
        }
    }

    fn trigger_lan_scan(&mut self, ctx: &egui::Context) {
        if self.scanning {
            return;
        }
        self.scanning = true;
        self.scan_results.clear();
        let tx = self.scan_tx.clone();
        let egui_ctx = ctx.clone();
        let own_key_id = self.identity.key_id.clone();
        let own_hosting = self.local_host_handle.is_some();
        let own_port = self.config.port;

        self.rt.spawn(async move {
            let res = scan_local_servers(Duration::from_millis(750))
                .await
                .map(|list| {
                    list.into_iter()
                        .filter(|s| !(own_hosting && s.server_id == own_key_id && s.port == own_port))
                        .collect()
                })
                .map_err(|e| e.to_string());
            let _ = tx.send(res);
            egui_ctx.request_repaint();
        });
    }

    fn begin_pair_and_connect(
        &mut self,
        ctx: &egui::Context,
        host: String,
        pairing_port: u16,
        known_server_ca_pem: Option<String>,
        known_remote_name: Option<String>,
    ) {
        if let Some(old) = self.outgoing_pair.take() {
            old.abort_handle.abort();
        }
        if let Some(existing) = self.client_session.take() {
            existing.disconnect();
        }

        let label = known_remote_name
            .clone()
            .unwrap_or_else(|| format!("{host}:{pairing_port}"));
        let my_name = self.effective_machine_name();
        let events_tx = self.client_events_tx.clone();
        let done_tx = self.pair_done_tx.clone();
        let vault = self.vault.clone();
        let egui_ctx = ctx.clone();
        let repaint_cb: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            egui_ctx.request_repaint();
        });
        let egui_done = ctx.clone();

        let join = self.rt.spawn(async move {
            let pair_res = request_local_pairing(
                &host,
                pairing_port,
                &my_name,
                known_server_ca_pem,
                known_remote_name,
                events_tx.clone(),
                Some(repaint_cb.clone()),
            )
            .await;

            let session_res = match pair_res {
                Ok(approved) => {
                    start_client_session(
                        approved.key_file,
                        approved.remote_name,
                        my_name,
                        approved.permissions,
                        vault,
                        events_tx,
                        Some(repaint_cb),
                    )
                    .await
                    .map_err(|e| e.to_string())
                }
                Err(err) => Err(err.to_string()),
            };
            let _ = done_tx.send(session_res);
            egui_done.request_repaint();
        });

        self.outgoing_pair = Some(PendingOutgoingPair {
            target_label: label,
            verification_code: None,
            abort_handle: join.abort_handle(),
        });
    }

    fn connect_with_key_file(&mut self, ctx: &egui::Context, key_path: &Path) {
        let raw = match std::fs::read_to_string(key_path) {
            Ok(s) => s,
            Err(e) => {
                self.set_banner(format!("Could not read key file: {e}"), true);
                return;
            }
        };
        let key_file: ConnectionKeyFile = match serde_json::from_str(&raw) {
            Ok(k) => k,
            Err(e) => {
                self.set_banner(format!("Invalid cloudmaker.key format: {e}"), true);
                return;
            }
        };

        if let Some(existing) = self.client_session.take() {
            existing.disconnect();
        }

        let remote_label = format!("{}:{}", key_file.host, key_file.port);
        let my_name = self.effective_machine_name();
        let vault = self.vault.clone();
        let events_tx = self.client_events_tx.clone();
        let done_tx = self.pair_done_tx.clone();
        let egui_ctx = ctx.clone();
        let repaint_cb: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            egui_ctx.request_repaint();
        });
        let egui_done = ctx.clone();

        self.rt.spawn(async move {
            let res = start_client_session(
                key_file,
                remote_label,
                my_name,
                PeerPermissions::default(),
                vault,
                events_tx,
                Some(repaint_cb),
            )
            .await
            .map_err(|e| e.to_string());
            let _ = done_tx.send(res);
            egui_done.request_repaint();
        });
    }

    fn rotate_key(&mut self) {
        match StoredIdentity::generate(&self.config.external_host) {
            Ok(fresh) => {
                if let Err(err) = fresh.save(&self.identity_path) {
                    self.set_banner(format!("Failed saving rotated key: {err}"), true);
                    return;
                }
                if let Some(handle) = &self.server_handle
                    && let Err(err) = handle.update_identity(&fresh)
                {
                    self.set_banner(format!("Failed updating live TLS key: {err}"), true);
                    return;
                }
                self.identity = fresh;
                let _ = self.write_staging_bundle();
                self.set_banner(
                    format!(
                        "Rotated key (new ID: {}). Previous keys and local sessions are revoked.",
                        &self.identity.key_id[..8]
                    ),
                    false,
                );
            }
            Err(err) => {
                self.set_banner(format!("Key rotation failed: {err}"), true);
            }
        }
    }

    fn change_vault_dir(&mut self, new_dir: PathBuf) {
        if self.server_handle.is_some() {
            self.stop_server();
        }
        if let Some(sess) = self.client_session.take() {
            sess.disconnect();
        }
        match Vault::open(&new_dir) {
            Ok(new_vault) => {
                new_vault.set_max_out_bytes(
                    self.config.max_out_gb.saturating_mul(1024 * 1024 * 1024),
                );
                self.config.vault_dir = new_dir.clone();
                self.config.save();
                self.vault = Arc::new(new_vault);
                self.identity_path = new_dir.join(".identity.json");
                if let Ok(id) = StoredIdentity::load_or_generate(
                    &self.identity_path,
                    &self.config.external_host,
                ) {
                    self.identity = id;
                }
                self.pull_counts.clear();
                self.sent_counts.clear();
                self.refresh_file_lists();
                let _ = self.write_staging_bundle();
                self.set_banner(format!("Vault changed to {}", new_dir.display()), false);
            }
            Err(err) => {
                self.set_banner(format!("Failed opening vault directory: {err}"), true);
            }
        }
    }

    fn drain_events(&mut self) {
        let mut should_refresh = false;

        // 1. Server events
        while let Ok(ev) = self.events_rx.try_recv() {
            match ev {
                ServerEvent::Audit(msg) => self.push_audit(msg),
                ServerEvent::ClientHeartbeat { peer, host, gpu } => {
                    self.record_activity(0.5);
                    self.push_audit(format!("Connected: {host} ({gpu}) [{peer}]"));
                    self.last_worker = Some(ConnectedWorker {
                        peer: peer.to_string(),
                        host,
                        gpu,
                        seen_at: Instant::now(),
                    });
                }
                ServerEvent::FilePulled { peer, path } => {
                    self.record_activity(0.75);
                    *self.pull_counts.entry(path.clone()).or_insert(0) += 1;
                    self.push_audit(format!("Downloaded in/{path} ({peer})"));
                }
                ServerEvent::UploadStarted {
                    transfer_id,
                    path,
                    total_bytes,
                } => {
                    self.record_activity(0.8);
                    self.active_uploads.insert(
                        transfer_id,
                        ActiveUpload {
                            path,
                            bytes_received: 0,
                            total_bytes,
                        },
                    );
                }
                ServerEvent::UploadProgress {
                    transfer_id,
                    bytes_received,
                } => {
                    self.record_activity(0.95);
                    if let Some(up) = self.active_uploads.get_mut(&transfer_id) {
                        up.bytes_received = bytes_received;
                    }
                }
                ServerEvent::UploadFinished {
                    transfer_id,
                    receipt,
                } => {
                    self.active_uploads.remove(&transfer_id);
                    if let Ok(r) = receipt {
                        self.record_activity(1.0);
                        self.last_saved = Some(LastSavedInfo {
                            stored_path: r.stored_path.clone(),
                            version: r.version,
                            saved_at: Instant::now(),
                        });
                        self.status_banner = Some((
                            format!(
                                "Saved out/{} (v{}, {})",
                                r.stored_path,
                                r.version,
                                format_bytes(r.size)
                            ),
                            false,
                        ));
                        should_refresh = true;
                    }
                }
                ServerEvent::LogChunk {
                    stream,
                    stored_path: _,
                    text,
                } => {
                    self.record_activity(0.65);
                    let ts = Local::now().format("%H:%M:%S");
                    for line in text.lines() {
                        let formatted = format!("[{ts} {stream}] {line}");
                        self.last_log_line = formatted.clone();
                        self.live_log_text.push_str(&formatted);
                        self.live_log_text.push('\n');
                        self.recent_log_timestamps.push_back(Instant::now());
                    }
                    if self.live_log_text.len() > 256 * 1024 {
                        let drain_to = self.live_log_text.len() - 192 * 1024;
                        if let Some(nl) = self.live_log_text[drain_to..].find('\n') {
                            self.live_log_text.drain(0..drain_to + nl + 1);
                        }
                    }
                    should_refresh = true;
                }
            }
        }

        // 2. Incoming local pairing approval requests (prune cancelled/expired & cap queue)
        self.approval_queue
            .retain(|item| !item.req.responder.is_closed());
        while let Ok(req) = self.pair_req_rx.try_recv() {
            if req.responder.is_closed() {
                continue;
            }
            let allow_download = req.suggested_permissions.allow_download;
            let allow_upload = req.suggested_permissions.allow_upload;
            let peer_ip = req.peer_addr.ip();
            self.approval_queue
                .retain(|existing| existing.req.peer_addr.ip() != peer_ip);
            if self.approval_queue.len() >= 8 {
                let _ = req.responder.send(None);
                continue;
            }
            self.push_audit(format!(
                "Local connection request from '{}' ({}) · code {}",
                req.requester_name, req.peer_addr, req.verification_code
            ));
            self.approval_queue.push_back(ApprovalPromptItem {
                req,
                allow_download,
                allow_upload,
            });
        }

        // 3. LAN scan completion
        while let Ok(scan_res) = self.scan_rx.try_recv() {
            self.scanning = false;
            match scan_res {
                Ok(list) => {
                    self.scan_results = list;
                }
                Err(err) => self.set_banner(format!("Network scan error: {err}"), true),
            }
        }

        // 4. Outgoing pairing / client connection completion
        while let Ok(done_res) = self.pair_done_rx.try_recv() {
            self.outgoing_pair = None;
            match done_res {
                Ok(handle) => {
                    let msg = format!(
                        "Connected to '{}' ({}) — IN/ and OUT/ folders are now linked.",
                        handle.remote_name, handle.endpoint
                    );
                    self.local_panel_open = false;
                    self.client_session = Some(handle);
                    self.record_activity(0.8);
                    self.set_banner(msg, false);
                }
                Err(err) => {
                    self.set_banner(format!("Local connection failed: {err}"), true);
                }
            }
        }

        // 5. Active GUI Client crosswire events
        while let Ok(cev) = self.client_events_rx.try_recv() {
            match cev {
                ClientEvent::Status(msg) => self.set_banner(msg, false),
                ClientEvent::PairingCodeReady {
                    remote_name,
                    verification_code,
                } => {
                    if let Some(p) = &mut self.outgoing_pair {
                        p.target_label = remote_name;
                        p.verification_code = Some(verification_code);
                    }
                }
                ClientEvent::Connected {
                    remote_name,
                    endpoint,
                    permissions: _,
                } => {
                    self.push_audit(format!("Client session active with {remote_name} ({endpoint})"));
                }
                ClientEvent::FileSent {
                    local_path,
                    receipt,
                } => {
                    self.record_activity(0.95);
                    *self.sent_counts.entry(local_path.clone()).or_insert(0) += 1;
                    self.set_banner(
                        format!(
                            "Sent in/{local_path} -> remote out/{} (v{})",
                            receipt.stored_path, receipt.version
                        ),
                        false,
                    );
                }
                ClientEvent::FileReceived { receipt } => {
                    self.record_activity(1.0);
                    self.last_saved = Some(LastSavedInfo {
                        stored_path: receipt.stored_path.clone(),
                        version: receipt.version,
                        saved_at: Instant::now(),
                    });
                    self.set_banner(
                        format!(
                            "Downloaded into out/{} (v{}, {})",
                            receipt.stored_path,
                            receipt.version,
                            format_bytes(receipt.size)
                        ),
                        false,
                    );
                    should_refresh = true;
                }
                ClientEvent::Error(err) => {
                    self.set_banner(err, true);
                }
                ClientEvent::Disconnected(msg) => {
                    self.client_session = None;
                    self.set_banner(msg, false);
                }
            }
        }

        // 6. Completed GitHub release update checks
        while let Ok(done) = self.update_rx.try_recv() {
            self.checking_updates = false;
            match done.result {
                Ok(UpdateCheckOutcome::UpdateAvailable(info)) => {
                    let is_skipped = !done.is_manual
                        && self
                            .config
                            .skipped_update_version
                            .as_deref()
                            .is_some_and(|s| s == info.version);
                    self.available_update = Some(info.clone());
                    self.activity_update_alert = ActivityUpdateAlert::UpdateAvailable;
                    self.last_update_status_msg = None;
                    self.push_audit(format!("Update available on GitHub: v{}", info.version));
                    if !is_skipped {
                        self.update_dialog_open = true;
                    }
                }
                Ok(UpdateCheckOutcome::UpToDate {
                    current_version,
                    note,
                }) => {
                    self.available_update = None;
                    if self.activity_update_alert == ActivityUpdateAlert::CheckFailed {
                        self.activity_update_alert = ActivityUpdateAlert::None;
                    }
                    let msg = match note {
                        Some(n) => format!("Cloudmaker v{current_version} is up to date ({n})"),
                        None => format!("Cloudmaker v{current_version} is up to date."),
                    };
                    self.last_update_status_msg = Some((msg, false));
                }
                Err(err) => {
                    self.activity_update_alert = ActivityUpdateAlert::CheckFailed;
                    self.push_audit(format!("Update check failed: {err}"));
                    if done.is_manual {
                        self.last_update_status_msg =
                            Some((format!("Could not check for updates: {err}"), true));
                        self.update_dialog_open = true;
                    }
                }
            }
        }

        self.decay_activity();
        if should_refresh || self.last_refresh.elapsed() >= Duration::from_secs(3) {
            self.refresh_file_lists();
        }
    }

    fn handle_os_file_drops(&mut self, ctx: &egui::Context) {
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        if dropped.is_empty() {
            return;
        }
        let mut total_staged = 0usize;
        for file in dropped {
            if let Some(path) = file.path {
                match self.vault.stage_local_path_to_in(&path) {
                    Ok(copied) => total_staged += copied.len(),
                    Err(err) => {
                        self.set_banner(
                            format!("Failed adding '{}': {err}", path.display()),
                            true,
                        );
                    }
                }
            }
        }
        if total_staged > 0 {
            self.refresh_file_lists();
            if let Some(sess) = &self.client_session {
                sess.sync_now();
                self.set_banner(
                    format!(
                        "Added {total_staged} file(s) to IN/ — sending to {}...",
                        sess.remote_name
                    ),
                    false,
                );
            } else {
                self.set_banner(format!("Added {total_staged} file(s) to IN/."), false);
            }
        }
    }
}

impl Drop for CloudmakerApp {
    fn drop(&mut self) {
        if let Some(sess) = self.client_session.take() {
            sess.disconnect();
        }
        self.stop_server();
    }
}

impl eframe::App for CloudmakerApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events();
        self.handle_os_file_drops(ctx);

        if self.server_handle.is_some()
            || self.client_session.is_some()
            || self.outgoing_pair.is_some()
            || !self.active_uploads.is_empty()
        {
            ctx.request_repaint_after(Duration::from_secs(1));
        }

        let hovering_external_files = ctx.input(|i| !i.raw.hovered_files.is_empty());

        // =====================================================================
        // Top Hero Status Strip + Approval Prompts + Action Pills + Drawers
        // =====================================================================
        egui::TopBottomPanel::top("top_overview")
            .frame(
                egui::Frame::new()
                    .fill(BG_CANVAS)
                    .inner_margin(egui::Margin {
                        left: 16,
                        right: 16,
                        top: 14,
                        bottom: 8,
                    }),
            )
            .show(ctx, |ui| {
                // 4 Hero Status Cards
                ui.columns(4, |cols| {
                    // Card 1: Server
                    let is_running = self.server_handle.is_some();
                    let is_local_hosting = self.local_host_handle.is_some();
                    let server_card = hero_card_frame().show(&mut cols[0], |ui| {
                        ui.label(
                            RichText::new("SERVER")
                                .size(11.0)
                                .strong()
                                .color(TEXT_MUTED),
                        );
                        ui.add_space(3.0);
                        if is_running && is_local_hosting {
                            ui.label(
                                RichText::new(format!("● Local Host :{}", self.config.port))
                                    .size(14.5)
                                    .strong()
                                    .color(ACCENT_GREEN),
                            );
                        } else if is_running {
                            ui.label(
                                RichText::new(format!("● Running :{}", self.config.port))
                                    .size(15.0)
                                    .strong()
                                    .color(ACCENT_GREEN),
                            );
                        } else {
                            ui.label(
                                RichText::new("○ Stopped")
                                    .size(15.0)
                                    .strong()
                                    .color(TEXT_MUTED),
                            );
                        }
                    });
                    let toggle_resp = server_card.response.interact(Sense::click());
                    if toggle_resp.clicked() {
                        if is_running {
                            self.stop_server();
                        } else {
                            self.start_server(ctx);
                        }
                    }
                    toggle_resp.on_hover_text(if is_running {
                        "Click to stop server"
                    } else {
                        "Click to start server"
                    });

                    // Card 2: Connected Machine (Client Peer OR Server Worker)
                    let worker_card = hero_card_frame().show(&mut cols[1], |ui| {
                        ui.label(
                            RichText::new("CONNECTED MACHINE")
                                .size(11.0)
                                .strong()
                                .color(TEXT_MUTED),
                        );
                        ui.add_space(3.0);
                        if let Some(sess) = &self.client_session {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!("⇄ {}", sess.remote_name))
                                        .size(14.5)
                                        .strong()
                                        .color(ACCENT_AMBER),
                                )
                                .truncate(),
                            );
                        } else if let Some(w) = &self.last_worker {
                            let short_gpu = w.gpu.strip_prefix("NVIDIA ").unwrap_or(&w.gpu);
                            let label = if short_gpu == "Cloudmaker Desktop" {
                                format!("{} (Local)", w.host)
                            } else {
                                format!("{short_gpu} ({})", w.host)
                            };
                            ui.add(
                                egui::Label::new(
                                    RichText::new(label)
                                        .size(14.5)
                                        .strong()
                                        .color(ACCENT_AMBER),
                                )
                                .truncate(),
                            );
                        } else {
                            ui.label(
                                RichText::new("None")
                                    .size(15.0)
                                    .strong()
                                    .color(TEXT_MUTED),
                            );
                        }
                    });
                    if let Some(sess) = &self.client_session {
                        worker_card.response.on_hover_text(format!(
                            "Connected as client to {} ({})",
                            sess.remote_name, sess.endpoint
                        ));
                    } else if let Some(w) = &self.last_worker {
                        worker_card.response.on_hover_text(format!(
                            "Host: {}\nDevice: {}\nPeer: {}\nLast seen: {}",
                            w.host,
                            w.gpu,
                            w.peer,
                            format_elapsed(w.seen_at.elapsed())
                        ));
                    }

                    // Card 3: Last Saved File
                    let saved_card = hero_card_frame().show(&mut cols[2], |ui| {
                        ui.label(
                            RichText::new("LAST SAVED")
                                .size(11.0)
                                .strong()
                                .color(TEXT_MUTED),
                        );
                        ui.add_space(3.0);
                        if let Some(s) = &self.last_saved {
                            let label = if s.version > 1 {
                                format!(
                                    "{} · v{}",
                                    format_elapsed(s.saved_at.elapsed()),
                                    s.version
                                )
                            } else {
                                format_elapsed(s.saved_at.elapsed())
                            };
                            ui.add(
                                egui::Label::new(
                                    RichText::new(label)
                                        .size(15.0)
                                        .strong()
                                        .color(ACCENT_GOLD),
                                )
                                .truncate(),
                            );
                        } else if let Some(latest) =
                            self.out_files.iter().max_by_key(|e| e.mtime_ms)
                        {
                            let file_name = Path::new(&latest.path)
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or(&latest.path);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(file_name)
                                        .size(14.5)
                                        .strong()
                                        .color(ACCENT_GOLD),
                                )
                                .truncate(),
                            );
                        } else {
                            ui.label(
                                RichText::new("None yet")
                                    .size(15.0)
                                    .strong()
                                    .color(TEXT_MUTED),
                            );
                        }
                    });
                    if let Some(s) = &self.last_saved {
                        saved_card
                            .response
                            .on_hover_text(format!("Latest saved file: out/{}", s.stored_path));
                    }

                    // Card 4: Activity + TLS 1.3 Bars (also reflects Update Available / Update Check Failed color)
                    let activity_stroke = match self.activity_update_alert {
                        ActivityUpdateAlert::None => Stroke::new(1.0, STROKE_SUBTLE),
                        ActivityUpdateAlert::UpdateAvailable => {
                            Stroke::new(1.5, ACCENT_UPDATE_CYAN)
                        }
                        ActivityUpdateAlert::CheckFailed => Stroke::new(1.5, ACCENT_CHECK_FAILED),
                    };
                    let (act_title, act_title_color, right_tag, right_color) =
                        match self.activity_update_alert {
                            ActivityUpdateAlert::None => {
                                ("ACTIVITY", TEXT_MUTED, "TLS 1.3".to_string(), TEXT_MUTED)
                            }
                            ActivityUpdateAlert::UpdateAvailable => {
                                let tag = self
                                    .available_update
                                    .as_ref()
                                    .map(|u| format!("v{} ↑", u.version))
                                    .unwrap_or_else(|| "UPDATE".to_string());
                                ("ACTIVITY", ACCENT_UPDATE_CYAN, tag, ACCENT_UPDATE_CYAN)
                            }
                            ActivityUpdateAlert::CheckFailed => (
                                "ACTIVITY",
                                ACCENT_CHECK_FAILED,
                                "CHECK ERR".to_string(),
                                ACCENT_CHECK_FAILED,
                            ),
                        };

                    let activity_card = hero_card_frame()
                        .stroke(activity_stroke)
                        .show(&mut cols[3], |ui| {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(act_title)
                                        .size(11.0)
                                        .strong()
                                        .color(act_title_color),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        ui.label(
                                            RichText::new(right_tag)
                                                .size(11.0)
                                                .strong()
                                                .color(right_color),
                                        );
                                    },
                                );
                            });
                            ui.add_space(4.0);
                            draw_activity_bars(
                                ui,
                                &self.activity_bars,
                                self.server_handle.is_some() || self.client_session.is_some(),
                                !self.active_uploads.is_empty(),
                                self.activity_update_alert,
                            );
                        });
                    let act_click = activity_card.response.interact(Sense::click());
                    let prev_alert = self.activity_update_alert;
                    if act_click.clicked() {
                        self.activity_update_alert = ActivityUpdateAlert::None;
                        if self.available_update.is_some() {
                            self.update_dialog_open = true;
                        }
                    }
                    match prev_alert {
                        ActivityUpdateAlert::UpdateAvailable => {
                            act_click.on_hover_text(
                                "A new Cloudmaker update is available — click to view upgrade details",
                            );
                        }
                        ActivityUpdateAlert::CheckFailed => {
                            act_click.on_hover_text(
                                "Automatic update check failed — click to clear alert",
                            );
                        }
                        ActivityUpdateAlert::None if self.available_update.is_some() => {
                            act_click.on_hover_text("Update available — click to open upgrade dialog");
                        }
                        ActivityUpdateAlert::None => {}
                    }
                });

                // -------------------------------------------------------------
                // Incoming Connection Permission Prompt (Person One Approval)
                // -------------------------------------------------------------
                let mut approval_decision: Option<bool> = None;
                if let Some(item) = self.approval_queue.front_mut() {
                    ui.add_space(8.0);
                    egui::Frame::new()
                        .fill(Color32::from_rgb(28, 25, 19))
                        .corner_radius(CornerRadius::same(11))
                        .stroke(Stroke::new(1.5, ACCENT_AMBER))
                        .inner_margin(egui::Margin::symmetric(14, 10))
                        .show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new(format!(
                                        "Allow connection from \"{}\" ({})?",
                                        item.req.requester_name,
                                        item.req.peer_addr.ip()
                                    ))
                                    .size(13.5)
                                    .strong()
                                    .color(ACCENT_GOLD),
                                );
                                ui.label(
                                    RichText::new(format!(
                                        "Verification code: {}",
                                        item.req.verification_code
                                    ))
                                    .monospace()
                                    .size(12.5)
                                    .color(TEXT_PRIMARY),
                                );
                            });
                            ui.add_space(6.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.checkbox(
                                    &mut item.allow_download,
                                    "Allow Downloads (read my IN/ folder)",
                                );
                                ui.add_space(10.0);
                                ui.checkbox(
                                    &mut item.allow_upload,
                                    "Allow Uploads (save to my OUT/ folder)",
                                );
                                ui.add_space(14.0);
                                if ui
                                    .add(pill_button("✓ Allow", ACCENT_GREEN, INK_DARK))
                                    .clicked()
                                {
                                    approval_decision = Some(true);
                                }
                                if ui
                                    .add(pill_button("✕ Deny", ACCENT_RED, Color32::WHITE))
                                    .clicked()
                                {
                                    approval_decision = Some(false);
                                }
                            });
                        });
                }
                if let Some(approved) = approval_decision
                    && let Some(item) = self.approval_queue.pop_front()
                {
                    if item.req.responder.is_closed() {
                        self.set_banner(
                            format!(
                                "Connection request from '{}' expired or was cancelled.",
                                item.req.requester_name
                            ),
                            true,
                        );
                    } else if approved {
                        let perms = PeerPermissions {
                            allow_download: item.allow_download,
                            allow_upload: item.allow_upload,
                        };
                        if let Some(srv) = &self.server_handle {
                            match srv.approve_local_peer(
                                item.req.requester_name.clone(),
                                item.req.client_ca_cert_pem,
                                &item.req.client_leaf_cert_pem,
                                perms,
                            ) {
                                Ok(()) => {
                                    let _ = item.req.responder.send(Some(perms));
                                    self.set_banner(
                                        format!(
                                            "Allowed connection from '{}'.",
                                            item.req.requester_name
                                        ),
                                        false,
                                    );
                                }
                                Err(err) => {
                                    let _ = item.req.responder.send(None);
                                    self.set_banner(
                                        format!("Failed approving peer certificate: {err}"),
                                        true,
                                    );
                                }
                            }
                        } else {
                            let _ = item.req.responder.send(None);
                        }
                    } else {
                        let _ = item.req.responder.send(None);
                        self.set_banner(
                            format!(
                                "Declined connection request from '{}'.",
                                item.req.requester_name
                            ),
                            false,
                        );
                    }
                }

                // -------------------------------------------------------------
                // Active Client Crosswire Bar (when connected to another machine)
                // -------------------------------------------------------------
                let mut client_action: Option<&'static str> = None;
                if let Some(sess) = &self.client_session {
                    ui.add_space(8.0);
                    egui::Frame::new()
                        .fill(Color32::from_rgb(18, 28, 36))
                        .corner_radius(CornerRadius::same(10))
                        .stroke(Stroke::new(1.0, ACCENT_BLUE))
                        .inner_margin(egui::Margin::symmetric(12, 8))
                        .show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                let mode_desc = match (
                                    sess.permissions.allow_download,
                                    sess.permissions.allow_upload,
                                ) {
                                    (true, true) => "Downloads + Uploads enabled",
                                    (true, false) => "Downloads only",
                                    (false, true) => "Uploads only",
                                    (false, false) => "No transfer permissions",
                                };
                                ui.label(
                                    RichText::new(format!(
                                        "⇄ Connected to {} ({}) · {}",
                                        sess.remote_name, sess.endpoint, mode_desc
                                    ))
                                    .strong()
                                    .color(ACCENT_BLUE_BRIGHT),
                                );

                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui
                                            .add(pill_button(
                                                "■ Disconnect",
                                                ACCENT_RED,
                                                Color32::WHITE,
                                            ))
                                            .clicked()
                                        {
                                            client_action = Some("disconnect");
                                        }
                                        if sess.permissions.allow_upload
                                            && ui
                                                .add(pill_button(
                                                    "↑ Send All IN/",
                                                    BG_PILL,
                                                    ACCENT_GOLD,
                                                ))
                                                .on_hover_text(
                                                    "Upload all files currently in your IN/ folder to the remote machine's OUT/ folder",
                                                )
                                                .clicked()
                                        {
                                            client_action = Some("send_all");
                                        }
                                        if ui
                                            .add(pill_button("↻ Sync Now", BG_PILL, TEXT_PRIMARY))
                                            .clicked()
                                        {
                                            client_action = Some("sync");
                                        }
                                    },
                                );
                            });
                        });
                }
                match client_action {
                    Some("disconnect") => {
                        if let Some(sess) = self.client_session.take() {
                            sess.disconnect();
                        }
                    }
                    Some("send_all") => {
                        if let Some(sess) = &self.client_session {
                            sess.send_all_in();
                        }
                    }
                    Some("sync") => {
                        if let Some(sess) = &self.client_session {
                            sess.sync_now();
                        }
                    }
                    _ => {}
                }

                ui.add_space(10.0);

                // Action Pill Strip
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 7.0;

                    let is_running = self.server_handle.is_some();
                    if is_running {
                        let stop_btn = pill_button("■ Stop Server", ACCENT_RED, Color32::WHITE);
                        if ui.add(stop_btn).clicked() {
                            self.stop_server();
                        }
                    } else {
                        let start_btn = pill_button("▶ Start Server", ACCENT_GREEN, INK_DARK);
                        if ui.add(start_btn).clicked() {
                            self.start_server(ctx);
                        }
                    }

                    let local_fg = if self.local_panel_open
                        || self.local_host_handle.is_some()
                        || self.client_session.is_some()
                    {
                        ACCENT_GOLD
                    } else {
                        TEXT_PRIMARY
                    };
                    if ui
                        .add(pill_button("⇄ Connect Locally", BG_PILL, local_fg))
                        .on_hover_text(
                            "Host or scan for nearby Cloudmaker computers on your local network",
                        )
                        .clicked()
                    {
                        self.local_panel_open = !self.local_panel_open;
                        if self.local_panel_open {
                            self.settings_open = false;
                            self.trigger_lan_scan(ctx);
                        }
                    }

                    let drag_chip = ui.add(
                        pill_button("⠿ Drag Key + cloumalib.py", ACCENT_COPPER, INK_DARK)
                            .sense(Sense::click_and_drag()),
                    );
                    if drag_chip.drag_started() {
                        match self.write_staging_bundle() {
                            Ok((key_p, py_p)) => {
                                if let Err(err) = start_external_file_drag(&[key_p, py_p]) {
                                    self.set_banner(format!("Drag error: {err}"), true);
                                }
                            }
                            Err(err) => self.set_banner(format!("Bundle error: {err}"), true),
                        }
                    } else if drag_chip.clicked()
                        && let Ok((key_p, _)) = self.write_staging_bundle()
                    {
                        reveal_in_explorer(&key_p);
                    }
                    drag_chip.on_hover_text(
                        "Drag directly into Google Colab's Files sidebar (or Desktop) to drop cloudmaker.key and cloumalib.py",
                    );

                    if ui
                        .add(pill_button("Install API Client", BG_PILL, TEXT_PRIMARY))
                        .on_hover_text(
                            "Copies 'pip install cloumalib' to the clipboard. Paste and run it on your remote cloud machine (or in a Colab cell) to install the Python API client.",
                        )
                        .clicked()
                    {
                        ctx.copy_text("pip install cloumalib".to_string());
                        self.set_banner(
                            "Copied 'pip install cloumalib' to clipboard — run it on your remote machine.",
                            false,
                        );
                    }

                    if ui
                        .add(pill_button("Copy Colab Code", BG_PILL, TEXT_PRIMARY))
                        .on_hover_text("Copy ready-to-run Python setup cell to clipboard")
                        .clicked()
                    {
                        let snippet = concat!(
                            "# !pip install -q cloumalib  # Uncomment if cloumalib.py wasn't dragged alongside cloudmaker.key\n",
                            "import cloumalib\n",
                            "cm = cloumalib.connect(\"cloudmaker.key\")\n",
                            "cm.pull_all(\"/content/in\")\n",
                            "with cm.tee_stdout(\"colab_run\"), cm.watch_dir(\"/content/outputs\", remote_prefix=\"colab_run\"):\n",
                            "    print(\"Connected to Cloudmaker!\")\n",
                        );
                        ctx.copy_text(snippet.to_string());
                        self.set_banner("Copied Colab code to clipboard.", false);
                    }

                    if ui
                        .add(pill_button("Export Files...", BG_PILL, TEXT_PRIMARY))
                        .clicked()
                        && let Some(dir) = rfd::FileDialog::new()
                            .set_title("Export cloudmaker.key and cloumalib.py")
                            .pick_folder()
                    {
                        match self.export_bundle_to_dir(&dir) {
                            Ok(_) => self.set_banner(
                                format!(
                                    "Exported cloudmaker.key + cloumalib.py to {}",
                                    dir.display()
                                ),
                                false,
                            ),
                            Err(err) => self.set_banner(format!("Export failed: {err}"), true),
                        }
                    }

                    if ui
                        .add(pill_button(
                            &format!("↻ Rotate Key ({})", &self.identity.key_id[..6]),
                            BG_PILL,
                            ACCENT_AMBER,
                        ))
                        .on_hover_text(
                            "Generate new certificates and revoke previous cloudmaker.key files and local sessions",
                        )
                        .clicked()
                    {
                        self.rotate_key();
                    }

                    let settings_fg = if self.settings_open {
                        ACCENT_GOLD
                    } else {
                        TEXT_PRIMARY
                    };
                    if ui
                        .add(pill_button("⚙ Settings", BG_PILL, settings_fg))
                        .clicked()
                    {
                        self.settings_open = !self.settings_open;
                        if self.settings_open {
                            self.local_panel_open = false;
                        }
                    }
                });

                // -------------------------------------------------------------
                // Connect Locally Panel (Host Locally | Scan & Connect)
                // -------------------------------------------------------------
                if self.local_panel_open {
                    ui.add_space(8.0);
                    self.render_connect_locally_panel(ctx, ui);
                }

                // -------------------------------------------------------------
                // Collapsible Settings Drawer
                // -------------------------------------------------------------
                if self.settings_open {
                    ui.add_space(8.0);
                    egui::Frame::new()
                        .fill(BG_CARD)
                        .corner_radius(CornerRadius::same(10))
                        .stroke(Stroke::new(1.0, STROKE_SUBTLE))
                        .inner_margin(egui::Margin::symmetric(14, 10))
                        .show(ui, |ui| {
                            let is_running = self.server_handle.is_some();
                            ui.horizontal_wrapped(|ui| {
                                ui.label(RichText::new("External IP / Host:").color(TEXT_MUTED));
                                ui.add_enabled(
                                    !is_running,
                                    egui::TextEdit::singleline(&mut self.config.external_host)
                                        .desired_width(145.0),
                                );

                                ui.add_space(8.0);
                                ui.label(RichText::new("Port:").color(TEXT_MUTED));
                                ui.add_enabled(
                                    !is_running,
                                    egui::DragValue::new(&mut self.config.port)
                                        .range(1024..=65535),
                                );

                                ui.add_space(8.0);
                                ui.add_enabled(
                                    !is_running,
                                    egui::Checkbox::new(
                                        &mut self.config.enable_upnp,
                                        "UPnP Auto-Forward",
                                    ),
                                );

                                ui.separator();
                                ui.label(RichText::new("Out Quota (GB):").color(TEXT_MUTED));
                                if ui
                                    .add(
                                        egui::DragValue::new(&mut self.config.max_out_gb)
                                            .range(0..=10_000),
                                    )
                                    .on_hover_text(
                                        "Maximum disk space allowed in out/ (0 = unlimited)",
                                    )
                                    .changed()
                                {
                                    self.vault.set_max_out_bytes(
                                        self.config
                                            .max_out_gb
                                            .saturating_mul(1024 * 1024 * 1024),
                                    );
                                    self.config.save();
                                }

                                ui.separator();
                                ui.label(
                                    RichText::new(format!(
                                        "Vault: {}",
                                        self.config.vault_dir.display()
                                    ))
                                    .color(TEXT_MUTED),
                                );
                                if ui.button("Change Folder...").clicked()
                                    && let Some(folder) = rfd::FileDialog::new()
                                        .set_title("Choose Cloudmaker Vault Folder")
                                        .pick_folder()
                                {
                                    self.change_vault_dir(folder);
                                }

                                ui.separator();
                                ui.label(
                                    RichText::new(format!("v{CURRENT_VERSION}"))
                                        .monospace()
                                        .color(TEXT_MUTED),
                                );
                                if ui.button("Check for Updates").clicked() {
                                    self.trigger_update_check(ctx, true);
                                }
                            });
                        });
                }

                if let Some((msg, is_err)) = &self.status_banner {
                    ui.add_space(6.0);
                    let color = if *is_err { ACCENT_RED } else { ACCENT_GREEN };
                    ui.label(RichText::new(msg).size(12.0).color(color));
                }
            });

        // =====================================================================
        // Bottom Log Bar (Compact 1-Line Ticker by Default, Expandable Drawer)
        // =====================================================================
        if self.logs_expanded {
            egui::TopBottomPanel::bottom("expanded_logs")
                .resizable(true)
                .default_height(190.0)
                .min_height(120.0)
                .frame(
                    egui::Frame::new()
                        .fill(BG_CANVAS)
                        .inner_margin(egui::Margin {
                            left: 16,
                            right: 16,
                            top: 4,
                            bottom: 12,
                        }),
                )
                .show(ctx, |ui| {
                    egui::Frame::new()
                        .fill(BG_PANEL)
                        .corner_radius(CornerRadius::same(12))
                        .stroke(Stroke::new(1.0, STROKE_SUBTLE))
                        .inner_margin(egui::Margin::symmetric(12, 8))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.selectable_value(
                                    &mut self.console_tab,
                                    ConsoleTab::LiveLogs,
                                    RichText::new("Live Logs").strong(),
                                );
                                ui.selectable_value(
                                    &mut self.console_tab,
                                    ConsoleTab::ConnectionLog,
                                    RichText::new(format!(
                                        "Connection Log ({})",
                                        self.audit_lines.len()
                                    ))
                                    .strong(),
                                );
                                ui.separator();
                                ui.checkbox(&mut self.auto_scroll, "Auto-scroll");
                                if ui.small_button("Clear").clicked() {
                                    match self.console_tab {
                                        ConsoleTab::LiveLogs => {
                                            self.live_log_text.clear();
                                            self.last_log_line.clear();
                                        }
                                        ConsoleTab::ConnectionLog => self.audit_lines.clear(),
                                    }
                                }

                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.small_button("Collapse ▾").clicked() {
                                            self.logs_expanded = false;
                                        }
                                        let rate = self.recent_log_timestamps.len();
                                        ui.label(
                                            RichText::new(format!("{rate} lines/min"))
                                                .monospace()
                                                .size(11.5)
                                                .color(ACCENT_AMBER),
                                        );
                                    },
                                );
                            });

                            ui.add_space(4.0);
                            ScrollArea::vertical()
                                .id_salt("expanded_log_scroll")
                                .auto_shrink([false, false])
                                .stick_to_bottom(self.auto_scroll)
                                .show(ui, |ui| match self.console_tab {
                                    ConsoleTab::LiveLogs => {
                                        if self.live_log_text.is_empty() {
                                            ui.label(
                                                RichText::new(
                                                    "No remote logs yet (stream output with cm.tee_stdout() or cm.log()).",
                                                )
                                                .color(TEXT_MUTED),
                                            );
                                        } else {
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(&self.live_log_text)
                                                        .monospace()
                                                        .size(12.0)
                                                        .color(TEXT_PRIMARY),
                                                )
                                                .selectable(true),
                                            );
                                        }
                                    }
                                    ConsoleTab::ConnectionLog => {
                                        let joined = self.audit_lines.join("\n");
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(joined)
                                                    .monospace()
                                                    .size(12.0)
                                                    .color(TEXT_PRIMARY),
                                            )
                                            .selectable(true),
                                        );
                                    }
                                });
                        });
                });
        } else {
            egui::TopBottomPanel::bottom("compact_log_bar")
                .frame(
                    egui::Frame::new()
                        .fill(BG_CANVAS)
                        .inner_margin(egui::Margin {
                            left: 16,
                            right: 16,
                            top: 2,
                            bottom: 12,
                        }),
                )
                .show(ctx, |ui| {
                    let bar_resp = egui::Frame::new()
                        .fill(BG_PANEL)
                        .corner_radius(CornerRadius::same(10))
                        .stroke(Stroke::new(1.0, STROKE_SUBTLE))
                        .inner_margin(egui::Margin::symmetric(12, 8))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                let preview = if !self.last_log_line.is_empty() {
                                    self.last_log_line.as_str()
                                } else {
                                    "Ready — waiting for remote logs or file transfers"
                                };

                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.small_button("Logs ▴").clicked() {
                                            self.logs_expanded = true;
                                        }
                                        let rate = self.recent_log_timestamps.len();
                                        ui.label(
                                            RichText::new(format!("{rate} lines/min"))
                                                .monospace()
                                                .size(11.5)
                                                .color(ACCENT_AMBER),
                                        );
                                        ui.add_space(6.0);
                                        ui.with_layout(
                                            egui::Layout::left_to_right(egui::Align::Center),
                                            |ui| {
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(preview)
                                                            .monospace()
                                                            .size(12.0)
                                                            .color(TEXT_MUTED),
                                                    )
                                                    .truncate(),
                                                );
                                            },
                                        );
                                    },
                                );
                            });
                        });
                    if bar_resp.response.interact(Sense::click()).clicked() {
                        self.logs_expanded = true;
                    }
                });
        }

        // =====================================================================
        // Center Two-Column Vault (`IN` | `OUT`) with Left Accent Stripes
        // =====================================================================
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(BG_CANVAS)
                    .inner_margin(egui::Margin::symmetric(16, 6)),
            )
            .show(ctx, |ui| {
                let avail_h = ui.available_height();
                ui.columns(2, |cols| {
                    // ---------------------------------------------------------
                    // LEFT COLUMN: IN · Input Files
                    // ---------------------------------------------------------
                    let in_stroke = if hovering_external_files {
                        Stroke::new(2.0, ACCENT_BLUE_BRIGHT)
                    } else {
                        Stroke::new(1.0, STROKE_SUBTLE)
                    };
                    let in_subtitle = if let Some(sess) = &self.client_session {
                        format!("Sends to {} OUT/", sess.remote_name)
                    } else {
                        "Read-Only".to_string()
                    };

                    let in_frame = egui::Frame::new()
                        .fill(BG_PANEL)
                        .corner_radius(CornerRadius::same(12))
                        .stroke(in_stroke)
                        .inner_margin(egui::Margin {
                            left: 16,
                            right: 12,
                            top: 12,
                            bottom: 12,
                        })
                        .show(&mut cols[0], |ui| {
                            ui.set_min_height((avail_h - 26.0).max(120.0));

                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new(format!(
                                        "IN · Input Files ({})",
                                        self.in_files.len()
                                    ))
                                    .size(13.5)
                                    .strong()
                                    .color(ACCENT_BLUE_BRIGHT),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.small_button("Open Folder").clicked() {
                                            reveal_in_explorer(self.vault.in_dir());
                                        }
                                        if ui.small_button("+ Folder").clicked()
                                            && let Some(dir) = rfd::FileDialog::new()
                                                .set_title("Add Folder to IN/")
                                                .pick_folder()
                                        {
                                            match self.vault.stage_local_path_to_in(&dir) {
                                                Ok(c) => {
                                                    self.refresh_file_lists();
                                                    if let Some(sess) = &self.client_session {
                                                        sess.sync_now();
                                                    }
                                                    self.set_banner(
                                                        format!(
                                                            "Added folder ({} file(s)) to IN/.",
                                                            c.len()
                                                        ),
                                                        false,
                                                    );
                                                }
                                                Err(err) => self
                                                    .set_banner(format!("Add error: {err}"), true),
                                            }
                                        }
                                        if ui.small_button("+ Files").clicked()
                                            && let Some(files) = rfd::FileDialog::new()
                                                .set_title("Add Files to IN/")
                                                .pick_files()
                                        {
                                            let mut count = 0usize;
                                            for f in files {
                                                if let Ok(c) =
                                                    self.vault.stage_local_path_to_in(&f)
                                                {
                                                    count += c.len();
                                                }
                                            }
                                            self.refresh_file_lists();
                                            if count > 0 {
                                                if let Some(sess) = &self.client_session {
                                                    sess.sync_now();
                                                }
                                                self.set_banner(
                                                    format!("Added {count} file(s) to IN/."),
                                                    false,
                                                );
                                            }
                                        }
                                        ui.label(
                                            RichText::new(in_subtitle)
                                                .size(11.5)
                                                .color(TEXT_MUTED),
                                        );
                                    },
                                );
                            });

                            ui.add_space(8.0);

                            if hovering_external_files {
                                egui::Frame::new()
                                    .fill(Color32::from_rgb(24, 42, 64))
                                    .corner_radius(CornerRadius::same(8))
                                    .inner_margin(egui::Margin::same(10))
                                    .show(ui, |ui| {
                                        ui.label(
                                            RichText::new("⬇ Release to add dropped files to IN/")
                                                .strong()
                                                .color(ACCENT_BLUE_BRIGHT),
                                        );
                                    });
                                ui.add_space(6.0);
                            }

                            let mut path_to_remove: Option<PathBuf> = None;
                            let in_snapshot = self.in_files.clone();

                            ScrollArea::vertical()
                                .id_salt("in_files_scroll")
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    if in_snapshot.is_empty() {
                                        ui.add_space(36.0);
                                        ui.vertical_centered(|ui| {
                                            ui.label(
                                                RichText::new(
                                                    "Drop files or folders here to share or send",
                                                )
                                                .size(13.5)
                                                .color(TEXT_MUTED),
                                            );
                                            ui.add_space(4.0);
                                            ui.label(
                                                RichText::new(
                                                    "Pulled remotely with cm.pull_all() or crosswired to a connected peer's OUT/",
                                                )
                                                .monospace()
                                                .size(11.5)
                                                .color(Color32::from_rgb(108, 105, 98)),
                                            );
                                        });
                                    } else {
                                        for entry in &in_snapshot {
                                            let pulls = self
                                                .pull_counts
                                                .get(&entry.path)
                                                .copied()
                                                .unwrap_or(0);
                                            let sents = self
                                                .sent_counts
                                                .get(&entry.path)
                                                .copied()
                                                .unwrap_or(0);
                                            if let Some(rm) =
                                                render_in_file_row(ui, entry, pulls, sents)
                                            {
                                                path_to_remove = Some(rm);
                                            }
                                            ui.add_space(5.0);
                                        }
                                    }
                                });

                            if let Some(rm_path) = path_to_remove
                                && std::fs::remove_file(&rm_path).is_ok()
                            {
                                self.refresh_file_lists();
                                self.push_audit(format!(
                                    "Removed local input file {}",
                                    rm_path.display()
                                ));
                            }
                        });
                    paint_left_accent_stripe(
                        cols[0].painter(),
                        in_frame.response.rect,
                        ACCENT_BLUE,
                    );

                    // ---------------------------------------------------------
                    // RIGHT COLUMN: OUT · Saved Results
                    // ---------------------------------------------------------
                    let total_out_bytes: u64 = self.out_files.iter().map(|f| f.size).sum();
                    let out_title = if self.out_files.is_empty() {
                        "OUT · Saved Results (0)".to_string()
                    } else {
                        format!(
                            "OUT · Saved Results ({} · {})",
                            self.out_files.len(),
                            format_bytes(total_out_bytes)
                        )
                    };

                    let out_frame = egui::Frame::new()
                        .fill(BG_PANEL)
                        .corner_radius(CornerRadius::same(12))
                        .stroke(Stroke::new(1.0, STROKE_SUBTLE))
                        .inner_margin(egui::Margin {
                            left: 16,
                            right: 12,
                            top: 12,
                            bottom: 12,
                        })
                        .show(&mut cols[1], |ui| {
                            ui.set_min_height((avail_h - 26.0).max(120.0));

                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new(out_title)
                                        .size(13.5)
                                        .strong()
                                        .color(ACCENT_GREEN),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.small_button("Refresh").clicked() {
                                            self.refresh_file_lists();
                                        }
                                        if ui.small_button("Open Folder").clicked() {
                                            reveal_in_explorer(self.vault.out_dir());
                                        }
                                        ui.label(
                                            RichText::new("Drag Out ↗")
                                                .size(11.5)
                                                .color(TEXT_MUTED),
                                        );
                                    },
                                );
                            });

                            ui.add_space(8.0);

                            if !self.active_uploads.is_empty() {
                                for up in self.active_uploads.values() {
                                    egui::Frame::new()
                                        .fill(Color32::from_rgb(20, 42, 34))
                                        .corner_radius(CornerRadius::same(8))
                                        .inner_margin(egui::Margin::symmetric(10, 6))
                                        .show(ui, |ui| {
                                            let progress_label = match up.total_bytes {
                                                Some(tot) if tot > 0 => format!(
                                                    "⬆ Saving {} — {} / {}",
                                                    up.path,
                                                    format_bytes(up.bytes_received),
                                                    format_bytes(tot)
                                                ),
                                                _ => format!(
                                                    "⬆ Saving {} — {}",
                                                    up.path,
                                                    format_bytes(up.bytes_received)
                                                ),
                                            };
                                            ui.label(
                                                RichText::new(progress_label)
                                                    .size(12.0)
                                                    .color(ACCENT_GREEN),
                                            );
                                            if let Some(tot) = up.total_bytes
                                                && tot > 0
                                            {
                                                let frac = (up.bytes_received as f32 / tot as f32)
                                                    .clamp(0.0, 1.0);
                                                ui.add(egui::ProgressBar::new(frac));
                                            }
                                        });
                                    ui.add_space(5.0);
                                }
                            }

                            let out_snapshot = self.out_files.clone();
                            let mut drag_err: Option<String> = None;

                            ScrollArea::vertical()
                                .id_salt("out_files_scroll")
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    if out_snapshot.is_empty() {
                                        ui.add_space(36.0);
                                        ui.vertical_centered(|ui| {
                                            ui.label(
                                                RichText::new("No results saved yet")
                                                    .size(13.5)
                                                    .color(TEXT_MUTED),
                                            );
                                            ui.add_space(4.0);
                                            ui.label(
                                                RichText::new(
                                                    "Received files from cloud jobs or connected local computers appear here",
                                                )
                                                .monospace()
                                                .size(11.5)
                                                .color(Color32::from_rgb(108, 105, 98)),
                                            );
                                        });
                                    } else {
                                        for entry in &out_snapshot {
                                            if let Err(err) = render_out_file_row(ui, entry) {
                                                drag_err = Some(err.to_string());
                                            }
                                            ui.add_space(5.0);
                                        }
                                    }
                                });

                            if let Some(err) = drag_err {
                                self.set_banner(format!("Drag error: {err}"), true);
                            }
                        });
                    paint_left_accent_stripe(
                        cols[1].painter(),
                        out_frame.response.rect,
                        ACCENT_GREEN,
                    );
                });
            });

        self.render_update_dialog(ctx);
    }
}

impl CloudmakerApp {
    fn render_update_dialog(&mut self, ctx: &egui::Context) {
        if !self.update_dialog_open {
            return;
        }

        let mut keep_open = true;
        let mut trigger_manual = false;
        let mut skip_ver: Option<String> = None;
        let mut close_now = false;

        let window_title = if self.available_update.is_some() {
            "Upgrade Available"
        } else {
            "Software Updates"
        };

        egui::Window::new(window_title)
            .open(&mut keep_open)
            .collapsible(false)
            .resizable(false)
            .default_width(430.0)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .frame(
                egui::Frame::new()
                    .fill(BG_CARD)
                    .corner_radius(CornerRadius::same(12))
                    .stroke(Stroke::new(1.2, STROKE_SUBTLE))
                    .inner_margin(egui::Margin::same(16)),
            )
            .show(ctx, |ui| {
                ui.label(
                    RichText::new(format!("Installed version: v{CURRENT_VERSION}"))
                        .monospace()
                        .size(12.0)
                        .color(TEXT_MUTED),
                );
                ui.add_space(8.0);

                if self.checking_updates {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(
                            RichText::new("Checking GitHub Releases for updates...")
                                .color(TEXT_PRIMARY),
                        );
                    });
                } else if let Some(info) = &self.available_update {
                    ui.label(
                        RichText::new(format!("Cloudmaker v{} is available!", info.version))
                            .size(15.5)
                            .strong()
                            .color(ACCENT_UPDATE_CYAN),
                    );

                    if !info.body.is_empty() {
                        ui.add_space(6.0);
                        egui::Frame::new()
                            .fill(BG_PANEL)
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(egui::Margin::same(10))
                            .show(ui, |ui| {
                                ScrollArea::vertical().max_height(130.0).show(ui, |ui| {
                                    ui.label(
                                        RichText::new(&info.body).size(12.0).color(TEXT_PRIMARY),
                                    );
                                });
                            });
                    }

                    if self.server_handle.is_some() || !self.active_uploads.is_empty() {
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(
                                "Note: Stop the server and let active transfers finish before running the new installer.",
                            )
                            .size(11.5)
                            .color(ACCENT_AMBER),
                        );
                    }

                    ui.add_space(10.0);
                    ui.horizontal_wrapped(|ui| {
                        if let (Some(asset_url), Some(asset_name)) =
                            (&info.installer_asset_url, &info.installer_asset_name)
                            && ui
                                .add(pill_button(
                                    &format!("⬇ Download {asset_name}"),
                                    ACCENT_UPDATE_CYAN,
                                    INK_DARK,
                                ))
                                .clicked()
                        {
                            ctx.open_url(egui::OpenUrl::new_tab(asset_url));
                        }
                        if ui
                            .add(pill_button("Open Release Page", ACCENT_GREEN, INK_DARK))
                            .clicked()
                        {
                            ctx.open_url(egui::OpenUrl::new_tab(&info.html_url));
                        }
                        if ui.button("Skip This Version").clicked() {
                            skip_ver = Some(info.version.clone());
                            close_now = true;
                        }
                        if ui.button("Remind Me Later").clicked() {
                            close_now = true;
                        }
                    });
                } else if let Some((msg, is_err)) = &self.last_update_status_msg {
                    let color = if *is_err {
                        ACCENT_CHECK_FAILED
                    } else {
                        ACCENT_GREEN
                    };
                    ui.label(RichText::new(msg).size(13.0).color(color));
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        let btn_label = if *is_err { "Retry" } else { "Check Again" };
                        if ui
                            .add(pill_button(btn_label, BG_PILL, TEXT_PRIMARY))
                            .clicked()
                        {
                            trigger_manual = true;
                        }
                        if ui.button("Releases Page").clicked() {
                            ctx.open_url(egui::OpenUrl::new_tab(RELEASES_PAGE_URL));
                        }
                        if ui.button("Close").clicked() {
                            close_now = true;
                        }
                    });
                } else {
                    ui.horizontal(|ui| {
                        if ui
                            .add(pill_button("Check Now", ACCENT_GREEN, INK_DARK))
                            .clicked()
                        {
                            trigger_manual = true;
                        }
                        if ui.button("Close").clicked() {
                            close_now = true;
                        }
                    });
                }

                ui.add_space(10.0);
                ui.separator();
                ui.add_space(4.0);
                if ui
                    .checkbox(
                        &mut self.config.check_updates_automatically,
                        "Check for updates automatically",
                    )
                    .changed()
                {
                    self.config.save();
                }
            });

        if let Some(ver) = skip_ver {
            self.config.skipped_update_version = Some(ver);
            self.config.save();
            self.activity_update_alert = ActivityUpdateAlert::None;
        }
        if trigger_manual {
            self.trigger_update_check(ctx, true);
        }
        if close_now || !keep_open {
            self.update_dialog_open = false;
        }
    }

    fn render_connect_locally_panel(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        egui::Frame::new()
            .fill(BG_CARD)
            .corner_radius(CornerRadius::same(11))
            .stroke(Stroke::new(1.0, STROKE_SUBTLE))
            .inner_margin(egui::Margin::symmetric(14, 12))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new("Local Network & Peer-to-Peer Transfer")
                            .size(13.5)
                            .strong()
                            .color(ACCENT_GOLD),
                    );
                    ui.separator();
                    ui.label(RichText::new("This Computer's Name:").color(TEXT_MUTED));
                    if ui
                        .add(
                            egui::TextEdit::singleline(&mut self.config.machine_name)
                                .desired_width(160.0),
                        )
                        .changed()
                    {
                        self.config.save();
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("Close ✕").clicked() {
                            self.local_panel_open = false;
                        }
                    });
                });

                ui.add_space(8.0);

                let mut pending_connect: Option<(
                    String,
                    u16,
                    Option<String>,
                    Option<String>,
                )> = None;
                let mut cancel_outgoing = false;
                let mut trigger_scan = false;
                let mut pick_key_file = false;

                ui.columns(2, |cols| {
                    // ---------------------------------------------------------
                    // Left Side: Host on Local Network
                    // ---------------------------------------------------------
                    egui::Frame::new()
                        .fill(BG_PANEL)
                        .corner_radius(CornerRadius::same(9))
                        .stroke(Stroke::new(1.0, STROKE_SUBTLE))
                        .inner_margin(egui::Margin::same(10))
                        .show(&mut cols[0], |ui| {
                            ui.label(
                                RichText::new("1. Host on Local Network")
                                    .strong()
                                    .color(ACCENT_GREEN),
                            );
                            ui.label(
                                RichText::new(
                                    "Make this computer visible to nearby Cloudmaker scans and prompt before allowing connections.",
                                )
                                .size(11.5)
                                .color(TEXT_MUTED),
                            );
                            ui.add_space(6.0);

                            let hosting = self.local_host_handle.is_some();
                            ui.horizontal_wrapped(|ui| {
                                if ui
                                    .add_enabled(
                                        !hosting,
                                        egui::Checkbox::new(
                                            &mut self.config.local_allow_download,
                                            "Allow Downloads (from IN/)",
                                        ),
                                    )
                                    .changed()
                                {
                                    self.config.save();
                                }
                                if ui
                                    .add_enabled(
                                        !hosting,
                                        egui::Checkbox::new(
                                            &mut self.config.local_allow_upload,
                                            "Allow Uploads (to OUT/)",
                                        ),
                                    )
                                    .changed()
                                {
                                    self.config.save();
                                }
                            });

                            ui.add_space(6.0);
                            ui.horizontal_wrapped(|ui| {
                                if hosting {
                                    if ui
                                        .add(pill_button(
                                            "■ Stop Local Hosting",
                                            ACCENT_RED,
                                            Color32::WHITE,
                                        ))
                                        .clicked()
                                    {
                                        self.stop_local_hosting();
                                    }
                                    if let Some(lan_ip) = detect_lan_ip() {
                                        ui.label(
                                            RichText::new(format!(
                                                "Visible on LAN at {} : {}",
                                                lan_ip, self.config.port
                                            ))
                                            .monospace()
                                            .size(11.5)
                                            .color(ACCENT_GREEN),
                                        );
                                    }
                                } else if ui
                                    .add(pill_button(
                                        "▶ Host on Local Network",
                                        ACCENT_GREEN,
                                        INK_DARK,
                                    ))
                                    .clicked()
                                {
                                    self.start_local_hosting(ctx);
                                }
                            });

                            if let Some(srv) = &self.server_handle {
                                let approved = srv.approved_peer_names();
                                if !approved.is_empty() {
                                    ui.add_space(4.0);
                                    ui.label(
                                        RichText::new(format!(
                                            "Approved computers: {}",
                                            approved.join(", ")
                                        ))
                                        .size(11.5)
                                        .color(ACCENT_GOLD),
                                    );
                                }
                            }
                        });

                    // ---------------------------------------------------------
                    // Right Side: Scan & Connect to Nearby Machine
                    // ---------------------------------------------------------
                    egui::Frame::new()
                        .fill(BG_PANEL)
                        .corner_radius(CornerRadius::same(9))
                        .stroke(Stroke::new(1.0, STROKE_SUBTLE))
                        .inner_margin(egui::Margin::same(10))
                        .show(&mut cols[1], |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new("2. Connect to Another Computer")
                                        .strong()
                                        .color(ACCENT_BLUE_BRIGHT),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.small_button("Use cloudmaker.key...").clicked() {
                                            pick_key_file = true;
                                        }
                                        let scan_label = if self.scanning {
                                            "Scanning..."
                                        } else {
                                            "↻ Scan Network"
                                        };
                                        if ui
                                            .add_enabled(!self.scanning, egui::Button::new(scan_label))
                                            .clicked()
                                        {
                                            trigger_scan = true;
                                        }
                                    },
                                );
                            });

                            ui.add_space(6.0);

                            if let Some(out_pair) = &self.outgoing_pair {
                                egui::Frame::new()
                                    .fill(Color32::from_rgb(26, 30, 44))
                                    .corner_radius(CornerRadius::same(7))
                                    .inner_margin(egui::Margin::symmetric(10, 8))
                                    .show(ui, |ui| {
                                        ui.horizontal_wrapped(|ui| {
                                            let txt = match &out_pair.verification_code {
                                                Some(code) => format!(
                                                    "⏳ Waiting for {} to click Allow (Code: {code})",
                                                    out_pair.target_label
                                                ),
                                                None => format!(
                                                    "⏳ Contacting {}...",
                                                    out_pair.target_label
                                                ),
                                            };
                                            ui.label(RichText::new(txt).color(ACCENT_GOLD));
                                            if ui.small_button("Cancel").clicked() {
                                                cancel_outgoing = true;
                                            }
                                        });
                                    });
                            } else if self.scan_results.is_empty() {
                                ui.label(
                                    RichText::new(if self.scanning {
                                        "Scanning local network for Cloudmaker hosts..."
                                    } else {
                                        "No local hosts found yet. Make sure the other computer clicked 'Host on Local Network'."
                                    })
                                    .size(11.5)
                                    .color(TEXT_MUTED),
                                );
                            } else {
                                for srv in &self.scan_results {
                                    egui::Frame::new()
                                        .fill(BG_ROW)
                                        .corner_radius(CornerRadius::same(7))
                                        .inner_margin(egui::Margin::symmetric(10, 6))
                                        .show(ui, |ui| {
                                            ui.horizontal(|ui| {
                                                let perms_tag =
                                                    match (srv.allow_download, srv.allow_upload) {
                                                        (true, true) => "Down + Up",
                                                        (true, false) => "Download only",
                                                        (false, true) => "Upload only",
                                                        (false, false) => "Locked",
                                                    };
                                                ui.label(
                                                    RichText::new(format!(
                                                        "{} ({}:{}) · {}",
                                                        srv.machine_name,
                                                        srv.host,
                                                        srv.port,
                                                        perms_tag
                                                    ))
                                                    .strong()
                                                    .color(TEXT_PRIMARY),
                                                );
                                                ui.with_layout(
                                                    egui::Layout::right_to_left(
                                                        egui::Align::Center,
                                                    ),
                                                    |ui| {
                                                        if ui
                                                            .add(pill_button(
                                                                "Connect",
                                                                ACCENT_BLUE,
                                                                INK_DARK,
                                                            ))
                                                            .clicked()
                                                        {
                                                            pending_connect = Some((
                                                                srv.host.clone(),
                                                                srv.pairing_port,
                                                                Some(
                                                                    srv.server_ca_cert_pem.clone(),
                                                                ),
                                                                Some(srv.machine_name.clone()),
                                                            ));
                                                        }
                                                    },
                                                );
                                            });
                                        });
                                    ui.add_space(4.0);
                                }
                            }

                            ui.add_space(6.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new("Direct IP:Port:")
                                        .size(11.5)
                                        .color(TEXT_MUTED),
                                );
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.manual_peer_addr)
                                        .desired_width(145.0),
                                );
                                if ui.small_button("Request Connect").clicked() {
                                    if let Some((h, main_p)) =
                                        parse_host_and_port(&self.manual_peer_addr, 9443)
                                    {
                                        pending_connect =
                                            Some((h, main_p.saturating_add(1), None, None));
                                    } else {
                                        self.set_banner(
                                            "Enter a valid IP or host:port (e.g. 192.168.1.42:9443)",
                                            true,
                                        );
                                    }
                                }
                            });
                        });
                });

                if trigger_scan {
                    self.trigger_lan_scan(ctx);
                }
                if cancel_outgoing
                    && let Some(old) = self.outgoing_pair.take()
                {
                    old.abort_handle.abort();
                }
                if pick_key_file
                    && let Some(path) = rfd::FileDialog::new()
                        .set_title("Select cloudmaker.key File")
                        .add_filter("Cloudmaker Key", &["key", "json"])
                        .pick_file()
                {
                    self.connect_with_key_file(ctx, &path);
                }
                if let Some((host, pair_port, ca_pem, name)) = pending_connect {
                    self.begin_pair_and_connect(ctx, host, pair_port, ca_pem, name);
                }
            });
    }
}

fn parse_host_and_port(input: &str, default_port: u16) -> Option<(String, u16)> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.contains(char::is_whitespace) {
        return None;
    }

    // Bracketed IPv6: `[fd00::1]:9443` or `[fd00::1]`
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (ipv6_str, tail) = rest.split_once(']')?;
        let ipv6 = ipv6_str.trim();
        if ipv6.is_empty() || ipv6.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        return if tail.is_empty() {
            Some((ipv6.to_string(), default_port))
        } else if let Some(p_str) = tail.strip_prefix(':') {
            let port = p_str.parse::<u16>().ok()?;
            Some((ipv6.to_string(), port))
        } else {
            None
        };
    }

    // Single colon: `host:port` (IPv4 or hostname)
    if let Some((h, p_str)) = trimmed.rsplit_once(':') {
        if !h.contains(':') {
            let host = h.trim();
            if host.is_empty() {
                return None;
            }
            let port = p_str.parse::<u16>().ok()?;
            return Some((host.to_string(), port));
        }
        // Multiple colons without brackets: bare IPv6 literal (e.g. `fd00::1`)
        return if trimmed.parse::<std::net::Ipv6Addr>().is_ok() {
            Some((trimmed.to_string(), default_port))
        } else {
            None
        };
    }

    Some((trimmed.to_string(), default_port))
}

fn hero_card_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(BG_CARD)
        .corner_radius(CornerRadius::same(11))
        .stroke(Stroke::new(1.0, STROKE_SUBTLE))
        .inner_margin(egui::Margin::symmetric(12, 9))
}

fn pill_button(label: &str, bg: Color32, fg: Color32) -> egui::Button<'static> {
    egui::Button::new(RichText::new(label.to_string()).size(12.0).strong().color(fg))
        .fill(bg)
        .stroke(Stroke::new(1.0, STROKE_SUBTLE))
        .corner_radius(CornerRadius::same(16))
}

fn paint_left_accent_stripe(painter: &egui::Painter, rect: Rect, color: Color32) {
    let stripe = Rect::from_min_max(
        Pos2::new(rect.left() + 1.0, rect.top() + 8.0),
        Pos2::new(rect.left() + 5.0, rect.bottom() - 8.0),
    );
    painter.rect_filled(stripe, CornerRadius::same(2), color);
}

fn draw_activity_bars(
    ui: &mut egui::Ui,
    bars: &[f32; 6],
    running: bool,
    uploading: bool,
    alert: ActivityUpdateAlert,
) {
    let desired = Vec2::new(ui.available_width().max(48.0), 17.0);
    let (rect, _resp) = ui.allocate_exact_size(desired, Sense::hover());
    let painter = ui.painter_at(rect);

    let gap = 4.0;
    let n = bars.len() as f32;
    let bar_w = ((rect.width() - gap * (n - 1.0)) / n).max(3.0);

    for (i, &level) in bars.iter().enumerate() {
        let effective_level = match alert {
            ActivityUpdateAlert::None => level,
            ActivityUpdateAlert::UpdateAvailable | ActivityUpdateAlert::CheckFailed => {
                level.max(0.45)
            }
        };
        let h = (rect.height() * effective_level.clamp(0.15, 1.0)).max(3.0);
        let x = rect.left() + i as f32 * (bar_w + gap);
        let bar_rect = Rect::from_min_max(
            Pos2::new(x, rect.bottom() - h),
            Pos2::new(x + bar_w, rect.bottom()),
        );
        let color = match alert {
            ActivityUpdateAlert::UpdateAvailable => ACCENT_UPDATE_CYAN,
            ActivityUpdateAlert::CheckFailed => ACCENT_CHECK_FAILED,
            ActivityUpdateAlert::None => {
                if !running {
                    Color32::from_rgb(52, 56, 70)
                } else if (uploading && i == bars.len() - 1) || level > 0.65 {
                    ACCENT_AMBER
                } else {
                    ACCENT_GREEN
                }
            }
        };
        painter.rect_filled(bar_rect, CornerRadius::same(2), color);
    }
}

fn render_in_file_row(
    ui: &mut egui::Ui,
    entry: &FileEntry,
    pulls: u32,
    sents: u32,
) -> Option<PathBuf> {
    let mut remove_target = None;
    egui::Frame::new()
        .fill(BG_ROW)
        .corner_radius(CornerRadius::same(8))
        .inner_margin(egui::Margin::symmetric(10, 7))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let drag_btn = ui.add(
                    egui::Label::new(
                        RichText::new(format!("⠿ {}", entry.path))
                            .strong()
                            .color(TEXT_PRIMARY),
                    )
                    .sense(Sense::click_and_drag()),
                );
                if drag_btn.drag_started() {
                    let _ = start_external_file_drag(std::slice::from_ref(&entry.full_path));
                } else if drag_btn.double_clicked() {
                    reveal_in_explorer(&entry.full_path);
                }
                drag_btn.on_hover_text("Drag out to Explorer, or double-click to reveal on disk");

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .small_button("×")
                        .on_hover_text("Remove from IN/ folder")
                        .clicked()
                    {
                        remove_target = Some(entry.full_path.clone());
                    }
                    ui.label(
                        RichText::new(format!(
                            "{} · {}",
                            format_bytes(entry.size),
                            format_mtime(entry.mtime_ms)
                        ))
                        .monospace()
                        .size(11.0)
                        .color(TEXT_MUTED),
                    );
                    if sents > 0 {
                        ui.label(
                            RichText::new(format!("{sents}× sent"))
                                .monospace()
                                .size(11.0)
                                .color(ACCENT_GREEN),
                        );
                    }
                    if pulls > 0 {
                        ui.label(
                            RichText::new(format!("{pulls}× pulled"))
                                .monospace()
                                .size(11.0)
                                .color(ACCENT_BLUE_BRIGHT),
                        );
                    }
                });
            });
        });
    remove_target
}

fn render_out_file_row(ui: &mut egui::Ui, entry: &FileEntry) -> Result<()> {
    let mut drag_result = Ok(());
    egui::Frame::new()
        .fill(BG_ROW)
        .corner_radius(CornerRadius::same(8))
        .inner_margin(egui::Margin::symmetric(10, 7))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let drag_label = ui.add(
                    egui::Label::new(
                        RichText::new(format!("⠿ {}", entry.path))
                            .strong()
                            .color(TEXT_PRIMARY),
                    )
                    .sense(Sense::click_and_drag()),
                );
                if drag_label.drag_started() {
                    drag_result =
                        start_external_file_drag(std::slice::from_ref(&entry.full_path));
                } else if drag_label.double_clicked() {
                    reveal_in_explorer(&entry.full_path);
                }
                drag_label
                    .on_hover_text("Drag directly out to Desktop/Explorer, or double-click to reveal");

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!(
                            "{} · {}",
                            format_bytes(entry.size),
                            format_mtime(entry.mtime_ms)
                        ))
                        .monospace()
                        .size(11.0)
                        .color(TEXT_MUTED),
                    );

                    if entry.version > 1 {
                        ui.label(
                            RichText::new(format!("v{}", entry.version))
                                .monospace()
                                .size(11.5)
                                .strong()
                                .color(ACCENT_GOLD),
                        );
                    }
                });
            });
        });
    drag_result
}

fn configure_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = BG_CANVAS;
    visuals.panel_fill = BG_CANVAS;
    visuals.widgets.noninteractive.bg_fill = BG_CARD;
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
    visuals.widgets.inactive.bg_fill = BG_PILL;
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(36, 40, 56);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, ACCENT_GOLD);
    visuals.widgets.active.bg_fill = Color32::from_rgb(44, 48, 66);
    visuals.selection.bg_fill = Color32::from_rgb(56, 76, 108);
    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.button_padding = Vec2::new(11.0, 5.0);
    ctx.set_style(style);
}

fn format_elapsed(d: Duration) -> String {
    let secs = d.as_secs();
    if secs < 5 {
        "Just now".to_string()
    } else if secs < 60 {
        format!("{secs}s ago")
    } else if secs < 3600 {
        format!("{}m ago", secs / 60)
    } else {
        format!("{}h {}m ago", secs / 3600, (secs % 3600) / 60)
    }
}

fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

fn format_mtime(mtime_ms: i64) -> String {
    if let chrono::LocalResult::Single(dt) = Local.timestamp_millis_opt(mtime_ms) {
        dt.format("%Y-%m-%d %H:%M:%S").to_string()
    } else {
        "—".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::parse_host_and_port;

    #[test]
    fn parses_ipv4_dns_and_ipv6_endpoints() {
        assert_eq!(
            parse_host_and_port("192.168.1.42:9443", 9443),
            Some(("192.168.1.42".to_string(), 9443))
        );
        assert_eq!(
            parse_host_and_port("100.84.12.9", 9443),
            Some(("100.84.12.9".to_string(), 9443))
        );
        assert_eq!(
            parse_host_and_port("office-pc.local:9500", 9443),
            Some(("office-pc.local".to_string(), 9500))
        );
        assert_eq!(
            parse_host_and_port("[fd00::1]:9500", 9443),
            Some(("fd00::1".to_string(), 9500))
        );
        assert_eq!(
            parse_host_and_port("[fd00::1]", 9443),
            Some(("fd00::1".to_string(), 9443))
        );
        assert_eq!(
            parse_host_and_port("fd00::1", 9443),
            Some(("fd00::1".to_string(), 9443))
        );
        assert_eq!(parse_host_and_port("", 9443), None);
        assert_eq!(parse_host_and_port("192.168.1.1:notaport", 9443), None);
        assert_eq!(parse_host_and_port("[not-ipv6]:9443", 9443), None);
    }
}
