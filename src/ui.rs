use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use chrono::{Local, TimeZone};
use eframe::egui::{self, Color32, CornerRadius, Pos2, Rect, RichText, ScrollArea, Sense, Stroke, Vec2};
use serde::{Deserialize, Serialize};
use tokio::runtime::Handle as TokioHandle;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::EMBEDDED_PYTHON_CLIENT;
use crate::crypto::StoredIdentity;
use crate::server::{ServerEvent, ServerHandle, start_mtls_server};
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub external_host: String,
    pub port: u16,
    pub enable_upnp: bool,
    pub vault_dir: PathBuf,
    #[serde(default = "default_max_out_gb")]
    pub max_out_gb: u64,
}

fn default_max_out_gb() -> u64 {
    50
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
        }
    }
}

impl AppConfig {
    fn is_portable_mode() -> bool {
        if let Ok(cwd) = std::env::current_dir() {
            if cwd.join("portable.txt").exists() || cwd.join("cloudmaker_config.json").exists() {
                return true;
            }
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
        if let Ok(raw) = std::fs::read_to_string(&path) {
            if let Ok(cfg) = serde_json::from_str::<Self>(&raw) {
                return cfg;
            }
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

    in_files: Vec<FileEntry>,
    out_files: Vec<FileEntry>,
    pull_counts: HashMap<String, u32>,
    active_uploads: HashMap<Uuid, ActiveUpload>,
    last_worker: Option<ConnectedWorker>,
    last_saved: Option<LastSavedInfo>,

    /// Recent activity buckets (6 bars, 0.0..=1.0) + timestamps of recent log lines for rate display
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
            in_files: Vec::new(),
            out_files: Vec::new(),
            pull_counts: HashMap::new(),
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
        };
        app.push_audit(format!(
            "Vault ready at {} (key: {})",
            app.config.vault_dir.display(),
            app.identity.key_id
        ));
        app.refresh_file_lists();
        let _ = app.write_staging_bundle();
        Ok(app)
    }

    fn record_activity(&mut self, intensity: f32) {
        self.activity_bars.rotate_left(1);
        self.activity_bars[5] = intensity.clamp(0.25, 1.0);
        self.last_activity_bump = Instant::now();
    }

    fn decay_activity(&mut self) {
        if self.last_activity_bump.elapsed() >= Duration::from_millis(900) {
            let baseline = if self.server_handle.is_some() {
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

    /// Writes `cloudmaker.key` + `cloumalib.py` to a directory (used both for explicit export and drag-out).
    fn export_bundle_to_dir(&mut self, target_dir: &Path) -> Result<(PathBuf, PathBuf)> {
        if self.identity.bound_host != self.config.external_host.trim() {
            self.identity = StoredIdentity::generate(&self.config.external_host)?;
            self.identity.save(&self.identity_path)?;
            if let Some(handle) = &self.server_handle {
                handle.update_identity(&self.identity)?;
            }
            self.push_audit(format!(
                "Re-issued server certificate for host '{}' (key: {})",
                self.config.external_host.trim(),
                self.identity.key_id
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

        if self.identity.bound_host != self.config.external_host.trim() {
            match StoredIdentity::generate(&self.config.external_host) {
                Ok(new_id) => {
                    let _ = new_id.save(&self.identity_path);
                    self.identity = new_id;
                }
                Err(err) => {
                    self.set_banner(format!("Certificate error: {err}"), true);
                    return;
                }
            }
        }

        if self.config.enable_upnp {
            match map_upnp_port(self.config.port) {
                Ok(lease) => {
                    self.config.external_host = lease.external_ip.to_string();
                    self.config.save();
                    if self.identity.bound_host != self.config.external_host {
                        if let Ok(new_id) = StoredIdentity::generate(&self.config.external_host) {
                            let _ = new_id.save(&self.identity_path);
                            self.identity = new_id;
                        }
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

    fn rotate_key(&mut self) {
        match StoredIdentity::generate(&self.config.external_host) {
            Ok(fresh) => {
                if let Err(err) = fresh.save(&self.identity_path) {
                    self.set_banner(format!("Failed saving rotated key: {err}"), true);
                    return;
                }
                if let Some(handle) = &self.server_handle {
                    if let Err(err) = handle.update_identity(&fresh) {
                        self.set_banner(format!("Failed updating live TLS key: {err}"), true);
                        return;
                    }
                }
                self.identity = fresh;
                let _ = self.write_staging_bundle();
                self.set_banner(
                    format!(
                        "Rotated key (new ID: {}). Previous cloudmaker.key files are revoked.",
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
                self.refresh_file_lists();
                let _ = self.write_staging_bundle();
                self.set_banner(format!("Vault changed to {}", new_dir.display()), false);
            }
            Err(err) => {
                self.set_banner(format!("Failed opening vault directory: {err}"), true);
            }
        }
    }

    fn drain_server_events(&mut self) {
        let mut should_refresh = false;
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
            self.set_banner(format!("Added {total_staged} file(s) to IN/."), false);
        }
    }
}

impl Drop for CloudmakerApp {
    fn drop(&mut self) {
        self.stop_server();
    }
}

impl eframe::App for CloudmakerApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_server_events();
        self.handle_os_file_drops(ctx);

        // Keep relative "Xs ago" timers & activity decay smooth while running
        if self.server_handle.is_some() || !self.active_uploads.is_empty() {
            ctx.request_repaint_after(Duration::from_secs(1));
        }

        let hovering_external_files = ctx.input(|i| !i.raw.hovered_files.is_empty());

        // =====================================================================
        // Top Hero Status Strip + Action Pills + Collapsible Settings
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
                    let server_card = hero_card_frame().show(&mut cols[0], |ui| {
                        ui.label(
                            RichText::new("SERVER")
                                .size(11.0)
                                .strong()
                                .color(TEXT_MUTED),
                        );
                        ui.add_space(3.0);
                        if is_running {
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

                    // Card 2: Connected Machine
                    let worker_card = hero_card_frame().show(&mut cols[1], |ui| {
                        ui.label(
                            RichText::new("CONNECTED MACHINE")
                                .size(11.0)
                                .strong()
                                .color(TEXT_MUTED),
                        );
                        ui.add_space(3.0);
                        if let Some(w) = &self.last_worker {
                            let short_gpu = w
                                .gpu
                                .strip_prefix("NVIDIA ")
                                .unwrap_or(&w.gpu);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!("{short_gpu} ({})", w.host))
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
                    if let Some(w) = &self.last_worker {
                        worker_card.response.on_hover_text(format!(
                            "Host: {}\nGPU: {}\nPeer: {}\nLast seen: {}",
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
                                format!("{} · v{}", format_elapsed(s.saved_at.elapsed()), s.version)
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
                        } else if let Some(latest) = self
                            .out_files
                            .iter()
                            .max_by_key(|e| e.mtime_ms)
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

                    // Card 4: Activity + TLS 1.3 Bars
                    hero_card_frame().show(&mut cols[3], |ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("ACTIVITY")
                                    .size(11.0)
                                    .strong()
                                    .color(TEXT_MUTED),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    ui.label(
                                        RichText::new("TLS 1.3")
                                            .size(11.0)
                                            .strong()
                                            .color(TEXT_MUTED),
                                    );
                                },
                            );
                        });
                        ui.add_space(4.0);
                        draw_activity_bars(
                            ui,
                            &self.activity_bars,
                            self.server_handle.is_some(),
                            !self.active_uploads.is_empty(),
                        );
                    });
                });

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
                    } else if drag_chip.clicked() {
                        if let Ok((key_p, _)) = self.write_staging_bundle() {
                            reveal_in_explorer(&key_p);
                        }
                    }
                    drag_chip.on_hover_text(
                        "Drag directly into Google Colab's Files sidebar (or Desktop) to drop cloudmaker.key and cloumalib.py",
                    );

                    if ui
                        .add(pill_button("Export Files...", BG_PILL, TEXT_PRIMARY))
                        .clicked()
                    {
                        if let Some(dir) = rfd::FileDialog::new()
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
                                Err(err) => {
                                    self.set_banner(format!("Export failed: {err}"), true)
                                }
                            }
                        }
                    }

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
                        .add(pill_button(
                            &format!("↻ Rotate Key ({})", &self.identity.key_id[..6]),
                            BG_PILL,
                            ACCENT_AMBER,
                        ))
                        .on_hover_text("Generate new certificates and revoke previous cloudmaker.key files")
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
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let upnp_tag = if self.upnp_lease.is_some() {
                            " (UPnP)"
                        } else {
                            ""
                        };
                        ui.label(
                            RichText::new(format!(
                                "{}:{}{} · {}",
                                self.config.external_host,
                                self.config.port,
                                upnp_tag,
                                self.config.vault_dir.display()
                            ))
                            .monospace()
                            .size(11.5)
                            .color(TEXT_MUTED),
                        );
                    });
                });

                // Collapsible Settings Drawer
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
                                        .desired_width(150.0),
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
                                if ui.button("Change Folder...").clicked() {
                                    if let Some(folder) = rfd::FileDialog::new()
                                        .set_title("Choose Cloudmaker Vault Folder")
                                        .pick_folder()
                                    {
                                        self.change_vault_dir(folder);
                                    }
                                }

                                if is_running {
                                    ui.label(
                                        RichText::new("(Stop server to edit host/port)")
                                            .size(11.5)
                                            .color(TEXT_MUTED),
                                    );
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
                    // LEFT COLUMN: IN · Input Files (Read-Only)
                    // ---------------------------------------------------------
                    let in_stroke = if hovering_external_files {
                        Stroke::new(2.0, ACCENT_BLUE_BRIGHT)
                    } else {
                        Stroke::new(1.0, STROKE_SUBTLE)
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
                                        if ui.small_button("+ Folder").clicked() {
                                            if let Some(dir) = rfd::FileDialog::new()
                                                .set_title("Add Folder to IN/")
                                                .pick_folder()
                                            {
                                                match self.vault.stage_local_path_to_in(&dir) {
                                                    Ok(c) => {
                                                        self.refresh_file_lists();
                                                        self.set_banner(
                                                            format!(
                                                                "Added folder ({} file(s)) to IN/.",
                                                                c.len()
                                                            ),
                                                            false,
                                                        );
                                                    }
                                                    Err(err) => self.set_banner(
                                                        format!("Add error: {err}"),
                                                        true,
                                                    ),
                                                }
                                            }
                                        }
                                        if ui.small_button("+ Files").clicked() {
                                            if let Some(files) = rfd::FileDialog::new()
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
                                                    self.set_banner(
                                                        format!("Added {count} file(s) to IN/."),
                                                        false,
                                                    );
                                                }
                                            }
                                        }
                                        ui.label(
                                            RichText::new("Read-Only")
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
                                                    "Drop files or folders here for the cloud machine",
                                                )
                                                .size(13.5)
                                                .color(TEXT_MUTED),
                                            );
                                            ui.add_space(4.0);
                                            ui.label(
                                                RichText::new("Download remotely with cm.pull_all()")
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
                                            if let Some(rm) = render_in_file_row(ui, entry, pulls) {
                                                path_to_remove = Some(rm);
                                            }
                                            ui.add_space(5.0);
                                        }
                                    }
                                });

                            if let Some(rm_path) = path_to_remove {
                                if std::fs::remove_file(&rm_path).is_ok() {
                                    self.refresh_file_lists();
                                    self.push_audit(format!(
                                        "Removed local input file {}",
                                        rm_path.display()
                                    ));
                                }
                            }
                        });
                    paint_left_accent_stripe(cols[0].painter(), in_frame.response.rect, ACCENT_BLUE);

                    // ---------------------------------------------------------
                    // RIGHT COLUMN: OUT · Saved Results (Write-Only · Versioned)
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

                            // Active incoming uploads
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
                                            if let Some(tot) = up.total_bytes {
                                                if tot > 0 {
                                                    let frac = (up.bytes_received as f32
                                                        / tot as f32)
                                                        .clamp(0.0, 1.0);
                                                    ui.add(egui::ProgressBar::new(frac));
                                                }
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
                                                    "Files uploaded via cm.push() or cm.watch_dir() appear here",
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
    }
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

fn draw_activity_bars(ui: &mut egui::Ui, bars: &[f32; 6], running: bool, uploading: bool) {
    let desired = Vec2::new(ui.available_width().max(48.0), 17.0);
    let (rect, _resp) = ui.allocate_exact_size(desired, Sense::hover());
    let painter = ui.painter_at(rect);

    let gap = 4.0;
    let n = bars.len() as f32;
    let bar_w = ((rect.width() - gap * (n - 1.0)) / n).max(3.0);

    for (i, &level) in bars.iter().enumerate() {
        let h = (rect.height() * level.clamp(0.15, 1.0)).max(3.0);
        let x = rect.left() + i as f32 * (bar_w + gap);
        let bar_rect = Rect::from_min_max(
            Pos2::new(x, rect.bottom() - h),
            Pos2::new(x + bar_w, rect.bottom()),
        );
        let color = if !running {
            Color32::from_rgb(52, 56, 70)
        } else if uploading && i == bars.len() - 1 {
            ACCENT_AMBER
        } else if level > 0.65 {
            ACCENT_AMBER
        } else {
            ACCENT_GREEN
        };
        painter.rect_filled(bar_rect, CornerRadius::same(2), color);
    }
}

fn render_in_file_row(ui: &mut egui::Ui, entry: &FileEntry, pulls: u32) -> Option<PathBuf> {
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
