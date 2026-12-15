use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use chrono::{Local, TimeZone};
use eframe::egui::{self, Color32, CornerRadius, RichText, ScrollArea, Sense, Stroke};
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub external_host: String,
    pub port: u16,
    pub enable_upnp: bool,
    pub vault_dir: PathBuf,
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
    last_seen: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConsoleTab {
    LiveLogs,
    Audit,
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

    live_log_text: String,
    audit_lines: Vec<String>,
    console_tab: ConsoleTab,
    auto_scroll: bool,
    status_banner: Option<(String, bool)>,
    last_refresh: Instant,
}

impl CloudmakerApp {
    pub fn new(cc: &eframe::CreationContext<'_>, rt: TokioHandle) -> Result<Self> {
        configure_theme(&cc.egui_ctx);

        let config = AppConfig::load();
        let vault = Arc::new(Vault::open(&config.vault_dir)?);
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
            live_log_text: String::new(),
            audit_lines: Vec::new(),
            console_tab: ConsoleTab::LiveLogs,
            auto_scroll: true,
            status_banner: None,
            last_refresh: Instant::now() - Duration::from_secs(10),
        };
        app.push_audit(format!(
            "Vault ready at {} (active key: {})",
            app.config.vault_dir.display(),
            app.identity.key_id
        ));
        app.refresh_file_lists();
        let _ = app.write_staging_bundle();
        Ok(app)
    }

    fn push_audit(&mut self, msg: impl Into<String>) {
        let ts = Local::now().format("%H:%M:%S");
        self.audit_lines.push(format!("[{ts}] {}", msg.into()));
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
        // Ensure cert SAN matches current external_host if user edited the host box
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

        // Ensure certificate matches current configured host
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
                    // Re-bind cert if UPnP discovered a new external WAN IP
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
                        format!("UPnP warning (continuing without UPnP): {err}"),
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
                let _ = self.write_staging_bundle();
                self.set_banner(
                    format!(
                        "Listening on {addr} (mTLS 1.3 · external {}:{} · key {})",
                        self.config.external_host, self.config.port, self.identity.key_id
                    ),
                    false,
                );
            }
            Err(err) => {
                self.set_banner(format!("Failed to start listener: {err}"), true);
            }
        }
    }

    fn stop_server(&mut self) {
        if let Some(handle) = self.server_handle.take() {
            handle.stop();
            self.push_audit("Stopped mTLS 1.3 listener");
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
                        "Rotated mTLS key (new Key ID: {}). Previous cloudmaker.key files are now revoked.",
                        self.identity.key_id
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
        let was_running = self.server_handle.is_some();
        if was_running {
            self.stop_server();
        }
        match Vault::open(&new_dir) {
            Ok(new_vault) => {
                self.config.vault_dir = new_dir.clone();
                self.config.save();
                self.vault = Arc::new(new_vault);
                self.identity_path = new_dir.join(".identity.json");
                if let Ok(id) =
                    StoredIdentity::load_or_generate(&self.identity_path, &self.config.external_host)
                {
                    self.identity = id;
                }
                self.pull_counts.clear();
                self.refresh_file_lists();
                let _ = self.write_staging_bundle();
                self.set_banner(
                    format!("Switched vault directory to {}", new_dir.display()),
                    false,
                );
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
                    self.push_audit(format!("Authenticated heartbeat from {host} ({gpu}) [{peer}]"));
                    self.last_worker = Some(ConnectedWorker {
                        peer: peer.to_string(),
                        host,
                        gpu,
                        last_seen: Local::now().format("%H:%M:%S").to_string(),
                    });
                }
                ServerEvent::FilePulled { peer, path } => {
                    *self.pull_counts.entry(path.clone()).or_insert(0) += 1;
                    self.push_audit(format!("Cloud pulled in/{path} ({peer})"));
                }
                ServerEvent::UploadStarted {
                    transfer_id,
                    path,
                    total_bytes,
                } => {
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
                        self.status_banner = Some((
                            format!(
                                "Received out/{} (v{}, {})",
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
                    for line in text.lines() {
                        self.live_log_text
                            .push_str(&format!("[{stream}] {line}\n"));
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
                            format!("Failed staging '{}': {err}", path.display()),
                            true,
                        );
                    }
                }
            }
        }
        if total_staged > 0 {
            self.refresh_file_lists();
            self.set_banner(
                format!("Staged {total_staged} file(s) into IN/ for cloud download."),
                false,
            );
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

        let hovering_external_files = ctx.input(|i| !i.raw.hovered_files.is_empty());

        // ---------------------------------------------------------------------
        // Top Header & Connection Control Bar
        // ---------------------------------------------------------------------
        egui::TopBottomPanel::top("top_controls")
            .frame(
                egui::Frame::new()
                    .fill(Color32::from_rgb(20, 24, 32))
                    .inner_margin(egui::Margin::symmetric(16, 12))
                    .stroke(Stroke::new(1.0, Color32::from_rgb(42, 48, 62))),
            )
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new("CLOUDMAKER")
                            .size(18.0)
                            .strong()
                            .color(Color32::from_rgb(235, 242, 255)),
                    );
                    ui.add_space(8.0);

                    let is_running = self.server_handle.is_some();
                    let (badge_bg, badge_fg, badge_text) = if is_running {
                        (
                            Color32::from_rgb(20, 74, 50),
                            Color32::from_rgb(110, 245, 175),
                            format!("● LISTENING :{}", self.config.port),
                        )
                    } else {
                        (
                            Color32::from_rgb(45, 50, 62),
                            Color32::from_rgb(175, 182, 198),
                            "○ STOPPED".to_string(),
                        )
                    };
                    egui::Frame::new()
                        .fill(badge_bg)
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(egui::Margin::symmetric(10, 4))
                        .show(ui, |ui| {
                            ui.label(RichText::new(badge_text).strong().color(badge_fg));
                        });

                    if let Some(w) = &self.last_worker {
                        ui.add_space(6.0);
                        let worker_badge = egui::Frame::new()
                            .fill(Color32::from_rgb(26, 52, 84))
                            .corner_radius(CornerRadius::same(6))
                            .inner_margin(egui::Margin::symmetric(10, 4))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new(format!(
                                        "⚡ {} · {} (seen {})",
                                        w.host, w.gpu, w.last_seen
                                    ))
                                    .size(12.0)
                                    .color(Color32::from_rgb(155, 210, 255)),
                                );
                            });
                        worker_badge
                            .response
                            .on_hover_text(format!("Connected remote peer: {}", w.peer));
                    }
                });

                ui.add_space(8.0);

                // Network row
                ui.horizontal_wrapped(|ui| {
                    let is_running = self.server_handle.is_some();

                    ui.label(RichText::new("External IP / Host:").color(Color32::from_gray(190)));
                    ui.add_enabled(
                        !is_running,
                        egui::TextEdit::singleline(&mut self.config.external_host)
                            .desired_width(145.0),
                    );

                    ui.add_space(6.0);
                    ui.label(RichText::new("Port:").color(Color32::from_gray(190)));
                    ui.add_enabled(
                        !is_running,
                        egui::DragValue::new(&mut self.config.port).range(1024..=65535),
                    );

                    ui.add_space(6.0);
                    ui.add_enabled(
                        !is_running,
                        egui::Checkbox::new(&mut self.config.enable_upnp, "UPnP Auto-Forward"),
                    );

                    ui.add_space(10.0);
                    if is_running {
                        let btn = egui::Button::new(
                            RichText::new("■ Stop Server")
                                .strong()
                                .color(Color32::WHITE),
                        )
                        .fill(Color32::from_rgb(168, 52, 58));
                        if ui.add(btn).clicked() {
                            self.stop_server();
                        }
                    } else {
                        let btn = egui::Button::new(
                            RichText::new("▶ Start Server")
                                .strong()
                                .color(Color32::from_rgb(12, 24, 18)),
                        )
                        .fill(Color32::from_rgb(76, 214, 142));
                        if ui.add(btn).clicked() {
                            self.start_server(ctx);
                        }
                    }

                    ui.separator();

                    // Draggable Connection Bundle Chip
                    let drag_chip = ui.add(
                        egui::Button::new(
                            RichText::new("⠿ Drag cloudmaker.key + cloumalib.py")
                                .strong()
                                .color(Color32::from_rgb(225, 236, 255)),
                        )
                        .fill(Color32::from_rgb(44, 78, 134))
                        .sense(Sense::click_and_drag()),
                    );
                    if drag_chip.drag_started() {
                        match self.write_staging_bundle() {
                            Ok((key_p, py_p)) => {
                                if let Err(err) = start_external_file_drag(&[key_p, py_p]) {
                                    self.set_banner(format!("Drag-out error: {err}"), true);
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

                    if ui.button("Export Bundle...").clicked() {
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
                        .button("Copy Colab Snippet")
                        .on_hover_text("Copy ready-to-run Python bootstrap cell to clipboard")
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
                        self.set_banner("Copied Colab Python snippet to clipboard.", false);
                    }

                    if ui
                        .button(format!("↻ Rotate Key ({})", &self.identity.key_id[..8]))
                        .on_hover_text("Generate new mTLS certificates and immediately revoke old cloudmaker.key files")
                        .clicked()
                    {
                        self.rotate_key();
                    }
                });

                if let Some((msg, is_err)) = &self.status_banner {
                    ui.add_space(6.0);
                    let color = if *is_err {
                        Color32::from_rgb(255, 145, 145)
                    } else {
                        Color32::from_rgb(160, 220, 185)
                    };
                    ui.label(RichText::new(msg).size(12.0).color(color));
                }
            });

        // ---------------------------------------------------------------------
        // Bottom Drawer: Live Cloud Logs & Security Audit
        // ---------------------------------------------------------------------
        egui::TopBottomPanel::bottom("bottom_console")
            .resizable(true)
            .default_height(175.0)
            .min_height(110.0)
            .frame(
                egui::Frame::new()
                    .fill(Color32::from_rgb(16, 19, 25))
                    .inner_margin(egui::Margin::symmetric(14, 8))
                    .stroke(Stroke::new(1.0, Color32::from_rgb(42, 48, 62))),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.selectable_value(
                        &mut self.console_tab,
                        ConsoleTab::LiveLogs,
                        RichText::new("Live Cloud Logs").strong(),
                    );
                    ui.selectable_value(
                        &mut self.console_tab,
                        ConsoleTab::Audit,
                        RichText::new(format!("Security & Audit ({})", self.audit_lines.len()))
                            .strong(),
                    );

                    ui.separator();
                    ui.checkbox(&mut self.auto_scroll, "Auto-scroll");
                    if ui.small_button("Clear View").clicked() {
                        match self.console_tab {
                            ConsoleTab::LiveLogs => self.live_log_text.clear(),
                            ConsoleTab::Audit => self.audit_lines.clear(),
                        }
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("Change Vault...").clicked() {
                            if let Some(folder) = rfd::FileDialog::new()
                                .set_title("Choose Cloudmaker Vault Folder")
                                .pick_folder()
                            {
                                self.change_vault_dir(folder);
                            }
                        }
                        ui.label(
                            RichText::new(format!("Vault: {}", self.config.vault_dir.display()))
                                .size(11.5)
                                .color(Color32::from_gray(150)),
                        );
                    });
                });

                ui.add_space(4.0);
                ScrollArea::vertical()
                    .id_salt("console_scroll")
                    .auto_shrink([false, false])
                    .stick_to_bottom(self.auto_scroll)
                    .show(ui, |ui| {
                        match self.console_tab {
                            ConsoleTab::LiveLogs => {
                                if self.live_log_text.is_empty() {
                                    ui.label(
                                        RichText::new(
                                            "Waiting for remote log streams (cm.tee_stdout() or cm.log())...",
                                        )
                                        .italics()
                                        .color(Color32::from_gray(115)),
                                    );
                                } else {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&self.live_log_text)
                                                .monospace()
                                                .size(12.0)
                                                .color(Color32::from_rgb(215, 226, 240)),
                                        )
                                        .selectable(true),
                                    );
                                }
                            }
                            ConsoleTab::Audit => {
                                let joined = self.audit_lines.join("\n");
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(joined)
                                            .monospace()
                                            .size(12.0)
                                            .color(Color32::from_rgb(190, 205, 225)),
                                    )
                                    .selectable(true),
                                );
                            }
                        }
                    });
            });

        // ---------------------------------------------------------------------
        // Central Two-Column Dropbox View (`IN` | `OUT`)
        // ---------------------------------------------------------------------
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(Color32::from_rgb(24, 28, 37))
                    .inner_margin(egui::Margin::symmetric(16, 14)),
            )
            .show(ctx, |ui| {
                let avail_h = ui.available_height();
                ui.columns(2, |cols| {
                    // =========================================================
                    // LEFT COLUMN: IN/ (Staged Packages -> Cloud Reads Only)
                    // =========================================================
                    let in_border = if hovering_external_files {
                        Stroke::new(2.0, Color32::from_rgb(90, 195, 255))
                    } else {
                        Stroke::new(1.0, Color32::from_rgb(48, 56, 72))
                    };
                    egui::Frame::new()
                        .fill(Color32::from_rgb(19, 23, 31))
                        .corner_radius(CornerRadius::same(10))
                        .stroke(in_border)
                        .inner_margin(egui::Margin::same(12))
                        .show(&mut cols[0], |ui| {
                            ui.set_min_height(avail_h - 28.0);
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("📥 IN — Staged for Cloud")
                                        .size(15.0)
                                        .strong()
                                        .color(Color32::from_rgb(140, 210, 255)),
                                );
                                ui.label(
                                    RichText::new("(Cloud Read-Only)")
                                        .size(12.0)
                                        .color(Color32::from_gray(145)),
                                );
                            });

                            ui.add_space(6.0);
                            ui.horizontal_wrapped(|ui| {
                                if ui.button("+ Add Files").clicked() {
                                    if let Some(files) = rfd::FileDialog::new()
                                        .set_title("Stage Files into IN/")
                                        .pick_files()
                                    {
                                        let mut count = 0usize;
                                        for f in files {
                                            if let Ok(c) = self.vault.stage_local_path_to_in(&f) {
                                                count += c.len();
                                            }
                                        }
                                        self.refresh_file_lists();
                                        if count > 0 {
                                            self.set_banner(
                                                format!("Staged {count} file(s) into IN/."),
                                                false,
                                            );
                                        }
                                    }
                                }
                                if ui.button("+ Add Folder").clicked() {
                                    if let Some(dir) = rfd::FileDialog::new()
                                        .set_title("Stage Folder into IN/")
                                        .pick_folder()
                                    {
                                        match self.vault.stage_local_path_to_in(&dir) {
                                            Ok(c) => {
                                                self.refresh_file_lists();
                                                self.set_banner(
                                                    format!(
                                                        "Staged folder ({} file(s)) into IN/.",
                                                        c.len()
                                                    ),
                                                    false,
                                                );
                                            }
                                            Err(err) => self
                                                .set_banner(format!("Stage error: {err}"), true),
                                        }
                                    }
                                }
                                if ui.button("Open Folder").clicked() {
                                    reveal_in_explorer(self.vault.in_dir());
                                }
                                if ui.button("Refresh").clicked() {
                                    self.refresh_file_lists();
                                }
                            });

                            ui.add_space(8.0);
                            ui.separator();
                            ui.add_space(6.0);

                            if hovering_external_files {
                                egui::Frame::new()
                                    .fill(Color32::from_rgb(24, 58, 92))
                                    .corner_radius(CornerRadius::same(8))
                                    .inner_margin(egui::Margin::same(12))
                                    .show(ui, |ui| {
                                        ui.label(
                                            RichText::new(
                                                "⬇ Release mouse to stage dropped files into IN/",
                                            )
                                            .strong()
                                            .color(Color32::from_rgb(170, 230, 255)),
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
                                                RichText::new("Drop packages, wheels, or datasets here")
                                                    .size(14.0)
                                                    .color(Color32::from_gray(145)),
                                            );
                                            ui.add_space(4.0);
                                            ui.label(
                                                RichText::new(
                                                    "Your cloud machine can pull these with cm.pull_all()",
                                                )
                                                .size(12.0)
                                                .color(Color32::from_gray(110)),
                                            );
                                        });
                                    } else {
                                        for entry in &in_snapshot {
                                            let pulls = self
                                                .pull_counts
                                                .get(&entry.path)
                                                .copied()
                                                .unwrap_or(0);
                                            if let Some(rm) =
                                                render_in_file_row(ui, entry, pulls)
                                            {
                                                path_to_remove = Some(rm);
                                            }
                                            ui.add_space(4.0);
                                        }
                                    }
                                });

                            if let Some(rm_path) = path_to_remove {
                                if std::fs::remove_file(&rm_path).is_ok() {
                                    self.refresh_file_lists();
                                    self.push_audit(format!(
                                        "Removed local staged file {}",
                                        rm_path.display()
                                    ));
                                }
                            }
                        });

                    // =========================================================
                    // RIGHT COLUMN: OUT/ (Cloud Writes Only · Versioned · Drag Out)
                    // =========================================================
                    egui::Frame::new()
                        .fill(Color32::from_rgb(19, 23, 31))
                        .corner_radius(CornerRadius::same(10))
                        .stroke(Stroke::new(1.0, Color32::from_rgb(48, 56, 72)))
                        .inner_margin(egui::Margin::same(12))
                        .show(&mut cols[1], |ui| {
                            ui.set_min_height(avail_h - 28.0);
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("📤 OUT — Results from Cloud")
                                        .size(15.0)
                                        .strong()
                                        .color(Color32::from_rgb(130, 240, 185)),
                                );
                                ui.label(
                                    RichText::new("(Write-Only · Versioned · No Delete)")
                                        .size(12.0)
                                        .color(Color32::from_gray(145)),
                                );
                            });

                            ui.add_space(6.0);
                            ui.horizontal_wrapped(|ui| {
                                if ui.button("Open Folder").clicked() {
                                    reveal_in_explorer(self.vault.out_dir());
                                }
                                if ui.button("Refresh").clicked() {
                                    self.refresh_file_lists();
                                }
                                ui.label(
                                    RichText::new("Drag any file row out to Desktop / Explorer")
                                        .size(12.0)
                                        .color(Color32::from_gray(135)),
                                );
                            });

                            ui.add_space(8.0);
                            ui.separator();
                            ui.add_space(6.0);

                            // Live in-flight uploads
                            if !self.active_uploads.is_empty() {
                                for up in self.active_uploads.values() {
                                    egui::Frame::new()
                                        .fill(Color32::from_rgb(24, 52, 42))
                                        .corner_radius(CornerRadius::same(6))
                                        .inner_margin(egui::Margin::symmetric(10, 6))
                                        .show(ui, |ui| {
                                            let progress_label = match up.total_bytes {
                                                Some(tot) if tot > 0 => format!(
                                                    "⬆ Receiving {} — {} / {}",
                                                    up.path,
                                                    format_bytes(up.bytes_received),
                                                    format_bytes(tot)
                                                ),
                                                _ => format!(
                                                    "⬆ Receiving {} — {}",
                                                    up.path,
                                                    format_bytes(up.bytes_received)
                                                ),
                                            };
                                            ui.label(
                                                RichText::new(progress_label)
                                                    .size(12.0)
                                                    .color(Color32::from_rgb(155, 245, 195)),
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
                                    ui.add_space(4.0);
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
                                                RichText::new("No cloud results received yet")
                                                    .size(14.0)
                                                    .color(Color32::from_gray(145)),
                                            );
                                            ui.add_space(4.0);
                                            ui.label(
                                                RichText::new(
                                                    "Checkpoints & logs pushed via cm.push() or cm.watch_dir() appear here",
                                                )
                                                .size(12.0)
                                                .color(Color32::from_gray(110)),
                                            );
                                        });
                                    } else {
                                        for entry in &out_snapshot {
                                            if let Err(err) = render_out_file_row(ui, entry) {
                                                drag_err = Some(err.to_string());
                                            }
                                            ui.add_space(4.0);
                                        }
                                    }
                                });

                            if let Some(err) = drag_err {
                                self.set_banner(format!("Drag-out failed: {err}"), true);
                            }
                        });
                });
            });
    }
}

fn render_in_file_row(ui: &mut egui::Ui, entry: &FileEntry, pulls: u32) -> Option<PathBuf> {
    let mut remove_target = None;
    egui::Frame::new()
        .fill(Color32::from_rgb(28, 33, 44))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(egui::Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let drag_btn = ui.add(
                    egui::Label::new(
                        RichText::new(format!("⠿ {}", entry.path))
                            .strong()
                            .color(Color32::from_rgb(225, 232, 245)),
                    )
                    .sense(Sense::click_and_drag()),
                );
                if drag_btn.drag_started() {
                    let _ = start_external_file_drag(std::slice::from_ref(&entry.full_path));
                } else if drag_btn.double_clicked() {
                    reveal_in_explorer(&entry.full_path);
                }
                drag_btn.on_hover_text("Drag out to Explorer, or double-click to reveal on disk");

                if pulls > 0 {
                    ui.label(
                        RichText::new(format!("pulled {pulls}×"))
                            .size(11.0)
                            .color(Color32::from_rgb(120, 210, 255)),
                    );
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .small_button("×")
                        .on_hover_text("Remove from local IN/ staging folder")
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
                        .size(11.5)
                        .color(Color32::from_gray(145)),
                    );
                });
            });
        });
    remove_target
}

fn render_out_file_row(ui: &mut egui::Ui, entry: &FileEntry) -> Result<()> {
    let mut drag_result = Ok(());
    let frame_resp = egui::Frame::new()
        .fill(Color32::from_rgb(28, 33, 44))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(egui::Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let drag_label = ui.add(
                    egui::Label::new(
                        RichText::new(format!("⠿ {}", entry.path))
                            .strong()
                            .color(Color32::from_rgb(225, 238, 230)),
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
                    .on_hover_text("Drag file directly out to Desktop/Explorer, or double-click to reveal");

                if entry.version > 1 {
                    egui::Frame::new()
                        .fill(Color32::from_rgb(76, 56, 20))
                        .corner_radius(CornerRadius::same(4))
                        .inner_margin(egui::Margin::symmetric(6, 2))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(format!("v{}", entry.version))
                                    .size(11.0)
                                    .strong()
                                    .color(Color32::from_rgb(255, 212, 115)),
                            );
                        });
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!(
                            "{} · {}",
                            format_bytes(entry.size),
                            format_mtime(entry.mtime_ms)
                        ))
                        .size(11.5)
                        .color(Color32::from_gray(148)),
                    );
                });
            });
        });

    let _ = frame_resp;
    drag_result
}

fn configure_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = Color32::from_rgb(20, 24, 32);
    visuals.panel_fill = Color32::from_rgb(24, 28, 37);
    ctx.set_visuals(visuals);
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
