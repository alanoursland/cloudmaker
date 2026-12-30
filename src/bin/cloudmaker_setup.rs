#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(not(windows))]
fn main() {
    eprintln!(
        "cloudmaker-setup is the Windows installer target. For macOS/Linux packages, use scripts/package-macos.sh or scripts/package-linux.sh."
    );
}

#[cfg(windows)]
fn main() -> anyhow::Result<()> {
    win_setup::run()
}

#[cfg(windows)]
mod win_setup {
    use std::fs;
    use std::io::Read;
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::Arc;

    use anyhow::{Context, Result, bail};
    use eframe::egui::{self, Color32, CornerRadius, RichText, Stroke};
    use flate2::read::GzDecoder;
    use windows::Win32::Foundation::TRUE;
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize, IPersistFile,
    };
    use windows::Win32::UI::Shell::{
        IShellLinkW, SHCNE_ASSOCCHANGED, SHCNE_UPDATEITEM, SHCNF_IDLIST, SHCNF_PATHW,
        SHChangeNotify, ShellLink,
    };
    use windows_core::{HSTRING, Interface, PCWSTR};

    const APP_NAME: &str = "Cloudmaker";
    const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
    const UNINSTALL_REG_KEY: &str =
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\Cloudmaker";
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    /// Gzip-compressed `cloudmaker.exe` injected at build time via `CLOUDMAKER_PAYLOAD_GZ`.
    const PAYLOAD_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/cloudmaker_payload.gz"));
    const EMBEDDED_README: &str = include_str!("../../README.md");
    const EMBEDDED_ICO: &[u8] = include_bytes!("../../assets/cloudmaker.ico");

    #[derive(Debug, Clone)]
    struct CliOptions {
        uninstall: bool,
        silent: bool,
        install_dir: Option<PathBuf>,
        no_shortcuts: bool,
        no_registry: bool,
        remove_config: bool,
    }

    impl CliOptions {
        fn parse() -> Self {
            let exe_is_uninstaller = std::env::current_exe()
                .ok()
                .and_then(|p| {
                    p.file_stem()
                        .map(|s| s.to_string_lossy().to_ascii_lowercase())
                })
                .is_some_and(|stem| stem.contains("uninstall"));

            let mut opts = Self {
                uninstall: exe_is_uninstaller,
                silent: false,
                install_dir: None,
                no_shortcuts: false,
                no_registry: false,
                remove_config: false,
            };

            let mut args = std::env::args().skip(1);
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--uninstall" | "/uninstall" => opts.uninstall = true,
                    "--silent" | "--quiet" | "/S" | "/quiet" => opts.silent = true,
                    "--no-shortcuts" => opts.no_shortcuts = true,
                    "--no-registry" => opts.no_registry = true,
                    "--remove-config" => opts.remove_config = true,
                    "--dir" => {
                        if let Some(d) = args.next() {
                            opts.install_dir = Some(PathBuf::from(d));
                        }
                    }
                    _ => {}
                }
            }
            opts
        }
    }

    pub fn run() -> Result<()> {
        let cli = CliOptions::parse();
        let default_dir = cli.install_dir.clone().unwrap_or_else(|| {
            if cli.uninstall {
                std::env::current_exe()
                    .ok()
                    .and_then(|p| p.parent().map(Path::to_path_buf))
                    .unwrap_or_else(default_install_dir)
            } else {
                default_install_dir()
            }
        });

        if cli.silent {
            if cli.uninstall {
                perform_uninstall(&default_dir, !cli.no_shortcuts, !cli.no_registry, cli.remove_config)?;
            } else {
                perform_install(
                    &default_dir,
                    !cli.no_shortcuts,
                    !cli.no_shortcuts,
                    !cli.no_registry,
                )?;
            }
            return Ok(());
        }

        let title = if cli.uninstall {
            format!("Uninstall {APP_NAME}")
        } else {
            format!("Install {APP_NAME} {APP_VERSION}")
        };

        let native_options = eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default()
                .with_title(title)
                .with_inner_size([540.0, 390.0])
                .with_min_inner_size([500.0, 360.0])
                .with_resizable(false)
                .with_icon(Arc::new(cloudmaker::win_drag::load_app_icon())),
            ..Default::default()
        };

        let app = SetupGuiApp::new(cli.uninstall, default_dir);
        eframe::run_native(
            "Cloudmaker Setup",
            native_options,
            Box::new(move |cc| {
                let mut visuals = egui::Visuals::dark();
                visuals.window_fill = Color32::from_rgb(20, 24, 32);
                visuals.panel_fill = Color32::from_rgb(22, 26, 35);
                cc.egui_ctx.set_visuals(visuals);
                Ok(Box::new(app))
            }),
        )
        .map_err(|e| anyhow::anyhow!("Setup UI error: {e}"))?;

        Ok(())
    }

    fn default_install_dir() -> PathBuf {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            return PathBuf::from(local).join("Programs").join("Cloudmaker");
        }
        cloudmaker::win_drag::user_home_dir()
            .join("AppData")
            .join("Local")
            .join("Programs")
            .join("Cloudmaker")
    }

    fn start_menu_shortcut_path() -> Option<PathBuf> {
        let appdata = std::env::var("APPDATA").ok()?;
        Some(
            PathBuf::from(appdata)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Cloudmaker.lnk"),
        )
    }

    fn desktop_shortcut_path() -> PathBuf {
        cloudmaker::win_drag::user_home_dir()
            .join("Desktop")
            .join("Cloudmaker.lnk")
    }

    fn perform_install(
        install_dir: &Path,
        create_start_menu: bool,
        create_desktop: bool,
        write_registry: bool,
    ) -> Result<PathBuf> {
        if PAYLOAD_GZ.is_empty() {
            bail!(
                "This setup binary was compiled without an embedded payload. Build via scripts/build-installer.ps1."
            );
        }

        fs::create_dir_all(install_dir)
            .with_context(|| format!("Failed creating {}", install_dir.display()))?;

        // Decompress embedded `cloudmaker.exe`
        let mut decoder = GzDecoder::new(PAYLOAD_GZ);
        let mut exe_bytes = Vec::with_capacity(10 * 1024 * 1024);
        decoder
            .read_to_end(&mut exe_bytes)
            .context("Failed decompressing embedded cloudmaker.exe payload")?;

        let target_exe = install_dir.join("cloudmaker.exe");
        fs::write(&target_exe, &exe_bytes).with_context(|| {
            format!(
                "Failed writing {} (close Cloudmaker if it is currently running)",
                target_exe.display()
            )
        })?;

        let _ = fs::write(install_dir.join("README.md"), EMBEDDED_README);
        let ico_file = install_dir.join("cloudmaker.ico");
        let icon_source: &Path = if fs::write(&ico_file, EMBEDDED_ICO).is_ok() && ico_file.exists()
        {
            &ico_file
        } else {
            &target_exe
        };

        // Copy running setup executable as `uninstall.exe`
        let uninstaller_exe = install_dir.join("uninstall.exe");
        if let Ok(self_exe) = std::env::current_exe()
            && self_exe != uninstaller_exe
        {
            let _ = fs::copy(&self_exe, &uninstaller_exe);
        }

        if create_start_menu
            && let Some(sm_lnk) = start_menu_shortcut_path()
        {
            if let Some(parent) = sm_lnk.parent() {
                let _ = fs::create_dir_all(parent);
            }
            create_windows_shortcut(
                &sm_lnk,
                &target_exe,
                icon_source,
                install_dir,
                "Cloudmaker — Secure Cloud Compute Vault",
            )?;
            notify_shell_item_updated(&sm_lnk);
        }

        if create_desktop {
            let desk_lnk = desktop_shortcut_path();
            if desk_lnk.parent().is_some_and(|p| p.exists()) {
                create_windows_shortcut(
                    &desk_lnk,
                    &target_exe,
                    icon_source,
                    install_dir,
                    "Cloudmaker — Secure Cloud Compute Vault",
                )?;
                notify_shell_item_updated(&desk_lnk);
            }
        }

        if write_registry {
            let size_kb = (exe_bytes.len() / 1024) as u32;
            register_uninstaller(install_dir, icon_source, &uninstaller_exe, size_kb)?;
        }

        notify_shell_item_updated(&target_exe);
        refresh_windows_icon_cache();
        Ok(target_exe)
    }

    fn perform_uninstall(
        install_dir: &Path,
        remove_shortcuts: bool,
        remove_registry: bool,
        remove_config: bool,
    ) -> Result<()> {
        if remove_shortcuts {
            if let Some(sm_lnk) = start_menu_shortcut_path() {
                let _ = fs::remove_file(sm_lnk);
            }
            let _ = fs::remove_file(desktop_shortcut_path());
        }

        if remove_registry {
            let _ = Command::new("reg.exe")
                .args(["delete", UNINSTALL_REG_KEY, "/f"])
                .creation_flags(CREATE_NO_WINDOW)
                .status();
        }

        if remove_config {
            let cfg_dir = cloudmaker::win_drag::default_config_dir();
            if cfg_dir.exists() {
                let _ = fs::remove_dir_all(cfg_dir);
            }
        }

        let app_exe = install_dir.join("cloudmaker.exe");
        if app_exe.exists() {
            fs::remove_file(&app_exe).with_context(|| {
                format!(
                    "Could not delete {} — please close Cloudmaker first",
                    app_exe.display()
                )
            })?;
        }
        let _ = fs::remove_file(install_dir.join("README.md"));
        let _ = fs::remove_file(install_dir.join("cloudmaker.ico"));

        let uninstaller_exe = install_dir.join("uninstall.exe");
        let self_exe = std::env::current_exe().ok();
        let running_from_install_dir = self_exe
            .as_ref()
            .and_then(|s| fs::canonicalize(s).ok())
            .zip(fs::canonicalize(&uninstaller_exe).ok())
            .is_some_and(|(a, b)| a == b);

        if running_from_install_dir {
            // Schedule delayed cleanup after this uninstaller process exits
            let cmd_line = format!(
                "ping 127.0.0.1 -n 2 > nul & del /f /q \"{}\" & rmdir \"{}\"",
                uninstaller_exe.display(),
                install_dir.display()
            );
            let _ = Command::new("cmd.exe")
                .args(["/C", &cmd_line])
                .creation_flags(CREATE_NO_WINDOW)
                .spawn();
        } else {
            let _ = fs::remove_file(&uninstaller_exe);
            let _ = fs::remove_dir(install_dir);
        }

        refresh_windows_icon_cache();
        Ok(())
    }

    fn refresh_windows_icon_cache() {
        unsafe {
            SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, None, None);
        }
    }

    fn notify_shell_item_updated(path: &Path) {
        let wide = HSTRING::from(path.as_os_str());
        unsafe {
            SHChangeNotify(
                SHCNE_UPDATEITEM,
                SHCNF_PATHW,
                Some(wide.as_ptr().cast()),
                None,
            );
        }
    }

    fn create_windows_shortcut(
        lnk_path: &Path,
        target_exe: &Path,
        icon_path: &Path,
        working_dir: &Path,
        description: &str,
    ) -> Result<()> {
        unsafe {
            let co_hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            let should_uninit = co_hr.is_ok();

            let res: Result<()> = (|| {
                let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)
                    .context("CoCreateInstance(ShellLink) failed")?;

                let target_w = HSTRING::from(target_exe.as_os_str());
                let icon_w = HSTRING::from(icon_path.as_os_str());
                let work_w = HSTRING::from(working_dir.as_os_str());
                let desc_w = HSTRING::from(description);
                let lnk_w = HSTRING::from(lnk_path.as_os_str());

                link.SetPath(PCWSTR(target_w.as_ptr()))?;
                link.SetWorkingDirectory(PCWSTR(work_w.as_ptr()))?;
                link.SetDescription(PCWSTR(desc_w.as_ptr()))?;
                link.SetIconLocation(PCWSTR(icon_w.as_ptr()), 0)?;

                let persist: IPersistFile = link.cast()?;
                persist.Save(PCWSTR(lnk_w.as_ptr()), TRUE)?;
                Ok(())
            })();

            if should_uninit {
                CoUninitialize();
            }
            res
        }
    }

    fn register_uninstaller(
        install_dir: &Path,
        icon_path: &Path,
        uninstaller_exe: &Path,
        size_kb: u32,
    ) -> Result<()> {
        let uninstall_cmd = format!("\"{}\" --uninstall", uninstaller_exe.display());
        let quiet_cmd = format!("\"{}\" --uninstall --quiet", uninstaller_exe.display());
        let icon_spec = format!("{},0", icon_path.display());
        let dir_str = install_dir.to_string_lossy().into_owned();

        let str_values = [
            ("DisplayName", APP_NAME),
            ("DisplayVersion", APP_VERSION),
            ("Publisher", APP_NAME),
            ("InstallLocation", &dir_str),
            ("DisplayIcon", &icon_spec),
            ("UninstallString", &uninstall_cmd),
            ("QuietUninstallString", &quiet_cmd),
        ];

        for (name, val) in str_values {
            reg_add(name, "REG_SZ", val)?;
        }
        reg_add("NoModify", "REG_DWORD", "1")?;
        reg_add("NoRepair", "REG_DWORD", "1")?;
        reg_add("EstimatedSize", "REG_DWORD", &size_kb.to_string())?;
        Ok(())
    }

    fn reg_add(value_name: &str, reg_type: &str, data: &str) -> Result<()> {
        let status = Command::new("reg.exe")
            .args([
                "add",
                UNINSTALL_REG_KEY,
                "/v",
                value_name,
                "/t",
                reg_type,
                "/d",
                data,
                "/f",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .context("failed invoking reg.exe")?;
        if !status.success() {
            bail!("reg.exe failed writing {value_name}");
        }
        Ok(())
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum StepState {
        Configure,
        DoneInstall(PathBuf),
        DoneUninstall,
    }

    struct SetupGuiApp {
        uninstall_mode: bool,
        install_dir_text: String,
        create_start_menu: bool,
        create_desktop: bool,
        remove_config: bool,
        launch_after: bool,
        step: StepState,
        error_msg: Option<String>,
    }

    impl SetupGuiApp {
        fn new(uninstall_mode: bool, default_dir: PathBuf) -> Self {
            Self {
                uninstall_mode,
                install_dir_text: default_dir.to_string_lossy().into_owned(),
                create_start_menu: true,
                create_desktop: true,
                remove_config: false,
                launch_after: true,
                step: StepState::Configure,
                error_msg: None,
            }
        }
    }

    impl eframe::App for SetupGuiApp {
        fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
            egui::CentralPanel::default()
                .frame(
                    egui::Frame::new()
                        .fill(Color32::from_rgb(22, 26, 35))
                        .inner_margin(egui::Margin::symmetric(24, 22)),
                )
                .show(ctx, |ui| {
                    ui.label(
                        RichText::new(if self.uninstall_mode {
                            format!("Uninstall {APP_NAME}")
                        } else {
                            format!("{APP_NAME} {APP_VERSION} Setup")
                        })
                        .size(21.0)
                        .strong()
                        .color(Color32::from_rgb(235, 242, 255)),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(
                            "Secure Mutual-TLS 1.3 file & log vault for Google Colab and cloud GPU compute",
                        )
                        .size(12.5)
                        .color(Color32::from_gray(165)),
                    );
                    ui.add_space(14.0);
                    ui.separator();
                    ui.add_space(14.0);

                    match self.step.clone() {
                        StepState::Configure if !self.uninstall_mode => {
                            ui.label(
                                RichText::new("Install Location (Per-User, no Admin required):")
                                    .strong()
                                    .color(Color32::from_gray(215)),
                            );
                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.install_dir_text)
                                        .desired_width(390.0),
                                );
                                if ui.button("Browse...").clicked()
                                    && let Some(dir) = rfd::FileDialog::new()
                                        .set_title("Select Cloudmaker Install Folder")
                                        .pick_folder()
                                {
                                    self.install_dir_text = dir.to_string_lossy().into_owned();
                                }
                            });

                            ui.add_space(14.0);
                            ui.checkbox(
                                &mut self.create_start_menu,
                                "Create Start Menu shortcut",
                            );
                            ui.add_space(4.0);
                            ui.checkbox(&mut self.create_desktop, "Create Desktop shortcut");

                            ui.add_space(12.0);
                            egui::Frame::new()
                                .fill(Color32::from_rgb(17, 20, 27))
                                .corner_radius(CornerRadius::same(8))
                                .stroke(Stroke::new(1.0, Color32::from_rgb(44, 52, 68)))
                                .inner_margin(egui::Margin::same(10))
                                .show(ui, |ui| {
                                    let vault = cloudmaker::win_drag::default_vault_dir();
                                    ui.label(
                                        RichText::new(format!(
                                            "Default Vault Folder: {} (configurable inside app)",
                                            vault.display()
                                        ))
                                        .size(11.5)
                                        .color(Color32::from_gray(165)),
                                    );
                                });

                            if let Some(err) = &self.error_msg {
                                ui.add_space(10.0);
                                ui.label(
                                    RichText::new(err)
                                        .size(12.0)
                                        .color(Color32::from_rgb(255, 135, 135)),
                                );
                            }

                            ui.with_layout(
                                egui::Layout::bottom_up(egui::Align::RIGHT),
                                |ui| {
                                    ui.horizontal(|ui| {
                                        let install_btn = egui::Button::new(
                                            RichText::new("  Install Cloudmaker  ")
                                                .strong()
                                                .size(14.0)
                                                .color(Color32::from_rgb(12, 24, 18)),
                                        )
                                        .fill(Color32::from_rgb(76, 214, 142));

                                        if ui.add(install_btn).clicked() {
                                            let dir = PathBuf::from(self.install_dir_text.trim());
                                            match perform_install(
                                                &dir,
                                                self.create_start_menu,
                                                self.create_desktop,
                                                true,
                                            ) {
                                                Ok(exe) => {
                                                    self.error_msg = None;
                                                    self.step = StepState::DoneInstall(exe);
                                                }
                                                Err(e) => self.error_msg = Some(e.to_string()),
                                            }
                                        }
                                        if ui.button("Cancel").clicked() {
                                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                                        }
                                    });
                                },
                            );
                        }

                        StepState::Configure => {
                            ui.label(
                                RichText::new(format!(
                                    "Remove {APP_NAME} from {}?",
                                    self.install_dir_text
                                ))
                                .size(14.0)
                                .color(Color32::from_gray(225)),
                            );
                            ui.add_space(12.0);
                            ui.checkbox(
                                &mut self.remove_config,
                                "Also delete saved settings (%APPDATA%\\Cloudmaker)",
                            );
                            ui.add_space(10.0);
                            ui.label(
                                RichText::new(
                                    "Note: Your CloudmakerVault files (in/ and out/ results) are never deleted by the uninstaller.",
                                )
                                .size(12.0)
                                .color(Color32::from_rgb(150, 215, 180)),
                            );

                            if let Some(err) = &self.error_msg {
                                ui.add_space(10.0);
                                ui.label(
                                    RichText::new(err)
                                        .size(12.0)
                                        .color(Color32::from_rgb(255, 135, 135)),
                                );
                            }

                            ui.with_layout(
                                egui::Layout::bottom_up(egui::Align::RIGHT),
                                |ui| {
                                    ui.horizontal(|ui| {
                                        let btn = egui::Button::new(
                                            RichText::new("  Uninstall  ")
                                                .strong()
                                                .color(Color32::WHITE),
                                        )
                                        .fill(Color32::from_rgb(176, 56, 60));

                                        if ui.add(btn).clicked() {
                                            let dir = PathBuf::from(self.install_dir_text.trim());
                                            match perform_uninstall(
                                                &dir,
                                                true,
                                                true,
                                                self.remove_config,
                                            ) {
                                                Ok(()) => {
                                                    self.error_msg = None;
                                                    self.step = StepState::DoneUninstall;
                                                }
                                                Err(e) => self.error_msg = Some(e.to_string()),
                                            }
                                        }
                                        if ui.button("Cancel").clicked() {
                                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                                        }
                                    });
                                },
                            );
                        }

                        StepState::DoneInstall(installed_exe) => {
                            ui.label(
                                RichText::new("✓ Cloudmaker has been installed!")
                                    .size(16.0)
                                    .strong()
                                    .color(Color32::from_rgb(110, 240, 170)),
                            );
                            ui.add_space(10.0);
                            ui.label(
                                RichText::new(format!(
                                    "Installed to: {}",
                                    installed_exe.display()
                                ))
                                .size(12.5)
                                .color(Color32::from_gray(200)),
                            );
                            ui.add_space(14.0);
                            ui.checkbox(&mut self.launch_after, "Launch Cloudmaker now");

                            ui.with_layout(
                                egui::Layout::bottom_up(egui::Align::RIGHT),
                                |ui| {
                                    let btn = egui::Button::new(
                                        RichText::new("  Finish  ")
                                            .strong()
                                            .size(14.0)
                                            .color(Color32::from_rgb(12, 24, 18)),
                                    )
                                    .fill(Color32::from_rgb(76, 214, 142));

                                    if ui.add(btn).clicked() {
                                        if self.launch_after {
                                            let _ = Command::new(&installed_exe).spawn();
                                        }
                                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                                    }
                                },
                            );
                        }

                        StepState::DoneUninstall => {
                            ui.label(
                                RichText::new("✓ Cloudmaker has been uninstalled.")
                                    .size(16.0)
                                    .strong()
                                    .color(Color32::from_rgb(155, 215, 255)),
                            );
                            ui.add_space(8.0);
                            ui.label(
                                RichText::new("Your CloudmakerVault folder was left intact.")
                                    .color(Color32::from_gray(185)),
                            );

                            ui.with_layout(
                                egui::Layout::bottom_up(egui::Align::RIGHT),
                                |ui| {
                                    if ui.button("  Close  ").clicked() {
                                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                                    }
                                },
                            );
                        }
                    }
                });
        }
    }
}
