use std::path::{Path, PathBuf};

use anyhow::Result;

/// Initiates a native OS file drag-and-drop operation (`CF_HDROP` / `IDataObject` on Windows).
/// On macOS and Linux (where winit doesn't yet expose cross-desktop outbound drag sources),
/// reveals the selected file directly in Finder / the desktop file manager for easy dragging.
#[cfg(windows)]
pub fn start_external_file_drag(paths: &[PathBuf]) -> Result<()> {
    use windows::Win32::Foundation::HWND;
    use windows::Win32::System::Com::IDataObject;
    use windows::Win32::System::Ole::{
        DROPEFFECT_COPY, IDropSource, OleInitialize, OleUninitialize,
    };
    use windows::Win32::UI::Shell::Common::ITEMIDLIST;
    use windows::Win32::UI::Shell::{ILCreateFromPathW, ILFree, SHCreateDataObject, SHDoDragDrop};
    use windows_core::{HSTRING, PCWSTR};

    if paths.is_empty() {
        return Ok(());
    }

    let mut canonical_paths = Vec::with_capacity(paths.len());
    for p in paths {
        if p.exists() {
            // Strip `\\?\` extended-length prefix from canonicalize() because ILCreateFromPathW expects standard Win32 paths
            let clean = match std::fs::canonicalize(p) {
                Ok(c) => {
                    let s = c.to_string_lossy().into_owned();
                    PathBuf::from(s.strip_prefix(r"\\?\").unwrap_or(&s))
                }
                Err(_) => p.clone(),
            };
            canonical_paths.push(clean);
        }
    }
    if canonical_paths.is_empty() {
        anyhow::bail!("no existing files to drag");
    }

    unsafe {
        let ole_init = OleInitialize(None);
        let should_uninit = ole_init.is_ok();

        struct PidlGuard(Vec<*mut ITEMIDLIST>);
        impl Drop for PidlGuard {
            fn drop(&mut self) {
                unsafe {
                    for &pidl in &self.0 {
                        if !pidl.is_null() {
                            ILFree(Some(pidl as *const ITEMIDLIST));
                        }
                    }
                }
            }
        }

        let mut pidl_guard = PidlGuard(Vec::with_capacity(canonical_paths.len()));
        for path in &canonical_paths {
            let wide = HSTRING::from(path.as_os_str());
            let pidl = ILCreateFromPathW(PCWSTR(wide.as_ptr()));
            if pidl.is_null() {
                if should_uninit {
                    OleUninitialize();
                }
                anyhow::bail!("ILCreateFromPathW failed for {}", path.display());
            }
            pidl_guard.0.push(pidl);
        }

        let const_pidls: Vec<*const ITEMIDLIST> =
            pidl_guard.0.iter().map(|&p| p as *const ITEMIDLIST).collect();

        let data_obj: IDataObject =
            match SHCreateDataObject(None, Some(&const_pidls), None::<&IDataObject>) {
                Ok(obj) => obj,
                Err(err) => {
                    if should_uninit {
                        OleUninitialize();
                    }
                    anyhow::bail!("SHCreateDataObject failed: {err}");
                }
            };

        let _ = SHDoDragDrop(
            HWND::default(),
            &data_obj,
            None::<&IDropSource>,
            DROPEFFECT_COPY,
        );

        drop(data_obj);
        drop(pidl_guard);
        if should_uninit {
            OleUninitialize();
        }
    }

    Ok(())
}

#[cfg(not(windows))]
pub fn start_external_file_drag(paths: &[PathBuf]) -> Result<()> {
    if let Some(first) = paths.first() {
        reveal_in_explorer(first);
    }
    Ok(())
}

/// Opens a directory or highlights a file in the native OS file manager
/// (Windows Explorer, macOS Finder, or Linux XDG File Manager).
pub fn reveal_in_explorer(path: &Path) {
    #[cfg(windows)]
    {
        if path.is_file() {
            let _ = std::process::Command::new("explorer.exe")
                .arg(format!("/select,{}", path.display()))
                .spawn();
        } else {
            let _ = std::process::Command::new("explorer.exe")
                .arg(path)
                .spawn();
        }
    }

    #[cfg(target_os = "macos")]
    {
        if path.is_file() {
            let _ = std::process::Command::new("open")
                .arg("-R")
                .arg(path)
                .spawn();
        } else {
            let _ = std::process::Command::new("open").arg(path).spawn();
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let dir = if path.is_file() {
            path.parent().unwrap_or(path)
        } else {
            path
        };
        let _ = std::process::Command::new("xdg-open").arg(dir).spawn();
    }
}

/// Returns the user's home directory across Windows, macOS, and Linux.
pub fn user_home_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(profile) = std::env::var("USERPROFILE") {
            return PathBuf::from(profile);
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home);
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

/// Returns the standard per-OS user configuration directory for Cloudmaker:
/// - Windows: `%APPDATA%\Cloudmaker`
/// - macOS: `~/Library/Application Support/Cloudmaker`
/// - Linux: `$XDG_CONFIG_HOME/cloudmaker` (or `~/.config/cloudmaker`)
pub fn default_config_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            return PathBuf::from(appdata).join("Cloudmaker");
        }
        user_home_dir()
            .join("AppData")
            .join("Roaming")
            .join("Cloudmaker")
    }

    #[cfg(target_os = "macos")]
    {
        user_home_dir()
            .join("Library")
            .join("Application Support")
            .join("Cloudmaker")
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            if !xdg.trim().is_empty() {
                return PathBuf::from(xdg).join("cloudmaker");
            }
        }
        user_home_dir().join(".config").join("cloudmaker")
    }
}

/// Returns the default user vault folder (`~/CloudmakerVault` on Windows, macOS, and Linux).
pub fn default_vault_dir() -> PathBuf {
    user_home_dir().join("CloudmakerVault")
}

/// Loads the embedded 64x64 RGBA Cloudmaker window icon.
pub fn load_app_icon() -> eframe::egui::IconData {
    const RGBA: &[u8] = include_bytes!("../assets/cloudmaker_64.rgba");
    eframe::egui::IconData {
        rgba: RGBA.to_vec(),
        width: 64,
        height: 64,
    }
}
