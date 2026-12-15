#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use anyhow::Result;
use cloudmaker::ui::CloudmakerApp;
use eframe::egui;

fn main() -> Result<()> {
    cloudmaker::crypto::install_default_crypto_provider();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let rt_handle = rt.handle().clone();

    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Cloudmaker — Secure Cloud Compute Vault")
            .with_inner_size([1140.0, 740.0])
            .with_min_inner_size([840.0, 520.0])
            .with_drag_and_drop(true)
            .with_icon(std::sync::Arc::new(cloudmaker::win_drag::load_app_icon())),
        ..Default::default()
    };

    eframe::run_native(
        "Cloudmaker",
        native_options,
        Box::new(move |cc| {
            let app = CloudmakerApp::new(cc, rt_handle)
                .expect("failed to initialize Cloudmaker workspace");
            Ok(Box::new(app))
        }),
    )
    .map_err(|err| anyhow::anyhow!("UI runtime error: {err}"))?;

    Ok(())
}
