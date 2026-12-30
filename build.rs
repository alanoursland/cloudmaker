use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=CLOUDMAKER_PAYLOAD_GZ");
    println!("cargo:rerun-if-changed=assets/cloudmaker.ico");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR set by cargo"));
    let payload_dest = out_dir.join("cloudmaker_payload.gz");

    if let Ok(src) = env::var("CLOUDMAKER_PAYLOAD_GZ") {
        let src_path = PathBuf::from(&src);
        println!("cargo:rerun-if-changed={}", src_path.display());
        fs::copy(&src_path, &payload_dest)
            .unwrap_or_else(|e| panic!("failed copying payload from {}: {e}", src_path.display()));
    } else if !payload_dest.exists() {
        fs::write(&payload_dest, b"").expect("failed writing placeholder payload");
    }

    // Embed native Win32 .ico resource on Windows builds when rc.exe is available
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let manifest_dir =
            PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
        let ico_path = manifest_dir.join("assets").join("cloudmaker.ico");
        if ico_path.exists() {
            let rc_file = out_dir.join("cloudmaker_icon.rc");
            let res_file = out_dir.join("cloudmaker_icon.res");
            let escaped_ico = ico_path.to_string_lossy().replace('\\', "/");
            let _ = fs::write(&rc_file, format!("1 ICON \"{escaped_ico}\"\n"));

            let status = Command::new("rc.exe")
                .args([
                    "/nologo",
                    "/fo",
                    &res_file.to_string_lossy(),
                    &rc_file.to_string_lossy(),
                ])
                .status();

            if let Ok(st) = status
                && st.success()
                && res_file.exists()
            {
                println!("cargo:rustc-link-arg-bins={}", res_file.display());
            }
        }
    }
}
