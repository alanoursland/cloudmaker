use std::env;
use std::fs;
use std::path::PathBuf;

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

    // Always embed native Win32 .ico resource (`RT_ICON` + `RT_GROUP_ICON`) on Windows MSVC /
    // LLVM builds directly in pure Rust so `cloudmaker.exe` and `cloudmaker_setup.exe` never
    // depend on `rc.exe` being present on PATH (e.g., on GitHub Actions `windows-latest` runners).
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("gnu")
    {
        let manifest_dir =
            PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
        let ico_path = manifest_dir.join("assets").join("cloudmaker.ico");
        let ico_bytes = fs::read(&ico_path)
            .unwrap_or_else(|e| panic!("failed reading {}: {e}", ico_path.display()));

        let res_bytes = compile_ico_to_win32_res(&ico_bytes);
        let res_file = out_dir.join("cloudmaker_icon.res");
        fs::write(&res_file, res_bytes)
            .unwrap_or_else(|e| panic!("failed writing {}: {e}", res_file.display()));

        println!("cargo:rustc-link-arg-bins={}", res_file.display());
    }
}

/// Converts a standard `.ico` file directly into a Microsoft 32-bit binary `.res` resource file
/// containing `RT_ICON` (type 3) entries and an `RT_GROUP_ICON` (type 14, ID 1) directory,
/// byte-for-byte compatible with `rc.exe` and consumed directly by MSVC `link.exe` / `lld-link`.
fn compile_ico_to_win32_res(ico: &[u8]) -> Vec<u8> {
    assert!(
        ico.len() >= 6 && ico[0..4] == [0, 0, 1, 0],
        "assets/cloudmaker.ico is not a valid Windows ICO file"
    );
    let count = u16::from_le_bytes([ico[4], ico[5]]) as usize;
    assert!(
        count > 0 && ico.len() >= 6 + count * 16,
        "assets/cloudmaker.ico has truncated directory entries"
    );

    let mut out = Vec::with_capacity(ico.len() + 64 + count * 48);

    // 1. Mandatory 32-byte leading null resource record
    write_res_header(&mut out, 0, 0, 0, 0, 0);

    // 2. Individual `RT_ICON` (type = 3) records (1-indexed ordinal IDs)
    let mut grp_dir = Vec::with_capacity(6 + count * 14);
    grp_dir.extend_from_slice(&ico[0..6]);

    for i in 0..count {
        let entry = &ico[6 + i * 16..6 + (i + 1) * 16];
        let bytes_in_res =
            u32::from_le_bytes([entry[8], entry[9], entry[10], entry[11]]) as usize;
        let image_offset =
            u32::from_le_bytes([entry[12], entry[13], entry[14], entry[15]]) as usize;
        assert!(
            image_offset
                .checked_add(bytes_in_res)
                .is_some_and(|end| end <= ico.len()),
            "assets/cloudmaker.ico icon entry {i} points past end of file"
        );

        let icon_id = (i + 1) as u16;
        let img_data = &ico[image_offset..image_offset + bytes_in_res];

        // `0x1010` = MOVEABLE | PURE, `0x0409` = en-US
        write_res_header(&mut out, img_data.len() as u32, 3, icon_id, 0x1010, 0x0409);
        out.extend_from_slice(img_data);
        pad_dword(&mut out);

        // Append 14-byte `GRPICONDIRENTRY` (12 bytes metadata + 2-byte resource ID)
        grp_dir.extend_from_slice(&entry[0..12]);
        grp_dir.extend_from_slice(&icon_id.to_le_bytes());
    }

    // 3. `RT_GROUP_ICON` (type = 14, ID = 1) record (`0x1030` = MOVEABLE | PURE | PRELOAD)
    write_res_header(&mut out, grp_dir.len() as u32, 14, 1, 0x1030, 0x0409);
    out.extend_from_slice(&grp_dir);
    pad_dword(&mut out);

    out
}

fn write_res_header(
    out: &mut Vec<u8>,
    data_size: u32,
    res_type: u16,
    res_id: u16,
    memory_flags: u16,
    language_id: u16,
) {
    out.extend_from_slice(&data_size.to_le_bytes()); // DataSize
    out.extend_from_slice(&32u32.to_le_bytes()); // HeaderSize (32 bytes for ordinal type+name)
    out.extend_from_slice(&0xFFFFu16.to_le_bytes()); // Ordinal Type marker
    out.extend_from_slice(&res_type.to_le_bytes()); // Type ID
    out.extend_from_slice(&0xFFFFu16.to_le_bytes()); // Ordinal Name marker
    out.extend_from_slice(&res_id.to_le_bytes()); // Resource ID
    out.extend_from_slice(&0u32.to_le_bytes()); // DataVersion
    out.extend_from_slice(&memory_flags.to_le_bytes()); // MemoryFlags
    out.extend_from_slice(&language_id.to_le_bytes()); // LanguageId
    out.extend_from_slice(&0u32.to_le_bytes()); // Version
    out.extend_from_slice(&0u32.to_le_bytes()); // Characteristics
}

fn pad_dword(out: &mut Vec<u8>) {
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}
