use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntry {
    /// Forward-slash relative path inside `in/` or `out/`
    pub path: String,
    #[serde(skip)]
    pub full_path: PathBuf,
    pub size: u64,
    pub mtime_ms: i64,
    /// Parsed version number (1 for unversioned, 2 for `.v2`, etc.)
    #[serde(default = "default_version")]
    pub version: u32,
}

fn default_version() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadReceipt {
    pub stored_path: String,
    pub version: u32,
    pub size: u64,
    pub sha256: String,
    pub mtime_ms: i64,
}

/// Default `out/` vault storage quota (50 GiB; `0` = unlimited).
pub const DEFAULT_MAX_OUT_BYTES: u64 = 50 * 1024 * 1024 * 1024;
/// Maximum size of a single log chunk append (4 MiB).
pub const MAX_LOG_CHUNK_BYTES: usize = 4 * 1024 * 1024;

/// Thread-safe vault managing `in/` (cloud read-only) and `out/` (cloud write-only, versioned, no-delete).
pub struct Vault {
    root: PathBuf,
    in_dir: PathBuf,
    out_dir: PathBuf,
    staging_dir: PathBuf,
    /// Maximum total bytes permitted inside `out/` (`0` disables quota limit).
    max_out_bytes: AtomicU64,
    /// Serializes version allocation + atomic rename so concurrent uploads never collide or overwrite.
    commit_lock: Mutex<()>,
    /// Maps `(session_id, sanitized_stream_name)` -> allocated relative path under `out/` (e.g. `logs/train.v2.log`)
    log_sessions: Mutex<HashMap<(String, String), String>>,
}

/// Compound extensions that should stay intact when inserting `.v2`, `.v3`, etc.
const COMPOUND_EXTS: &[&str] = &[
    ".tar.gz",
    ".tar.bz2",
    ".tar.xz",
    ".tar.zst",
    ".jsonl.gz",
    ".csv.gz",
    ".pt.gz",
    ".log.gz",
];

/// Windows reserved DOS device names (invalid with or without extension).
const WINDOWS_RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

impl Vault {
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref().to_path_buf();
        let in_dir = root.join("in");
        let out_dir = root.join("out");
        let staging_dir = root.join(".staging");

        fs::create_dir_all(&in_dir).context("failed to create vault in/ directory")?;
        fs::create_dir_all(&out_dir).context("failed to create vault out/ directory")?;
        fs::create_dir_all(out_dir.join("logs"))
            .context("failed to create vault out/logs/ directory")?;
        fs::create_dir_all(&staging_dir).context("failed to create vault .staging/ directory")?;

        // Clean any leftover partial uploads from an unclean shutdown
        if let Ok(entries) = fs::read_dir(&staging_dir) {
            for entry in entries.flatten() {
                if entry
                    .path()
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e == "part")
                {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }

        Ok(Self {
            root,
            in_dir,
            out_dir,
            staging_dir,
            max_out_bytes: AtomicU64::new(DEFAULT_MAX_OUT_BYTES),
            commit_lock: Mutex::new(()),
            log_sessions: Mutex::new(HashMap::new()),
        })
    }

    pub fn set_max_out_bytes(&self, bytes: u64) {
        self.max_out_bytes.store(bytes, Ordering::Relaxed);
    }

    pub fn max_out_bytes(&self) -> u64 {
        self.max_out_bytes.load(Ordering::Relaxed)
    }

    /// Computes total bytes currently stored inside `out/` and `.staging/`.
    pub fn current_out_usage_bytes(&self) -> Result<u64> {
        let out_used: u64 = self.list_out()?.iter().map(|e| e.size).sum();
        let staging_used: u64 = list_dir_recursive(&self.staging_dir)?
            .iter()
            .map(|e| e.size)
            .sum();
        Ok(out_used.saturating_add(staging_used))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn in_dir(&self) -> &Path {
        &self.in_dir
    }

    pub fn out_dir(&self) -> &Path {
        &self.out_dir
    }

    /// Lists all files inside `in/` recursively.
    pub fn list_in(&self) -> Result<Vec<FileEntry>> {
        list_dir_recursive(&self.in_dir)
    }

    /// Lists all files inside `out/` recursively (for the local UI only; never exposed to cloud).
    pub fn list_out(&self) -> Result<Vec<FileEntry>> {
        list_dir_recursive(&self.out_dir)
    }

    /// Safely resolves a requested relative path inside `in/` for reading, preventing traversal & symlink escapes.
    pub fn resolve_in_file(&self, rel_path: &str) -> Result<(PathBuf, i64)> {
        let clean = sanitize_rel_path(rel_path)?;
        let candidate = self.in_dir.join(&clean);
        if !candidate.exists() {
            bail!("file not found: {}", rel_path);
        }

        let canonical_in = fs::canonicalize(&self.in_dir)
            .context("failed to canonicalize vault in/ directory")?;
        let canonical_file =
            fs::canonicalize(&candidate).context("failed to canonicalize requested file")?;

        if !canonical_file.starts_with(&canonical_in) {
            bail!("access denied: symlink or path escapes in/ directory");
        }
        let meta = fs::metadata(&canonical_file)?;
        if !meta.is_file() {
            bail!("requested path is not a regular file");
        }

        let mtime_ms = system_time_to_ms(meta.modified().unwrap_or(SystemTime::now()));
        Ok((canonical_file, mtime_ms))
    }

    /// Stages a local file or directory dropped into the `IN` UI pane.
    pub fn stage_local_path_to_in(&self, source: &Path) -> Result<Vec<PathBuf>> {
        if !source.exists() {
            bail!("source path does not exist: {}", source.display());
        }
        let canonical_in = fs::canonicalize(&self.in_dir)?;
        if let Ok(canon_src) = fs::canonicalize(source) {
            if canon_src.starts_with(&canonical_in) {
                // Already inside `in/`, nothing to copy
                return Ok(vec![canon_src]);
            }
        }

        let file_name = source
            .file_name()
            .context("source path has no filename")?;
        let dest = self.in_dir.join(file_name);
        let mut copied = Vec::new();
        copy_path_recursive(source, &dest, &mut copied)?;
        Ok(copied)
    }

    /// Streams an upload from the remote client to `.staging/<uuid>.part`, verifies optional SHA-256,
    /// sets the original modification timestamp, and atomically commits to `out/` with `.v2`/`.v3` versioning.
    pub async fn store_out_stream<R>(
        &self,
        rel_path: &str,
        mut reader: R,
        source_mtime_ms: Option<i64>,
        expected_sha256: Option<&str>,
        mut on_progress: impl FnMut(u64),
    ) -> Result<UploadReceipt>
    where
        R: AsyncRead + Unpin,
    {
        let clean_rel = sanitize_rel_path(rel_path)?;
        let quota = self.max_out_bytes();
        let baseline_used = if quota > 0 {
            let used = self.current_out_usage_bytes().unwrap_or(0);
            if used >= quota {
                bail!("vault out/ disk quota exceeded ({used} / {quota} bytes)");
            }
            used
        } else {
            0
        };

        let temp_path = self
            .staging_dir
            .join(format!("{}.part", Uuid::new_v4()));

        let write_res: Result<(u64, String)> = async {
            let mut file = tokio::fs::File::create(&temp_path)
                .await
                .context("failed to create staging .part file")?;
            let mut hasher = Sha256::new();
            let mut total: u64 = 0;
            let mut buf = vec![0u8; 64 * 1024];

            loop {
                let n = reader
                    .read(&mut buf)
                    .await
                    .context("stream interrupted during upload")?;
                if n == 0 {
                    break;
                }
                total += n as u64;
                if quota > 0 && baseline_used.saturating_add(total) > quota {
                    bail!(
                        "vault out/ disk quota exceeded during upload (limit: {} bytes)",
                        quota
                    );
                }
                hasher.update(&buf[..n]);
                tokio::io::AsyncWriteExt::write_all(&mut file, &buf[..n])
                    .await
                    .context("failed writing to staging .part file")?;
                on_progress(total);
            }
            tokio::io::AsyncWriteExt::flush(&mut file).await?;
            drop(file);

            let sha_hex = hex::encode(hasher.finalize());
            if let Some(expected) = expected_sha256 {
                if !expected.trim().is_empty() && !expected.trim().eq_ignore_ascii_case(&sha_hex) {
                    bail!(
                        "SHA-256 mismatch: expected {}, got {}",
                        expected.trim(),
                        sha_hex
                    );
                }
            }
            Ok((total, sha_hex))
        }
        .await;

        let (size, sha256) = match write_res {
            Ok(v) => v,
            Err(err) => {
                let _ = tokio::fs::remove_file(&temp_path).await;
                return Err(err);
            }
        };

        let applied_mtime_ms = apply_mtime(&temp_path, source_mtime_ms)?;

        // Critical section: verify canonical containment inside `out/`, pick versioned name, and commit atomically
        let (stored_rel, version) = {
            let _guard = self
                .commit_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if quota > 0 {
                // Re-verify against concurrent commits right before final commit
                let current_out: u64 = self.list_out().unwrap_or_default().iter().map(|e| e.size).sum();
                if current_out.saturating_add(size) > quota {
                    let _ = fs::remove_file(&temp_path);
                    bail!("vault out/ disk quota exceeded (limit: {} bytes)", quota);
                }
            }
            let (dest_full, stored_rel, version) =
                match prepare_safe_versioned_dest(&self.out_dir, &clean_rel) {
                    Ok(v) => v,
                    Err(err) => {
                        let _ = fs::remove_file(&temp_path);
                        return Err(err);
                    }
                };
            if let Err(err) = fs::rename(&temp_path, &dest_full) {
                let _ = fs::remove_file(&temp_path);
                return Err(err).context("failed atomic commit into out/");
            }
            (stored_rel, version)
        };

        Ok(UploadReceipt {
            stored_path: stored_rel,
            version,
            size,
            sha256,
            mtime_ms: applied_mtime_ms,
        })
    }

    /// Appends a chunk of live log output to `out/logs/<stream>.log` (auto-versioning per session so
    /// prior runs' logs are never overwritten).
    pub fn append_log_chunk(
        &self,
        stream_name: &str,
        session_id: &str,
        chunk: &[u8],
    ) -> Result<String> {
        if chunk.len() > MAX_LOG_CHUNK_BYTES {
            bail!(
                "log chunk exceeds maximum allowed size ({} bytes)",
                MAX_LOG_CHUNK_BYTES
            );
        }
        let quota = self.max_out_bytes();
        if quota > 0 {
            let used = self.current_out_usage_bytes().unwrap_or(0);
            if used.saturating_add(chunk.len() as u64) > quota {
                bail!("vault out/ disk quota exceeded (limit: {} bytes)", quota);
            }
        }

        let clean_stream = sanitize_stream_name(stream_name)?;
        let session_key = if session_id.trim().is_empty() {
            "default".to_string()
        } else {
            session_id.trim().to_string()
        };

        let stored_rel = {
            let mut sessions = self
                .log_sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let map_key = (session_key, clean_stream.clone());
            if let Some(existing_rel) = sessions.get(&map_key) {
                existing_rel.clone()
            } else {
                let _guard = self
                    .commit_lock
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let desired_rel = PathBuf::from("logs").join(format!("{clean_stream}.log"));
                let (dest_full, stored_rel, _ver) =
                    prepare_safe_versioned_dest(&self.out_dir, &desired_rel)?;
                // Touch file immediately inside commit_lock to reserve this version slot
                let _ = OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .open(&dest_full)?;
                sessions.insert(map_key, stored_rel.clone());
                stored_rel
            }
        };

        let rel_path = sanitize_rel_path(&stored_rel)?;
        let full_path = ensure_safe_path_under_out(&self.out_dir, &rel_path)?;
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&full_path)
            .context("failed to open log stream file for append")?;
        f.write_all(chunk)?;
        f.flush()?;

        Ok(stored_rel)
    }
}

/// Validates and normalizes a client-supplied relative path.
pub fn sanitize_rel_path(raw: &str) -> Result<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("path cannot be empty");
    }
    if trimmed.contains('\0') {
        bail!("path contains NUL byte");
    }
    let normalized = trimmed.replace('\\', "/");
    if normalized.starts_with('/') {
        bail!("absolute paths are not allowed");
    }

    let mut clean = PathBuf::new();
    let mut count = 0usize;

    for seg in normalized.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            bail!("path traversal segment '{}' is not allowed", seg);
        }
        if seg.ends_with('.') || seg.ends_with(' ') {
            bail!(
                "path segment '{}' cannot end with a dot or space on Windows",
                seg
            );
        }
        if seg.chars().any(|c| {
            c.is_control() || matches!(c, ':' | '<' | '>' | '"' | '|' | '?' | '*')
        }) {
            bail!("path segment '{}' contains invalid characters", seg);
        }

        // Check Windows reserved device names (with or without extensions, e.g. CON or CON.txt)
        let stem = seg.split('.').next().unwrap_or(seg);
        if WINDOWS_RESERVED
            .iter()
            .any(|res| res.eq_ignore_ascii_case(stem))
        {
            bail!(
                "path segment '{}' uses a Windows reserved device name",
                seg
            );
        }

        clean.push(seg);
        count += 1;
    }

    if count == 0 {
        bail!("path contains no valid filename segments");
    }
    Ok(clean)
}

fn sanitize_stream_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches(".log");
    if trimmed.is_empty() {
        return Ok("session".to_string());
    }
    let out: String = trimmed
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    if out.is_empty()
        || WINDOWS_RESERVED
            .iter()
            .any(|res| res.eq_ignore_ascii_case(&out))
    {
        Ok(format!("log_{out}"))
    } else {
        Ok(out)
    }
}

/// Splits a filename into `(stem, ext)` respecting compound extensions like `.tar.gz` and hidden dotfiles.
pub fn split_stem_and_ext(file_name: &str) -> (&str, &str) {
    let lower = file_name.to_ascii_lowercase();
    for &compound in COMPOUND_EXTS {
        if lower.ends_with(compound) && file_name.len() > compound.len() {
            let split_at = file_name.len() - compound.len();
            return (&file_name[..split_at], &file_name[split_at..]);
        }
    }

    if let Some(dot_idx) = file_name.rfind('.') {
        if dot_idx > 0 {
            return (&file_name[..dot_idx], &file_name[dot_idx..]);
        }
    }
    (file_name, "")
}

/// Ensures all parent directories under `out_dir` exist without traversing symlinks/junctions,
/// verifies canonical containment inside `out_dir`, and allocates the next versioned path.
fn prepare_safe_versioned_dest(out_dir: &Path, clean_rel: &Path) -> Result<(PathBuf, String, u32)> {
    let _ = ensure_safe_path_under_out(out_dir, clean_rel)?;
    let (dest_full, stored_rel, version) = allocate_versioned_dest(out_dir, clean_rel)?;
    if dest_full.exists() {
        bail!("allocated destination unexpectedly exists");
    }
    Ok((dest_full, stored_rel, version))
}

/// Walks and creates parent subdirectories one segment at a time, rejecting symlinks/reparse points
/// and verifying `fs::canonicalize(parent).starts_with(fs::canonicalize(out_dir))`.
fn ensure_safe_path_under_out(out_dir: &Path, clean_rel: &Path) -> Result<PathBuf> {
    let canonical_out =
        fs::canonicalize(out_dir).context("failed to canonicalize vault out/ directory")?;

    let mut cur = canonical_out.clone();
    if let Some(parent_rel) = clean_rel.parent() {
        for comp in parent_rel.components() {
            cur.push(comp.as_os_str());
            if cur.exists() {
                let sym_meta = fs::symlink_metadata(&cur)?;
                if sym_meta.file_type().is_symlink() {
                    bail!("access denied: symlink/junction inside out/ is not permitted");
                }
            } else {
                fs::create_dir(&cur)?;
            }
            let canon_cur = fs::canonicalize(&cur)?;
            if !canon_cur.starts_with(&canonical_out) {
                bail!("access denied: target directory escapes vault out/ directory");
            }
        }
    }

    let file_name = clean_rel
        .file_name()
        .context("target path missing filename")?;
    let target = cur.join(file_name);
    if target.exists() {
        let sym_meta = fs::symlink_metadata(&target)?;
        if sym_meta.file_type().is_symlink() {
            bail!("access denied: target file in out/ is a symlink");
        }
    }
    Ok(target)
}

/// Allocates the next non-existing path (`foo.ext`, `foo.v2.ext`, `foo.v3.ext`, ...).
/// Must be called while holding `commit_lock`.
fn allocate_versioned_dest(base_dir: &Path, clean_rel: &Path) -> Result<(PathBuf, String, u32)> {
    let first_full = base_dir.join(clean_rel);
    if !first_full.exists() {
        let rel_str = path_to_slash(clean_rel);
        return Ok((first_full, rel_str, 1));
    }

    let parent_rel = clean_rel.parent().unwrap_or_else(|| Path::new(""));
    let file_name = clean_rel
        .file_name()
        .and_then(|s| s.to_str())
        .context("invalid UTF-8 filename")?;
    let (stem, ext) = split_stem_and_ext(file_name);

    let mut version: u32 = 2;
    loop {
        let candidate_name = format!("{stem}.v{version}{ext}");
        let candidate_rel = if parent_rel.as_os_str().is_empty() {
            PathBuf::from(&candidate_name)
        } else {
            parent_rel.join(&candidate_name)
        };
        let candidate_full = base_dir.join(&candidate_rel);
        if !candidate_full.exists() {
            return Ok((candidate_full, path_to_slash(&candidate_rel), version));
        }
        version = version
            .checked_add(1)
            .context("exhausted version numbers for filename")?;
    }
}

fn parse_version_from_filename(file_name: &str) -> u32 {
    let (stem, _ext) = split_stem_and_ext(file_name);
    if let Some(idx) = stem.rfind(".v") {
        let digits = &stem[idx + 2..];
        if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
            if let Ok(v) = digits.parse::<u32>() {
                if v >= 2 {
                    return v;
                }
            }
        }
    }
    1
}

fn apply_mtime(path: &Path, mtime_ms: Option<i64>) -> Result<i64> {
    let target_time = match mtime_ms {
        Some(ms) if ms > 0 => UNIX_EPOCH + Duration::from_millis(ms as u64),
        _ => SystemTime::now(),
    };
    let file = OpenOptions::new().write(true).open(path)?;
    file.set_modified(target_time)
        .context("failed to apply file modification timestamp")?;
    Ok(system_time_to_ms(target_time))
}

pub fn system_time_to_ms(t: SystemTime) -> i64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_millis() as i64,
        Err(e) => -(e.duration().as_millis() as i64),
    }
}

fn path_to_slash(p: &Path) -> String {
    p.components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

fn list_dir_recursive(base: &Path) -> Result<Vec<FileEntry>> {
    let mut out = Vec::new();
    if !base.exists() {
        return Ok(out);
    }
    walk_dir(base, base, &mut out)?;
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

fn walk_dir(root: &Path, current: &Path, out: &mut Vec<FileEntry>) -> Result<()> {
    for entry in fs::read_dir(current)? {
        let entry = entry?;
        let path = entry.path();
        let file_type = entry.file_type()?;
        // Skip symlinks for strict sandbox safety
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            walk_dir(root, &path, out)?;
        } else if file_type.is_file() {
            let meta = entry.metadata()?;
            let rel = path.strip_prefix(root).unwrap_or(&path);
            let file_name = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default();
            out.push(FileEntry {
                path: path_to_slash(rel),
                full_path: path.clone(),
                size: meta.len(),
                mtime_ms: system_time_to_ms(meta.modified().unwrap_or(SystemTime::now())),
                version: parse_version_from_filename(file_name),
            });
        }
    }
    Ok(())
}

fn copy_path_recursive(src: &Path, dst: &Path, copied: &mut Vec<PathBuf>) -> Result<()> {
    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        bail!("refusing to stage symlink into vault: {}", src.display());
    }
    if meta.is_dir() {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            copy_path_recursive(&entry.path(), &dst.join(entry.file_name()), copied)?;
        }
    } else if meta.is_file() {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(src, dst)?;
        // Preserve modification time when staging into `in/`
        if let Ok(mtime) = meta.modified() {
            if let Ok(f) = OpenOptions::new().write(true).open(dst) {
                let _ = f.set_modified(mtime);
            }
        }
        copied.push(dst.to_path_buf());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_traversal_and_windows_reserved_paths() {
        assert!(sanitize_rel_path("../secret.txt").is_err());
        assert!(sanitize_rel_path("a/../../secret.txt").is_err());
        assert!(sanitize_rel_path("/etc/passwd").is_err());
        assert!(sanitize_rel_path("C:\\Windows\\win.ini").is_err());
        assert!(sanitize_rel_path("file.txt:ads_stream").is_err());
        assert!(sanitize_rel_path("CON").is_err());
        assert!(sanitize_rel_path("sub/NUL.txt").is_err());
        assert!(sanitize_rel_path("sub/COM1.log").is_err());
        assert!(sanitize_rel_path("trailing_dot.").is_err());
        assert!(sanitize_rel_path("valid/sub_dir/model.safetensors").is_ok());
    }

    #[test]
    fn splits_compound_and_regular_extensions() {
        assert_eq!(split_stem_and_ext("model.safetensors"), ("model", ".safetensors"));
        assert_eq!(split_stem_and_ext("dataset.tar.gz"), ("dataset", ".tar.gz"));
        assert_eq!(split_stem_and_ext("Dockerfile"), ("Dockerfile", ""));
        assert_eq!(split_stem_and_ext(".env"), (".env", ""));
    }

    #[tokio::test]
    async fn auto_versions_identical_names_and_preserves_timestamps() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = Vault::open(tmp.path()).unwrap();
        let target_mtime: i64 = 1_710_000_123_000;

        let r1 = vault
            .store_out_stream(
                "runs/weights.safetensors",
                &b"epoch-1"[..],
                Some(target_mtime),
                None,
                |_| {},
            )
            .await
            .unwrap();
        assert_eq!(r1.stored_path, "runs/weights.safetensors");
        assert_eq!(r1.version, 1);

        let r2 = vault
            .store_out_stream(
                "runs/weights.safetensors",
                &b"epoch-2-updated"[..],
                Some(target_mtime + 5000),
                None,
                |_| {},
            )
            .await
            .unwrap();
        assert_eq!(r2.stored_path, "runs/weights.v2.safetensors");
        assert_eq!(r2.version, 2);

        let r_tar1 = vault
            .store_out_stream("bundle.tar.gz", &b"tar1"[..], Some(target_mtime), None, |_| {})
            .await
            .unwrap();
        let r_tar2 = vault
            .store_out_stream("bundle.tar.gz", &b"tar2"[..], Some(target_mtime), None, |_| {})
            .await
            .unwrap();
        assert_eq!(r_tar1.stored_path, "bundle.tar.gz");
        assert_eq!(r_tar2.stored_path, "bundle.v2.tar.gz");

        // Verify original v1 file was NOT overwritten and kept its exact mtime
        let v1_disk = vault.out_dir().join("runs").join("weights.safetensors");
        assert_eq!(fs::read(&v1_disk).unwrap(), b"epoch-1");
        let disk_mtime = system_time_to_ms(fs::metadata(&v1_disk).unwrap().modified().unwrap());
        assert_eq!(disk_mtime, target_mtime);
    }

    #[tokio::test]
    async fn enforces_out_disk_quota_and_blocks_startup_escape_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = Vault::open(tmp.path()).unwrap();
        vault.set_max_out_bytes(32);

        // Windows Startup-folder traversal & drive-letter escape paths must fail immediately
        assert!(
            vault
                .store_out_stream(
                    r"..\..\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\x.bat",
                    &b"@echo pwned"[..],
                    None,
                    None,
                    |_| {},
                )
                .await
                .is_err()
        );
        assert!(
            vault
                .store_out_stream(r"C:\Users\Public\x.bat", &b"@echo pwned"[..], None, None, |_| {})
                .await
                .is_err()
        );

        // 20-byte upload fits within 32-byte quota
        vault
            .store_out_stream("ok.bin", &[0u8; 20][..], None, None, |_| {})
            .await
            .unwrap();

        // Next 20-byte upload exceeds 32-byte quota -> aborted mid-stream & staging cleaned up
        let over = vault
            .store_out_stream("too_big.bin", &[1u8; 20][..], None, None, |_| {})
            .await;
        assert!(over.is_err());
        assert!(!vault.out_dir().join("too_big.bin").exists());
    }
}
