# <img src="./assets/cloudmaker.png" width="36" height="36" align="top" alt="Cloudmaker icon" /> Cloudmaker

**Cloudmaker** is a local, single-binary Rust desktop app and Mutual-TLS 1.3 file/log server that acts as a secure, Dropbox-simple alternative to Google Drive for ephemeral cloud compute (Google Colab A100/L4 notebooks, Spot/Preemptible GCP VMs, and remote batch runners).

Its companion zero-dependency Python client library & CLI is distributed on PyPI as **`cloumalib`** (`pip install cloumalib`) and is also embedded inside the Cloudmaker desktop app.

---

## Installation

### 1. Home Machine — Cloudmaker Desktop App

Download a prebuilt installer from **[GitHub Releases](https://github.com/alanoursland/cloudmaker/releases)**, or build the installer locally from the `scripts/` folder:

- **Windows**
  - **Installer**: Download and run **`Cloudmaker-Setup-<version>-x64.exe`** from [Releases](https://github.com/alanoursland/cloudmaker/releases) (installs per-user with no admin prompt, adds Start Menu & Desktop shortcuts, and registers an uninstaller in Windows Settings).
  - **Build from source**: Run `.\scripts\build-installer.ps1` (outputs `dist\Cloudmaker-Setup-<version>-x64.exe`) or `cargo run --release`.
- **macOS**
  - **Installer**: Download **`Cloudmaker-<version>-macos.dmg`** from [Releases](https://github.com/alanoursland/cloudmaker/releases) and drag **Cloudmaker.app** to `Applications`.
  - **Build from source**: Run `bash ./scripts/package-macos.sh` (outputs `dist/Cloudmaker-<version>-macos.dmg`) or `cargo run --release`.
- **Linux**
  - **Debian / Ubuntu (`.deb`)**: Download `cloudmaker_<version>_amd64.deb` from [Releases](https://github.com/alanoursland/cloudmaker/releases) and run `sudo dpkg -i cloudmaker_<version>_amd64.deb` (or extract the portable `cloudmaker-<version>-linux-amd64.tar.gz`).
  - **Build from source**: Run `bash ./scripts/package-linux.sh` (outputs `.deb` and `.tar.gz` in `dist/`) or `cargo run --release`.

### 2. Cloud Machine — Python API Client (`cloumalib`)

On Google Colab, a GCP VM, or any remote machine (Python 3.9+, zero third-party dependencies):

```bash
pip install cloumalib
```

*(You can also click **Install API Client** inside the Cloudmaker desktop UI to copy this command, or drag the bundled `cloumalib.py` directly out of the UI for offline/air-gapped VMs.)*

---

## Quickstart

### 1. Start Cloudmaker
1. Launch **Cloudmaker**.
2. Set your **External IP / Host** and **Port** (default `9443`) under **⚙ Settings**:
   - Check **UPnP Auto-Forward** to have Cloudmaker automatically forward the port on your router and detect your public WAN IP, **or** enter your public WAN IP manually and forward TCP port `9443` on your router.
3. Click **▶ Start Server** (and allow incoming connections if prompted by your OS firewall).

### 2. Stage Inputs (`IN`)
- Drag packages, `.whl` files, configs, or datasets from Explorer/Finder directly into the **`IN`** pane (or drop them into `~/CloudmakerVault/in/`).

### 3. Connect Your Cloud Machine
1. Export or drag the connection files from Cloudmaker:
   - **Option A — PyPI (`pip install cloumalib`)**: Upload `cloudmaker.key` to `/content` and run `!pip install cloumalib` in your notebook (installs `import cloumalib` + the `cloumalib` CLI).
   - **Option B — Zero-Install Bundle**: Drag **`⠿ Drag Key + cloumalib.py`** straight into your Colab Files sidebar (or `gcloud compute scp cloudmaker.key cloumalib.py my-vm:~/`) — works even on offline/air-gapped VMs.

### 4. Collect Results (`OUT`)
- Watch notebook logs stream live in the Cloudmaker bottom bar (click **Logs ▴** to expand).
- As checkpoints and outputs arrive in the **`OUT`** pane, drag them directly out of Cloudmaker into Explorer/Finder or click **Open Folder**.
- When your cloud session ends, click **■ Stop Server** or **↻ Rotate Key**.

---

## Local Network Transfers (Computer-to-Computer)

Two computers running **Cloudmaker** on the same Wi-Fi, Ethernet LAN, or Tailscale mesh can also transfer files directly GUI-to-GUI without Python or network shares:

1. **Computer 1 (Host)**: Click **⇄ Connect Locally**, enter a display name (e.g. `Office-PC`), choose **Allow Downloads** and/or **Allow Uploads**, and click **▶ Host on Local Network**.
2. **Computer 2 (Client)**: Click **⇄ Connect Locally** → **↻ Scan Network** (or enter a direct `IP:Port` / load a `cloudmaker.key`), and click **Connect** next to Computer 1.
3. **Approve**: Computer 1 shows an **Allow / Deny** banner with a matching 6-digit verification code and per-connection **Allow Downloads / Allow Uploads** checkboxes.
4. **Crosswired `IN` ↔ `OUT`**: Once approved, the two vaults crosswire over Mutual-TLS 1.3 — files Computer 1 drops into its `IN/` download automatically into Computer 2's `OUT/`, and files Computer 2 drops into its `IN/` upload automatically into Computer 1's `OUT/` (preserving timestamps and `.v2`/`.v3` auto-versioning on both ends).

---

## Why Cloudmaker Exists

Running GPU workloads on ephemeral cloud machines creates a painful security-versus-reliability tradeoff:

1. **Mounting personal Google Drive is a security risk.** Running `google.colab.drive.mount('/content/drive')` hands an untrusted cloud VM full OAuth read/write access to your personal Google Drive—exposing years of private documents to third-party ML repos, `pip` dependencies, and model loaders.
2. **Not mounting storage loses work.** Ephemeral Colab runtimes and preemptible cloud VMs can disconnect, time out, or vanish without warning. Manually uploading packages at the start of every session and trying to download checkpoints before the machine disappears wastes compute credits and loses results.

**Cloudmaker solves both problems.** Your home PC hosts a strictly isolated two-folder vault (`in/` and `out/`) exposed over Mutual-TLS 1.3:

- **Drop files into `IN`** on your PC → your cloud runtime pulls packages, scripts, and data (**read-only** to the cloud).
- **Stream logs and results to `OUT`** from the cloud → checkpoints and stdout flush straight to your PC disk in real time (**write-only**, **no delete**, **auto-versioned**, **timestamps preserved**).
- **Drag results out of `OUT`** directly onto your Desktop or Explorer.

Your personal Google Drive is never connected, and even a compromised cloud machine cannot read outside `in/`, overwrite prior checkpoints, or delete already-saved results.

---

## Security & Data-Diode Model

```
Home PC (Cloudmaker Desktop App)                     Cloud GPU Runtime (Colab / GCP)
┌───────────────────────────────────────────┐        ┌──────────────────────────────┐
│  vault/in/   (Local R/W, Cloud READ-ONLY) │◄──GET──┤                              │
│                                           │        │  cloumalib (Python stdlib    │
│  vault/out/  (Cloud WRITE-ONLY, No Delete,│◄─POST──┤  + cloudmaker.key mTLS certs)│
│               Auto-Versioned, Mtime Kept) │        │                              │
└───────────────────────────────────────────┘        └──────────────────────────────┘
                      ▲                                             ▲
                      └─────── Mutual-TLS 1.3 (ECDSA P-256) ────────┘
```

- **Handshake-Level Mutual Auth (mTLS 1.3)**: Cloudmaker generates a pinned Server Certificate and an ephemeral Client Certificate (`cloudmaker.key`). Connections without the active client certificate are rejected inside the TLS 1.3 handshake before any HTTP route or filename is parsed. Conversely, `cloumalib` pins Cloudmaker's exact Server Certificate to prevent MITM attacks.
- **One-Click Revocation**: Clicking **Rotate Key** in the UI generates a new keypair and immediately locks out any previous `cloudmaker.key` files left on old cloud VMs.
- **Strict Sandbox & Path Hardening**: Relative path traversal (`..`), absolute/drive paths (`C:\...`), symlink/junction escapes (canonicalized containment check on both `in/` and `out/`), Windows reserved names (`CON`, `NUL`, etc.), and NTFS alternate data streams (`:`) are rejected.
- **Disk Quota & Payload Caps**: `out/` enforces a configurable storage quota (default `50 GB` in **Settings**, enforced live while streaming) and caps individual log POST chunks at `4 MiB` so a runaway loop or stolen key cannot fill your drive.
- **Safe Checkpoint Formats**: Prefer `.safetensors` (or `torch.load(..., weights_only=True)`) rather than raw pickle-based `.pt` checkpoints when loading model weights back onto your local machine.
- **Atomic, Non-Destructive Versioning**: Uploads stream to an isolated `.part` staging file first, verify SHA-256 integrity, apply the source file's modification timestamp, and atomically commit to `out/`. Identical filenames never overwrite existing files:
  - 1st upload: `model.safetensors`
  - 2nd upload: `model.v2.safetensors`
  - 3rd upload: `model.v3.safetensors`
  - Compound extensions: `results.tar.gz` → `results.v2.tar.gz`

---

## Networking & Firewall Notes

- **Use your Public WAN IP for remote cloud VMs**: If **UPnP Auto-Forward** is disabled, Cloudmaker pre-fills your local LAN IP (e.g. `192.168.x.x`). Before exporting `cloudmaker.key` for Google Colab or GCP, either enable **UPnP Auto-Forward** or replace the host field with your router's public WAN IP and forward the TCP port (`9443`) to your PC. *(Re-export `cloudmaker.key` whenever you change the host IP or port.)*
- **OS Firewall**: Allow `cloudmaker` through Windows Defender Firewall (or macOS/Linux firewall) on your configured TCP port.
- **ISP CGNAT / No Public IPv4**: If your ISP places your router behind CGNAT, join both machines to a mesh VPN (e.g., Tailscale) or a TCP tunnel, enter that reachable IP/hostname in **External IP / Host**, and export `cloudmaker.key`.

---

## Guide for Developers & AI Coding Agents

> **Instructions for AI Assistants (Gemini, Claude, Cursor, Colab AI, etc.):**
> The desktop server program is **Cloudmaker** (producing `cloudmaker.key`), and the Python client package on PyPI is **`cloumalib`** (`pip install cloumalib`, `import cloumalib`, CLI `cloumalib`). When writing or adapting Python notebooks, training loops, or shell scripts to run with Cloudmaker, follow the exact API contract and behavioral rules below. Do **not** write code that attempts to read back, overwrite in place, or delete files in `out/`.

### Behavioral Contract & Invariants
1. **Package Name & Zero External Dependencies**: The Python package is **`cloumalib`** (never `pip install cloudmaker`, which is an unrelated package on PyPI). Both `pip install cloumalib` and standalone `cloumalib.py` use only Python 3.9+ standard library modules (`ssl`, `http.client`, `json`, `hashlib`, `os`, `sys`, `time`, `pathlib`, `threading`, `urllib.parse`).
2. **Assumed File Layout**: Assume `cloudmaker.key` is in the current working directory (e.g., `/content/cloudmaker.key` on Google Colab) or pointed to by `$CLOUDMAKER_KEY`. If `cloumalib.py` is not already in the working directory, install via `pip install -q cloumalib`.
3. **`in/` is Read-Only**: Remote code can list (`list_in`) and download (`pull`, `pull_all`) files staged in `in/`. Remote code cannot upload to or modify `in/`.
4. **`out/` is Write-Only & Versioned**: Remote code can upload files (`push`, `push_bytes`, `push_dir`, `watch_dir`) and stream logs (`log`, `tee_stdout`) to `out/`.
   - Pushing `"checkpoint.pt"` multiple times **does not overwrite** previous uploads; the server stores `"checkpoint.pt"`, `"checkpoint.v2.pt"`, `"checkpoint.v3.pt"`, etc., and returns the actual `stored_path` and `version` in the response dict.
   - Remote code **cannot** list, download, or delete files from `out/`. Keep any state your script needs to re-read locally on the cloud VM disk (e.g., `/content/work/`) while pushing durable copies to Cloudmaker.
5. **Ephemeral Survival Pattern**: Push checkpoints immediately after each epoch/step (or wrap training in `with cm.tee_stdout(), cm.watch_dir(...):`) so sudden VM preemption loses zero completed work.
6. **Secret Hygiene**: Never print the contents of `cloudmaker.key` to notebook stdout or commit `cloudmaker.key` to version control.

---

### Python API Reference (`cloumalib`)

#### Connecting

```python
import cloumalib

# Connects using Mutual-TLS 1.3, verifies "/api/v1/health", and reports host/GPU info.
# Looks for "cloudmaker.key" (or $CLOUDMAKER_KEY env var) by default.
cm = cloumalib.connect(key_path="cloudmaker.key", timeout=60.0)
```

#### Reading Staged Packages from `in/`

```python
# List all staged files available in home 'in/'
# Returns: [{"path": "code/pkg.whl", "size": 482910, "mtime_ms": 1734220000000}, ...]
entries = cm.list_in()

# Download a single file from 'in/' (preserves original mtime on local disk)
# Returns pathlib.Path to the downloaded local file.
local_wheel = cm.pull("code/pkg.whl", local_dest="/content/wheels/pkg.whl")

# Download everything from 'in/' into a directory, preserving relative paths & timestamps
# Returns list[pathlib.Path] of all downloaded files.
downloaded = cm.pull_all("/content/in")
```

#### Pushing Checkpoints & Results to `out/`

```python
# Push a single file to home 'out/' (streamed in chunks, SHA-256 verified, mtime preserved).
# If remote_path is omitted, uses the file's basename ("model.safetensors").
# Returns: {"stored_path": "model.safetensors", "version": 1, "size": 104857600, "sha256": "..."}
receipt = cm.push("/content/outputs/model.safetensors")

# Pushing the same remote_path again automatically creates v2 without overwriting v1:
# Returns: {"stored_path": "runs/exp1/model.v2.safetensors", "version": 2, ...}
receipt_v2 = cm.push("/content/outputs/model.safetensors", remote_path="runs/exp1/model.safetensors")

# Push in-memory bytes or serialized JSON/metrics directly without a temp file
cm.push_bytes(b'{"epoch": 5, "val_loss": 0.142}\n', remote_path="runs/exp1/metrics.json")

# Recursively push all files in a local directory
receipts = cm.push_dir("/content/outputs", remote_prefix="runs/exp1")
```

#### Automatic Folder Watcher & Live Log Streaming

```python
# Recommended pattern for Google Colab / preemptible GPU training loops:
with cm.tee_stdout(stream="train"), cm.watch_dir("/content/checkpoints", remote_prefix="checkpoints"):
    # 1. Every print() and uncaught traceback still displays in Colab AND streams live to
    #    Cloudmaker UI + home 'out/logs/train.log' (auto-versioned per stream session).
    # 2. Any new or updated file settled in /content/checkpoints is automatically pushed
    #    to home 'out/checkpoints/' in the background, plus a final flush on exit.
    train_model(save_dir="/content/checkpoints")

# You can also send explicit structured log messages at any time:
cm.log("Epoch 10 complete — loss=0.0891", stream="train")
```

---

### CLI Reference (`cloumalib` or `python cloumalib.py`)

When installed via `pip install cloumalib`, the `cloumalib` command is available directly on `$PATH` (or run `python cloumalib.py ...` directly; reads `--key cloudmaker.key` or `CLOUDMAKER_KEY` env var):

```bash
# Verify mTLS connection & report runtime status
cloumalib status

# List files available in home 'in/'
cloumalib list

# Pull one file or the entire 'in/' directory
cloumalib pull datasets/train.parquet /content/data/train.parquet
cloumalib pull-all /content/in

# Push a file or directory to home 'out/' (prints JSON receipt with stored versioned path)
cloumalib push /content/model.pt checkpoints/model.pt
cloumalib push-dir /content/outputs runs/run_01

# Watch a directory and auto-push new/updated files until interrupted
cloumalib watch /content/checkpoints --prefix checkpoints

# Stream command output live to both terminal and home 'out/logs/<stream>.log'
python -u train.py 2>&1 | cloumalib tee train
```

---

### Complete Google Colab Bootstrap Template

Upload `cloudmaker.key` into `/content` (and either `!pip install -q cloumalib` or also drop `cloumalib.py` into `/content`), then use this cell at the top of your notebook:

```python
# !pip install -q cloumalib
import subprocess
import sys
import cloumalib

cm = cloumalib.connect("/content/cloudmaker.key")

# 1. Pull all staged packages/inputs from your home 'in/' folder
files = cm.pull_all("/content/in")
print(f"Pulled {len(files)} staged file(s) from Cloudmaker")

# Optional: install any wheels staged in 'in/wheels/'
for whl in (f for f in files if f.suffix == ".whl"):
    subprocess.check_call([sys.executable, "-m", "pip", "install", "--no-deps", str(whl)])

# 2. Run workload with real-time stdout capture and checkpoint syncing
with cm.tee_stdout("colab_run"), cm.watch_dir("/content/outputs", remote_prefix="colab_run"):
    print("Starting GPU job...")
    # --- Your workload writes files into /content/outputs ---
```

---

## Wire Protocol & `cloudmaker.key` Schema

For custom integrations (Rust, Go, C++, `curl`), Cloudmaker speaks **HTTPS over TLS 1.3 with mandatory client-certificate authentication**.

### `cloudmaker.key` Format (JSON)

```json
{
  "version": 1,
  "host": "203.0.113.42",
  "port": 9443,
  "key_id": "a1b2c3d4e5f60718",
  "server_cert_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
  "client_cert_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
  "client_key_pem": "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----\n"
}
```

### HTTPS Endpoints

| Method & Path | Purpose | Headers / Body | Response |
| :--- | :--- | :--- | :--- |
| `GET /api/v1/health` | Verify mTLS handshake & register runtime heartbeat | Optional `X-Client-Host`, `X-Client-Gpu` | `200 OK` `{"ok": true, "key_id": "..."}` |
| `GET /api/v1/in` | List all files in `in/` | — | `200 OK` `{"files": [{"path", "size", "mtime_ms"}]}` |
| `GET /api/v1/in/{*path}` | Stream-download a file from `in/` | — | `200 OK` raw bytes + `X-Source-Mtime` header |
| `POST /api/v1/out/{*path}` | Atomic, auto-versioned upload to `out/` | Raw file body; optional `X-Source-Mtime` (epoch ms), `X-Content-Sha256` (hex) | `201 Created` `{"stored_path", "version", "size", "sha256"}` |
| `POST /api/v1/logs/{stream}` | Append UTF-8 log chunk to `out/logs/{stream}.log` | Raw UTF-8 text body; optional `X-Session-Id` | `200 OK` `{"ok": true, "stored_path": "..."}` |

*(No `PUT`, `PATCH`, or `DELETE` endpoints exist on the server, and `GET` is never exposed on `/api/v1/out`.)*

---

## Building & Cross-Platform Installers

**Cloudmaker** is cross-platform across **Windows**, **macOS**, and **Linux** (and **`cloumalib`** runs on any OS with Python 3.9+):

- **Default Vault Path**: `~/CloudmakerVault` (`%USERPROFILE%\CloudmakerVault` on Windows)
- **User Config Path**: `%APPDATA%\Cloudmaker` (Windows), `~/Library/Application Support/Cloudmaker` (macOS), `~/.config/cloudmaker` (Linux), or `./cloudmaker_config.json` in portable mode.

```powershell
# Run tests & launch from source
cargo test
cargo run --release

# Build native OS install packages & cloumalib PyPI distribution into dist/
.\scripts\build-installer.ps1     # Windows: dist/Cloudmaker-Setup-0.1.0-x64.exe
bash ./scripts/package-macos.sh   # macOS:   dist/Cloudmaker-0.1.0-macos.dmg
bash ./scripts/package-linux.sh   # Linux:   dist/cloudmaker_0.1.0_amd64.deb + .tar.gz
python ./scripts/build-pypi.py    # PyPI:    dist/cloumalib-0.1.0-py3-none-any.whl + .tar.gz
```
*(To publish `cloumalib` to PyPI: `python -m twine upload dist/cloumalib-0.1.0*`. See `.github/workflows/release.yml` for automated multi-OS + PyPI builds via GitHub Actions.)*

---

## License

Released under the [MIT License](./LICENSE).
