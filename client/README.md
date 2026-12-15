# cloumalib — Python Client & CLI for Cloudmaker

**`cloumalib`** is the zero-dependency Python 3.9+ client library and CLI for the **Cloudmaker** desktop Mutual-TLS 1.3 vault — a secure, Dropbox-style alternative to mounting personal Google Drive on ephemeral cloud GPUs (Google Colab A100/L4 runtimes, Spot/Preemptible GCP VMs, and remote batch workers).

- **Zero third-party dependencies**: Uses only the Python standard library (`ssl`, `http.client`, `hashlib`, `pathlib`, `threading`).
- **Mutual-TLS 1.3 authentication**: Connects using the `cloudmaker.key` file exported by your home **Cloudmaker** desktop app.
- **Data-diode safety**:
  - **`in/` (Read-Only)**: Pull staged code, wheels, configs, and datasets (`cm.list_in()`, `cm.pull()`, `cm.pull_all()`).
  - **`out/` (Write-Only, Versioned, No Delete)**: Push checkpoints, metrics, and live stdout logs (`cm.push()`, `cm.push_bytes()`, `cm.watch_dir()`, `cm.tee_stdout()`, `cm.log()`). Identical filenames automatically version (`model.pt` → `model.v2.pt` → `model.v3.pt`) with original modification timestamps preserved.

---

## Installation

```bash
pip install cloumalib
```

Upload the `cloudmaker.key` file exported from the **Cloudmaker** desktop app into your Colab working directory (e.g. `/content/cloudmaker.key`).

---

## Python Quickstart (Google Colab / Cloud GPU)

```python
import cloumalib

cm = cloumalib.connect("cloudmaker.key")

# 1. Pull staged packages/data from home 'in/'
cm.pull_all("/content/in")

# 2. Stream stdout live + auto-sync new checkpoints to home 'out/'
with cm.tee_stdout("train"), cm.watch_dir("/content/checkpoints", remote_prefix="checkpoints"):
    print("Training on GPU...")
    # Write checkpoints into /content/checkpoints — they stream home automatically!

# Or push individual files/bytes explicitly:
receipt = cm.push("/content/final_model.safetensors")
print("Stored as:", receipt["stored_path"], "version:", receipt["version"])
```

---

## CLI Usage

Installing `cloumalib` also provides the `cloumalib` command:

```bash
cloumalib status
cloumalib list
cloumalib pull-all /content/in
cloumalib push /content/model.safetensors checkpoints/model.safetensors
cloumalib watch /content/checkpoints --prefix checkpoints
python -u train.py 2>&1 | cloumalib tee train
```

---

## License

MIT License.
