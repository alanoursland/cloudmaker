#!/usr/bin/env python3
"""
cloumalib — Python Client & CLI for the Cloudmaker desktop vault
(Zero third-party dependencies; Python 3.9+ stdlib only).

Provides Mutual-TLS 1.3 access to a home Cloudmaker server:
  - Read-only package retrieval from `in/` (`list_in`, `pull`, `pull_all`)
  - Write-only, auto-versioned, timestamp-preserving uploads to `out/` (`push`, `push_bytes`, `push_dir`, `watch_dir`)
  - Real-time append-only log streaming (`log`, `tee_stdout`)
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
from pathlib import Path
from typing import Any

__version__ = "0.1.0"
__all__ = [
    "CloudmakerClient",
    "CloudmakerError",
    "DirectoryWatcher",
    "StdoutTee",
    "__version__",
    "connect",
    "main",
]

CHUNK_SIZE = 64 * 1024


class CloudmakerError(RuntimeError):
    """Raised when a Cloudmaker server request fails or violates sandbox rules."""


def _detect_gpu() -> str:
    try:
        out = subprocess.check_output(
            ["nvidia-smi", "--query-gpu=name", "--format=csv,noheader"],
            stderr=subprocess.DEVNULL,
            timeout=2.0,
        )
        names = [line.strip() for line in out.decode("utf-8", errors="replace").splitlines() if line.strip()]
        if names:
            return ", ".join(names)
    except Exception:
        pass
    return "CPU / No NVIDIA GPU"


def _encode_url_path(rel_path: str) -> str:
    normalized = rel_path.replace("\\", "/").lstrip("/")
    segments = [urllib.parse.quote(seg, safe="") for seg in normalized.split("/") if seg]
    if not segments:
        raise ValueError("Remote path cannot be empty")
    return "/".join(segments)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


class CloudmakerClient:
    """Thread-safe Mutual-TLS 1.3 client for Cloudmaker."""

    def __init__(self, key_data: dict[str, Any], timeout: float = 60.0) -> None:
        self.host: str = str(key_data["host"]).strip()
        self.port: int = int(key_data["port"])
        self.key_id: str = str(key_data.get("key_id", ""))
        self.timeout: float = float(timeout)
        self.session_id: str = uuid.uuid4().hex[:12]
        self.client_host: str = socket.gethostname()
        self.client_gpu: str = _detect_gpu()
        self._ssl_ctx: ssl.SSLContext = self._build_ssl_context(key_data)
        self._tls_local = threading.local()

    @staticmethod
    def _build_ssl_context(key_data: dict[str, Any]) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.check_hostname = True
        ctx.load_verify_locations(cadata=key_data["server_cert_pem"])

        # OpenSSL's load_cert_chain requires a file path; create a 0600 temp file and unlink immediately.
        fd, tmp_name = tempfile.mkstemp(prefix="cm_key_", suffix=".pem")
        try:
            try:
                os.chmod(tmp_name, 0o600)
            except OSError:
                pass
            with os.fdopen(fd, "w", encoding="utf-8") as tmp_file:
                tmp_file.write(key_data["client_cert_pem"].strip() + "\n")
                tmp_file.write(key_data["client_key_pem"].strip() + "\n")
            ctx.load_cert_chain(certfile=tmp_name)
        finally:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
        return ctx

    def _open_conn(self) -> http.client.HTTPSConnection:
        return http.client.HTTPSConnection(
            host=self.host,
            port=self.port,
            context=self._ssl_ctx,
            timeout=self.timeout,
        )

    def _get_conn(self) -> http.client.HTTPSConnection:
        conn: http.client.HTTPSConnection | None = getattr(self._tls_local, "conn", None)
        if conn is None:
            conn = self._open_conn()
            self._tls_local.conn = conn
        return conn

    def _reset_conn(self) -> None:
        conn: http.client.HTTPSConnection | None = getattr(self._tls_local, "conn", None)
        self._tls_local.conn = None
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    def _request_json(
        self,
        method: str,
        url_path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        req_headers = {"Accept": "application/json", "Connection": "keep-alive"}
        if headers:
            req_headers.update(headers)
        if body is not None:
            req_headers["Content-Length"] = str(len(body))

        for attempt in range(2):
            conn = self._get_conn()
            try:
                conn.request(method, url_path, body=body, headers=req_headers)
                resp = conn.getresponse()
                raw = resp.read()
                if resp.status >= 400:
                    self._raise_http_error(resp.status, raw)
                return json.loads(raw.decode("utf-8")) if raw else {}
            except (OSError, http.client.HTTPException):
                self._reset_conn()
                if attempt == 0:
                    continue
                raise
        raise CloudmakerError("Request failed after keep-alive reconnect")

    @staticmethod
    def _raise_http_error(status: int, raw: bytes) -> None:
        msg = raw.decode("utf-8", errors="replace")
        try:
            parsed = json.loads(msg)
            if isinstance(parsed, dict) and "error" in parsed:
                msg = str(parsed["error"])
        except Exception:
            pass
        raise CloudmakerError(f"HTTP {status}: {msg}")

    def health(self) -> dict[str, Any]:
        """Verifies the mTLS 1.3 handshake and sends worker hostname & GPU info."""
        return self._request_json(
            "GET",
            "/api/v1/health",
            headers={
                "X-Client-Host": self.client_host,
                "X-Client-Gpu": self.client_gpu,
            },
        )

    # -------------------------------------------------------------------------
    # Reading from `in/` (Cloud Read-Only)
    # -------------------------------------------------------------------------

    def list_in(self) -> list[dict[str, Any]]:
        """Lists all files available in the home `in/` folder."""
        data = self._request_json("GET", "/api/v1/in")
        return list(data.get("files", []))

    def pull(self, remote_path: str, local_dest: str | Path = ".") -> Path:
        """Downloads a single file from `in/` and preserves its original modification timestamp."""
        encoded = _encode_url_path(remote_path)
        dest = Path(local_dest)
        if dest.exists() and dest.is_dir():
            dest = dest / Path(remote_path.replace("\\", "/")).name
        dest.parent.mkdir(parents=True, exist_ok=True)

        tmp_dest = dest.with_name(f".{dest.name}.{uuid.uuid4().hex[:8]}.part")
        for attempt in range(2):
            conn = self._get_conn()
            try:
                conn.request("GET", f"/api/v1/in/{encoded}", headers={"Connection": "keep-alive"})
                resp = conn.getresponse()
                if resp.status >= 400:
                    raw_err = resp.read()
                    self._raise_http_error(resp.status, raw_err)

                mtime_hdr = resp.getheader("X-Source-Mtime")
                with tmp_dest.open("wb") as out_f:
                    while True:
                        chunk = resp.read(CHUNK_SIZE)
                        if not chunk:
                            break
                        out_f.write(chunk)

                if mtime_hdr:
                    try:
                        mtime_sec = int(mtime_hdr) / 1000.0
                        os.utime(tmp_dest, (mtime_sec, mtime_sec))
                    except (ValueError, OSError):
                        pass

                os.replace(tmp_dest, dest)
                return dest
            except (OSError, http.client.HTTPException):
                self._reset_conn()
                try:
                    tmp_dest.unlink(missing_ok=True)
                except OSError:
                    pass
                if attempt == 0:
                    continue
                raise
            except BaseException:
                try:
                    tmp_dest.unlink(missing_ok=True)
                except OSError:
                    pass
                raise
        raise CloudmakerError("Pull failed after keep-alive reconnect")

    def pull_all(self, local_dir: str | Path = "./in") -> list[Path]:
        """Downloads all files from `in/` into `local_dir`, preserving relative paths and timestamps."""
        base = Path(local_dir)
        base.mkdir(parents=True, exist_ok=True)
        downloaded: list[Path] = []
        for entry in self.list_in():
            rel = str(entry["path"])
            target = base / Path(*rel.split("/"))
            downloaded.append(self.pull(rel, target))
        return downloaded

    # -------------------------------------------------------------------------
    # Writing to `out/` (Cloud Write-Only, Auto-Versioned, No Delete)
    # -------------------------------------------------------------------------

    def push(
        self,
        local_path: str | Path,
        remote_path: str | None = None,
        verify_sha256: bool = True,
        retries: int = 2,
    ) -> dict[str, Any]:
        """
        Streams a local file to `out/{remote_path}` without overwriting existing files.
        Identical names are automatically versioned (`name.ext` -> `name.v2.ext` -> `name.v3.ext`).
        """
        src = Path(local_path)
        if not src.is_file():
            raise FileNotFoundError(f"Local file does not exist: {src}")

        target_rel = remote_path if remote_path else src.name
        encoded = _encode_url_path(target_rel)
        st = src.stat()
        size = st.st_size
        mtime_ms = int(st.st_mtime * 1000)
        sha_hex = _sha256_file(src) if verify_sha256 else ""

        last_err: Exception | None = None
        for attempt in range(retries + 1):
            conn = self._get_conn()
            try:
                conn.putrequest("POST", f"/api/v1/out/{encoded}")
                conn.putheader("Connection", "keep-alive")
                conn.putheader("Content-Type", "application/octet-stream")
                conn.putheader("Content-Length", str(size))
                conn.putheader("X-Source-Mtime", str(mtime_ms))
                if sha_hex:
                    conn.putheader("X-Content-Sha256", sha_hex)
                conn.endheaders()

                with src.open("rb") as f:
                    while True:
                        chunk = f.read(CHUNK_SIZE)
                        if not chunk:
                            break
                        conn.send(chunk)

                resp = conn.getresponse()
                raw = resp.read()
                if resp.status >= 400:
                    self._raise_http_error(resp.status, raw)
                return json.loads(raw.decode("utf-8"))
            except (OSError, http.client.HTTPException) as exc:
                self._reset_conn()
                last_err = exc
                if attempt < retries:
                    time.sleep(0.5 * (attempt + 1))
                    continue
                raise

        raise CloudmakerError(f"Upload failed: {last_err}")

    def push_bytes(
        self,
        data: bytes,
        remote_path: str,
        mtime_ms: int | None = None,
    ) -> dict[str, Any]:
        """Uploads in-memory bytes directly to `out/{remote_path}`."""
        encoded = _encode_url_path(remote_path)
        ts = mtime_ms if mtime_ms is not None else int(time.time() * 1000)
        sha_hex = hashlib.sha256(data).hexdigest()
        return self._request_json(
            "POST",
            f"/api/v1/out/{encoded}",
            body=data,
            headers={
                "Content-Type": "application/octet-stream",
                "X-Source-Mtime": str(ts),
                "X-Content-Sha256": sha_hex,
            },
        )

    def push_dir(self, local_dir: str | Path, remote_prefix: str = "") -> list[dict[str, Any]]:
        """Recursively pushes all files under `local_dir` to `out/`."""
        base = Path(local_dir)
        if not base.is_dir():
            raise NotADirectoryError(f"Not a directory: {base}")
        prefix = remote_prefix.strip("/\\").replace("\\", "/")
        receipts: list[dict[str, Any]] = []
        for path in sorted(base.rglob("*")):
            if path.is_file() and not path.name.endswith(".part"):
                rel = path.relative_to(base).as_posix()
                remote = f"{prefix}/{rel}" if prefix else rel
                receipts.append(self.push(path, remote_path=remote))
        return receipts

    def watch_dir(
        self,
        local_dir: str | Path,
        remote_prefix: str = "",
        poll_interval: float = 2.0,
    ) -> "DirectoryWatcher":
        """Starts a background watcher that auto-pushes new or modified files once writes settle."""
        watcher = DirectoryWatcher(
            client=self,
            local_dir=Path(local_dir),
            remote_prefix=remote_prefix,
            poll_interval=poll_interval,
        )
        watcher.start()
        return watcher

    # -------------------------------------------------------------------------
    # Live Append-Only Logging (`out/logs/`)
    # -------------------------------------------------------------------------

    def log(self, message: str, stream: str = "session") -> dict[str, Any]:
        """Appends a log message immediately to `out/logs/{stream}.log` and the live UI console."""
        text = message if message.endswith("\n") else message + "\n"
        return self._send_raw_log(text, stream=stream)

    def _send_raw_log(self, raw_text: str, stream: str = "session") -> dict[str, Any]:
        clean_stream = urllib.parse.quote(stream.strip() or "session", safe="")
        return self._request_json(
            "POST",
            f"/api/v1/logs/{clean_stream}",
            body=raw_text.encode("utf-8", errors="replace"),
            headers={
                "Content-Type": "text/plain; charset=utf-8",
                "X-Session-Id": self.session_id,
            },
        )

    def tee_stdout(self, stream: str = "stdout", flush_interval: float = 0.5) -> "StdoutTee":
        """Mirrors `sys.stdout` and `sys.stderr` locally while streaming lines live to Cloudmaker."""
        return StdoutTee(self, stream=stream, flush_interval=flush_interval)


class DirectoryWatcher:
    """Polls a directory in the background and uploads files whose size & mtime have stabilized."""

    def __init__(
        self,
        client: CloudmakerClient,
        local_dir: Path,
        remote_prefix: str = "",
        poll_interval: float = 2.0,
    ) -> None:
        self.client = client
        self.local_dir = local_dir
        self.remote_prefix = remote_prefix.strip("/\\").replace("\\", "/")
        self.poll_interval = max(0.25, float(poll_interval))
        self._stop_event = threading.Event()
        self._pushed_signatures: dict[str, tuple[int, int]] = {}
        self._seen_candidate: dict[str, tuple[int, int]] = {}
        self._thread = threading.Thread(target=self._run, name="cloudmaker-watcher", daemon=True)
        self._started = False

    def start(self) -> "DirectoryWatcher":
        self.local_dir.mkdir(parents=True, exist_ok=True)
        if not self._started:
            self._started = True
            self._thread.start()
        return self

    def stop(self) -> None:
        if self._started:
            self._stop_event.set()
            self._thread.join(timeout=30.0)
        # Final synchronous sweep so files written right before exit are never missed
        self._scan(require_settled=False)

    def __enter__(self) -> "DirectoryWatcher":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    def _run(self) -> None:
        while not self._stop_event.wait(self.poll_interval):
            self._scan(require_settled=True)

    def _scan(self, require_settled: bool) -> None:
        if not self.local_dir.exists():
            return
        for path in sorted(self.local_dir.rglob("*")):
            if not path.is_file() or path.name.endswith((".part", ".tmp")):
                continue
            try:
                st = path.stat()
            except OSError:
                continue
            rel = path.relative_to(self.local_dir).as_posix()
            sig = (st.st_size, st.st_mtime_ns)
            if self._pushed_signatures.get(rel) == sig:
                continue
            if require_settled and self._seen_candidate.get(rel) != sig:
                self._seen_candidate[rel] = sig
                continue

            remote = f"{self.remote_prefix}/{rel}" if self.remote_prefix else rel
            try:
                self.client.push(path, remote_path=remote)
                self._pushed_signatures[rel] = sig
            except Exception as err:
                sys.__stderr__.write(f"[cloudmaker] background push failed for {rel}: {err}\n")


class _TeeWriter:
    def __init__(self, original: Any, buffer_cb: Any) -> None:
        self._original = original
        self._buffer_cb = buffer_cb

    def write(self, data: str) -> int:
        n = self._original.write(data)
        if data:
            self._buffer_cb(data)
        return n

    def flush(self) -> None:
        self._original.flush()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._original, name)


class StdoutTee:
    """Context manager that mirrors `sys.stdout` & `sys.stderr` to Cloudmaker in real time."""

    def __init__(self, client: CloudmakerClient, stream: str = "stdout", flush_interval: float = 0.5) -> None:
        self.client = client
        self.stream = stream
        self.flush_interval = max(0.1, float(flush_interval))
        self._lock = threading.Lock()
        self._chunks: list[str] = []
        self._stop_event = threading.Event()
        self._orig_stdout: Any = None
        self._orig_stderr: Any = None
        self._thread: threading.Thread | None = None
        self._active = False

    def start(self) -> "StdoutTee":
        if self._active:
            return self
        self._active = True
        self._stop_event.clear()
        self._orig_stdout = sys.stdout
        self._orig_stderr = sys.stderr
        sys.stdout = _TeeWriter(self._orig_stdout, self._enqueue)  # type: ignore[assignment]
        sys.stderr = _TeeWriter(self._orig_stderr, self._enqueue)  # type: ignore[assignment]
        self._thread = threading.Thread(target=self._flush_loop, name="cloudmaker-log-tee", daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if not self._active:
            return
        self._active = False
        sys.stdout = self._orig_stdout
        sys.stderr = self._orig_stderr
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=10.0)
        self._flush_now()

    def __enter__(self) -> "StdoutTee":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if exc_type is not None:
            import traceback

            tb_text = "".join(traceback.format_exception(exc_type, exc, tb))
            self._enqueue(tb_text)
        self.stop()

    def _enqueue(self, data: str) -> None:
        with self._lock:
            self._chunks.append(data)

    def _flush_loop(self) -> None:
        while not self._stop_event.wait(self.flush_interval):
            self._flush_now()

    def _flush_now(self) -> None:
        with self._lock:
            if not self._chunks:
                return
            payload = "".join(self._chunks)
            self._chunks.clear()
        try:
            self.client._send_raw_log(payload, stream=self.stream)
        except Exception as err:
            if self._orig_stderr is not None:
                self._orig_stderr.write(f"[cloudmaker] log stream flush error: {err}\n")


def connect(key_path: str | Path | None = None, timeout: float = 60.0) -> CloudmakerClient:
    """Loads `cloudmaker.key`, verifies the Mutual-TLS 1.3 connection, and returns a connected client."""
    resolved = Path(key_path or os.environ.get("CLOUDMAKER_KEY", "cloudmaker.key"))
    if not resolved.is_file():
        raise FileNotFoundError(
            f"Cloudmaker key file not found at '{resolved}'. "
            "Export 'cloudmaker.key' from the Cloudmaker UI and place it in your working directory."
        )
    key_data = json.loads(resolved.read_text(encoding="utf-8"))
    client = CloudmakerClient(key_data, timeout=timeout)
    client.health()
    return client


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cloumalib",
        description="cloumalib — Mutual-TLS 1.3 Python client CLI for Cloudmaker",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--key",
        default=os.environ.get("CLOUDMAKER_KEY", "cloudmaker.key"),
        help="Path to cloudmaker.key (default: ./cloudmaker.key or $CLOUDMAKER_KEY)",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status", help="Verify mTLS handshake and report worker health")
    sub.add_parser("list", help="List staged files available in home in/")

    p_pull = sub.add_parser("pull", help="Download a single file from home in/")
    p_pull.add_argument("remote_path")
    p_pull.add_argument("local_dest", nargs="?", default=".")

    p_pull_all = sub.add_parser("pull-all", help="Download all files from home in/")
    p_pull_all.add_argument("local_dir", nargs="?", default="./in")

    p_push = sub.add_parser("push", help="Upload a file to home out/ (auto-versioned)")
    p_push.add_argument("local_path")
    p_push.add_argument("remote_path", nargs="?", default=None)

    p_push_dir = sub.add_parser("push-dir", help="Recursively upload a directory to home out/")
    p_push_dir.add_argument("local_dir")
    p_push_dir.add_argument("remote_prefix", nargs="?", default="")

    p_watch = sub.add_parser("watch", help="Watch a directory and auto-push settled files")
    p_watch.add_argument("local_dir")
    p_watch.add_argument("--prefix", default="")
    p_watch.add_argument("--interval", type=float, default=2.0)

    p_log = sub.add_parser("log", help="Send a single log line to out/logs/<stream>.log")
    p_log.add_argument("stream")
    p_log.add_argument("message")

    p_tee = sub.add_parser("tee", help="Read stdin, echo to stdout, and stream live to Cloudmaker")
    p_tee.add_argument("stream", nargs="?", default="stdout")

    args = parser.parse_args(argv)
    cm = connect(args.key)

    if args.cmd == "status":
        info = cm.health()
        print(json.dumps({"ok": info.get("ok"), "host": cm.host, "port": cm.port, "key_id": info.get("key_id"), "gpu": cm.client_gpu}, indent=2))
    elif args.cmd == "list":
        for entry in cm.list_in():
            print(f"{entry['size']:>12}  {entry['path']}")
    elif args.cmd == "pull":
        dest = cm.pull(args.remote_path, args.local_dest)
        print(str(dest))
    elif args.cmd == "pull-all":
        files = cm.pull_all(args.local_dir)
        print(f"Pulled {len(files)} file(s) into {args.local_dir}")
    elif args.cmd == "push":
        receipt = cm.push(args.local_path, args.remote_path)
        print(json.dumps(receipt))
    elif args.cmd == "push-dir":
        receipts = cm.push_dir(args.local_dir, args.remote_prefix)
        print(json.dumps(receipts, indent=2))
    elif args.cmd == "watch":
        print(f"Watching {args.local_dir} -> out/{args.prefix} (Ctrl+C to stop)...")
        watcher = cm.watch_dir(args.local_dir, remote_prefix=args.prefix, poll_interval=args.interval)
        try:
            while True:
                time.sleep(1.0)
        except KeyboardInterrupt:
            print("\nFlushing remaining files...")
            watcher.stop()
    elif args.cmd == "log":
        ack = cm.log(args.message, stream=args.stream)
        print(json.dumps(ack))
    elif args.cmd == "tee":
        for line in sys.stdin:
            sys.stdout.write(line)
            sys.stdout.flush()
            cm._send_raw_log(line, stream=args.stream)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
