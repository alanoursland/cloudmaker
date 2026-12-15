use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;

use cloudmaker::crypto::StoredIdentity;
use cloudmaker::server::{HealthResponse, ListInResponse, LogAckResponse, start_mtls_server};
use cloudmaker::vault::{UploadReceipt, Vault, system_time_to_ms};
use reqwest::{Certificate, Client, Identity, StatusCode};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

fn build_mtls_reqwest_client(identity: &StoredIdentity) -> Client {
    let server_ca = Certificate::from_pem(identity.server_ca_cert_pem.as_bytes())
        .expect("valid server CA PEM");
    let combined_client_pem = format!(
        "{}\n{}",
        identity.client_leaf_cert_pem.trim(),
        identity.client_leaf_key_pem.trim()
    );
    let client_id =
        Identity::from_pem(combined_client_pem.as_bytes()).expect("valid client identity PEM");

    Client::builder()
        .no_proxy()
        .use_rustls_tls()
        .tls_built_in_root_certs(false)
        .add_root_certificate(server_ca)
        .identity(client_id)
        .min_tls_version(reqwest::tls::Version::TLS_1_3)
        .build()
        .expect("failed building mTLS reqwest client")
}

#[tokio::test]
async fn end_to_end_mtls_data_diode_versioning_and_key_rotation() {
    cloudmaker::crypto::install_default_crypto_provider();

    let tmp = tempfile::tempdir().unwrap();
    let vault = Arc::new(Vault::open(tmp.path().join("vault")).unwrap());

    // Stage an input file into `in/`
    let sample_src = tmp.path().join("package.whl");
    fs::write(&sample_src, b"wheel-binary-payload-v1").unwrap();
    vault.stage_local_path_to_in(&sample_src).unwrap();

    let identity = StoredIdentity::generate("127.0.0.1").unwrap();
    let (events_tx, _events_rx) = mpsc::unbounded_channel();

    let server = start_mtls_server(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &identity,
        vault.clone(),
        events_tx,
        None,
    )
    .await
    .unwrap();
    let base_url = format!("https://127.0.0.1:{}", server.local_addr.port());

    // 1. Unauthenticated client (trusts server CA, but presents NO client cert) MUST fail TLS handshake
    let unauth_client = Client::builder()
        .no_proxy()
        .use_rustls_tls()
        .tls_built_in_root_certs(false)
        .add_root_certificate(
            Certificate::from_pem(identity.server_ca_cert_pem.as_bytes()).unwrap(),
        )
        .pool_max_idle_per_host(0)
        .build()
        .unwrap();
    assert!(
        unauth_client
            .get(format!("{base_url}/api/v1/health"))
            .send()
            .await
            .is_err(),
        "unauthenticated client without client certificate must fail mTLS handshake"
    );

    // 2. Wrong client key MUST fail TLS handshake
    let rogue_identity = StoredIdentity::generate("127.0.0.1").unwrap();
    let rogue_pem = format!(
        "{}\n{}",
        rogue_identity.client_leaf_cert_pem.trim(),
        rogue_identity.client_leaf_key_pem.trim()
    );
    let rogue_client = Client::builder()
        .no_proxy()
        .use_rustls_tls()
        .tls_built_in_root_certs(false)
        .add_root_certificate(
            Certificate::from_pem(identity.server_ca_cert_pem.as_bytes()).unwrap(),
        )
        .identity(Identity::from_pem(rogue_pem.as_bytes()).unwrap())
        .pool_max_idle_per_host(0)
        .build()
        .unwrap();
    assert!(
        rogue_client
            .get(format!("{base_url}/api/v1/health"))
            .send()
            .await
            .is_err(),
        "client with wrong certificate must fail mTLS handshake"
    );

    // 3. Valid mTLS client succeeds on health, list_in, and pull
    let client = build_mtls_reqwest_client(&identity);
    let health: HealthResponse = client
        .get(format!("{base_url}/api/v1/health"))
        .header("X-Client-Host", "colab-a100")
        .header("X-Client-Gpu", "NVIDIA A100-SXM4-40GB")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(health.ok);
    assert_eq!(health.key_id, identity.key_id);

    let listing: ListInResponse = client
        .get(format!("{base_url}/api/v1/in"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(listing.files.len(), 1);
    assert_eq!(listing.files[0].path, "package.whl");

    let pulled = client
        .get(format!("{base_url}/api/v1/in/package.whl"))
        .send()
        .await
        .unwrap();
    assert_eq!(pulled.status(), StatusCode::OK);
    assert!(pulled.headers().contains_key("x-source-mtime"));
    assert_eq!(
        pulled.bytes().await.unwrap().as_ref(),
        b"wheel-binary-payload-v1"
    );

    // 4. Data-diode enforcement: cannot write to `in/`, cannot read or delete from `out/`
    let write_in_resp = client
        .post(format!("{base_url}/api/v1/in/package.whl"))
        .body("tamper")
        .send()
        .await
        .unwrap();
    assert_eq!(write_in_resp.status(), StatusCode::METHOD_NOT_ALLOWED);

    // 5. Upload twice to `out/` -> auto-versions without overwriting, preserves exact timestamp
    let payload_v1 = b"checkpoint-epoch-1";
    let sha_v1 = hex::encode(Sha256::digest(payload_v1));
    let mtime_v1: i64 = 1_725_000_000_000;

    let r1: UploadReceipt = client
        .post(format!("{base_url}/api/v1/out/runs/model.safetensors"))
        .header("X-Source-Mtime", mtime_v1.to_string())
        .header("X-Content-Sha256", &sha_v1)
        .body(payload_v1.as_slice())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r1.stored_path, "runs/model.safetensors");
    assert_eq!(r1.version, 1);

    let payload_v2 = b"checkpoint-epoch-2-improved";
    let sha_v2 = hex::encode(Sha256::digest(payload_v2));
    let mtime_v2: i64 = 1_725_003_600_000;

    let r2: UploadReceipt = client
        .post(format!("{base_url}/api/v1/out/runs/model.safetensors"))
        .header("X-Source-Mtime", mtime_v2.to_string())
        .header("X-Content-Sha256", &sha_v2)
        .body(payload_v2.as_slice())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r2.stored_path, "runs/model.v2.safetensors");
    assert_eq!(r2.version, 2);

    // Verify neither reading nor deleting `out/` is permitted
    let read_out = client
        .get(format!("{base_url}/api/v1/out/runs/model.safetensors"))
        .send()
        .await
        .unwrap();
    assert_eq!(read_out.status(), StatusCode::METHOD_NOT_ALLOWED);

    let del_out = client
        .delete(format!("{base_url}/api/v1/out/runs/model.safetensors"))
        .send()
        .await
        .unwrap();
    assert_eq!(del_out.status(), StatusCode::METHOD_NOT_ALLOWED);

    // Verify disk contents & preserved mtimes
    let f1 = vault.out_dir().join("runs").join("model.safetensors");
    let f2 = vault.out_dir().join("runs").join("model.v2.safetensors");
    assert_eq!(fs::read(&f1).unwrap(), payload_v1);
    assert_eq!(fs::read(&f2).unwrap(), payload_v2);
    assert_eq!(
        system_time_to_ms(fs::metadata(&f1).unwrap().modified().unwrap()),
        mtime_v1
    );
    assert_eq!(
        system_time_to_ms(fs::metadata(&f2).unwrap().modified().unwrap()),
        mtime_v2
    );

    // 6. Bad SHA-256 upload is rejected and never creates v3
    let bad_sha_resp = client
        .post(format!("{base_url}/api/v1/out/runs/model.safetensors"))
        .header(
            "X-Content-Sha256",
            "0000000000000000000000000000000000000000000000000000000000000000",
        )
        .body("corrupted-bytes")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_sha_resp.status(), StatusCode::BAD_REQUEST);
    assert!(
        !vault
            .out_dir()
            .join("runs")
            .join("model.v3.safetensors")
            .exists()
    );

    // 7. Live append-only log streaming & session versioning
    let ack1: LogAckResponse = client
        .post(format!("{base_url}/api/v1/logs/train"))
        .header("X-Session-Id", "colab-run-1")
        .body("step 1 loss=0.9\n")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ack2: LogAckResponse = client
        .post(format!("{base_url}/api/v1/logs/train"))
        .header("X-Session-Id", "colab-run-1")
        .body("step 2 loss=0.4\n")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ack1.stored_path, "logs/train.log");
    assert_eq!(ack2.stored_path, "logs/train.log");

    // New session creates `logs/train.v2.log` without overwriting run 1
    let ack_run2: LogAckResponse = client
        .post(format!("{base_url}/api/v1/logs/train"))
        .header("X-Session-Id", "colab-run-2")
        .body("fresh session\n")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ack_run2.stored_path, "logs/train.v2.log");
    assert_eq!(
        fs::read_to_string(vault.out_dir().join("logs").join("train.log")).unwrap(),
        "step 1 loss=0.9\nstep 2 loss=0.4\n"
    );

    // 8. Live key rotation immediately revokes old client key on new connections
    let rotated = StoredIdentity::generate("127.0.0.1").unwrap();
    server.update_identity(&rotated).unwrap();

    let old_fresh_conn = Client::builder()
        .no_proxy()
        .use_rustls_tls()
        .tls_built_in_root_certs(false)
        .add_root_certificate(
            Certificate::from_pem(identity.server_ca_cert_pem.as_bytes()).unwrap(),
        )
        .identity(
            Identity::from_pem(
                format!(
                    "{}\n{}",
                    identity.client_leaf_cert_pem.trim(),
                    identity.client_leaf_key_pem.trim()
                )
                .as_bytes(),
            )
            .unwrap(),
        )
        .pool_max_idle_per_host(0)
        .build()
        .unwrap();
    assert!(
        old_fresh_conn
            .get(format!("{base_url}/api/v1/health"))
            .send()
            .await
            .is_err(),
        "rotated-out key must be rejected immediately"
    );

    let new_client = build_mtls_reqwest_client(&rotated);
    let rotated_health: HealthResponse = new_client
        .get(format!("{base_url}/api/v1/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rotated_health.key_id, rotated.key_id);

    server.stop();
}

#[tokio::test]
async fn python_stdlib_client_interoperability_over_mtls() {
    cloudmaker::crypto::install_default_crypto_provider();

    // Locate Python 3 (`py -3` on Windows, or `python3`)
    let py_check = std::process::Command::new("py")
        .args(["-3", "--version"])
        .output();
    if py_check.map(|o| !o.status.success()).unwrap_or(true) {
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let vault = Arc::new(Vault::open(tmp.path().join("vault")).unwrap());

    // Stage an input package in `in/`
    let pkg_src = tmp.path().join("config.json");
    fs::write(&pkg_src, br#"{"lr": 0.0003, "epochs": 5}"#).unwrap();
    vault.stage_local_path_to_in(&pkg_src).unwrap();

    let identity = StoredIdentity::generate("127.0.0.1").unwrap();
    let (events_tx, _events_rx) = mpsc::unbounded_channel();

    let server = start_mtls_server(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &identity,
        vault.clone(),
        events_tx,
        None,
    )
    .await
    .unwrap();
    let port = server.local_addr.port();

    // Export `cloudmaker.key` + `cloumalib.py` into a simulated remote Colab `/content` folder
    let remote_dir = tmp.path().join("colab_content");
    fs::create_dir_all(&remote_dir).unwrap();
    let key_file = identity.to_connection_key_file("127.0.0.1", port);
    fs::write(
        remote_dir.join("cloudmaker.key"),
        serde_json::to_string_pretty(&key_file).unwrap(),
    )
    .unwrap();
    fs::write(
        remote_dir.join("cloumalib.py"),
        cloudmaker::EMBEDDED_PYTHON_CLIENT,
    )
    .unwrap();

    let test_script = r#"
import pathlib, time
import cloumalib

cm = cloumalib.connect("cloudmaker.key")

# 1. Pull staged packages from home in/
pulled = cm.pull_all("in_local")
assert len(pulled) == 1, f"expected 1 pulled file, got {pulled}"
assert pathlib.Path("in_local/config.json").read_text() == '{"lr": 0.0003, "epochs": 5}'

# 2. Push duplicate checkpoint names -> verify v1 and v2
ckpt = pathlib.Path("weights.safetensors")
ckpt.write_bytes(b"weights-step-100")
r1 = cm.push(ckpt, remote_path="exp/weights.safetensors")
assert r1["version"] == 1 and r1["stored_path"] == "exp/weights.safetensors", r1

ckpt.write_bytes(b"weights-step-200")
r2 = cm.push(ckpt, remote_path="exp/weights.safetensors")
assert r2["version"] == 2 and r2["stored_path"] == "exp/weights.v2.safetensors", r2

# 3. Live stdout tee + directory watcher
out_watch = pathlib.Path("watched_ckpts")
with cm.tee_stdout("colab_job"), cm.watch_dir(out_watch, remote_prefix="watched", poll_interval=0.25):
    print("Epoch 1 loss=0.321")
    (out_watch / "final.pt").write_bytes(b"final-model-bytes")
    time.sleep(0.1)
"#;
    let script_path = remote_dir.join("run_test.py");
    fs::write(&script_path, test_script).unwrap();

    // Spawn Python in a blocking thread so the Tokio server loop keeps servicing mTLS requests!
    let remote_dir_clone = remote_dir.clone();
    let py_out = tokio::task::spawn_blocking(move || {
        std::process::Command::new("py")
            .args(["-3", "run_test.py"])
            .current_dir(&remote_dir_clone)
            .output()
            .expect("failed running py -3")
    })
    .await
    .unwrap();

    if !py_out.status.success() {
        panic!(
            "Python client interoperability failed!\nSTDOUT:\n{}\nSTDERR:\n{}",
            String::from_utf8_lossy(&py_out.stdout),
            String::from_utf8_lossy(&py_out.stderr)
        );
    }

    // Verify files landed in home vault `out/` properly versioned and intact
    assert_eq!(
        fs::read(vault.out_dir().join("exp").join("weights.safetensors")).unwrap(),
        b"weights-step-100"
    );
    assert_eq!(
        fs::read(vault.out_dir().join("exp").join("weights.v2.safetensors")).unwrap(),
        b"weights-step-200"
    );
    assert_eq!(
        fs::read(vault.out_dir().join("watched").join("final.pt")).unwrap(),
        b"final-model-bytes"
    );
    let log_contents =
        fs::read_to_string(vault.out_dir().join("logs").join("colab_job.log")).unwrap();
    assert!(
        log_contents.contains("Epoch 1 loss=0.321"),
        "unexpected log contents: {log_contents}"
    );

    server.stop();
}

#[tokio::test]
async fn throttles_rapid_unauthenticated_connection_spam() {
    cloudmaker::crypto::install_default_crypto_provider();

    let tmp = tempfile::tempdir().unwrap();
    let vault = Arc::new(Vault::open(tmp.path().join("vault")).unwrap());
    let identity = StoredIdentity::generate("127.0.0.1").unwrap();
    let (events_tx, _events_rx) = mpsc::unbounded_channel();

    let server = start_mtls_server(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &identity,
        vault,
        events_tx,
        None,
    )
    .await
    .unwrap();
    let base_url = format!("https://127.0.0.1:{}", server.local_addr.port());

    let spam_client = Client::builder()
        .no_proxy()
        .use_rustls_tls()
        .tls_built_in_root_certs(false)
        .add_root_certificate(
            Certificate::from_pem(identity.server_ca_cert_pem.as_bytes()).unwrap(),
        )
        .pool_max_idle_per_host(0)
        .build()
        .unwrap();

    // 3 sequential failed handshakes must incur global pacing + per-IP progressive backoff (>= 1.2s)
    let started = std::time::Instant::now();
    for _ in 0..3 {
        let _ = spam_client.get(format!("{base_url}/api/v1/health")).send().await;
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed >= std::time::Duration::from_millis(1200),
        "expected connection spam to be delayed by >=1.2s, took {elapsed:?}"
    );

    server.stop();
}
