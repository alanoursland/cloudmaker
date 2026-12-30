use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use cloudmaker::client_mode::{ClientEvent, request_local_pairing, start_client_session};
use cloudmaker::crypto::StoredIdentity;
use cloudmaker::local_net::{scan_local_servers, start_local_discovery_host};
use cloudmaker::server::{PeerPermissions, start_mtls_server};
use cloudmaker::vault::Vault;
use tokio::sync::mpsc;

#[tokio::test]
async fn gui_to_gui_lan_discovery_approval_crosswire_and_permission_flags() {
    cloudmaker::crypto::install_default_crypto_provider();

    let tmp = tempfile::tempdir().unwrap();
    let vault_one = Arc::new(Vault::open(tmp.path().join("vault_one")).unwrap());
    let vault_two = Arc::new(Vault::open(tmp.path().join("vault_two")).unwrap());

    // Person One stages a file in Person One's `IN/`
    let alpha_src = tmp.path().join("from_person_one.txt");
    fs::write(&alpha_src, b"hello-from-computer-one").unwrap();
    vault_one.stage_local_path_to_in(&alpha_src).unwrap();

    let id_one = StoredIdentity::generate("127.0.0.1").unwrap();
    let (srv_ev_tx, _srv_ev_rx) = mpsc::unbounded_channel();

    let server_one = start_mtls_server(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &id_one,
        vault_one.clone(),
        srv_ev_tx,
        None,
    )
    .await
    .unwrap();
    let main_port = server_one.local_addr.port();

    let (approval_tx, mut approval_rx) = mpsc::unbounded_channel();
    let local_host = start_local_discovery_host(
        "Person-One-PC".to_string(),
        main_port,
        PeerPermissions {
            allow_download: true,
            allow_upload: true,
        },
        &id_one,
        approval_tx,
        None,
    )
    .await
    .unwrap();

    // 1. Person Two scans the local network and discovers "Person-One-PC"
    if local_host.udp_port.is_some() {
        let discovered = scan_local_servers(Duration::from_millis(500)).await.unwrap();
        assert!(
            discovered
                .iter()
                .any(|s| s.machine_name == "Person-One-PC" && s.port == main_port),
            "expected UDP scan to find Person-One-PC, got: {discovered:?}"
        );
    }

    // 2. Person Two (with a non-ASCII apostrophe in machine name) requests pairing -> Person One approves
    let (client_ev_tx, mut client_ev_rx) = mpsc::unbounded_channel();
    let pair_port = local_host.pairing_port;

    let pair_task = tokio::spawn(async move {
        request_local_pairing(
            "127.0.0.1",
            pair_port,
            "Alan’s Laptop",
            None,
            None,
            client_ev_tx,
            None,
        )
        .await
    });

    let pending = tokio::time::timeout(Duration::from_secs(5), approval_rx.recv())
        .await
        .expect("timed out waiting for pairing request")
        .expect("approval channel closed");
    assert_eq!(pending.requester_name, "Alan’s Laptop");

    // Verify Person Two received the identical 6-digit verification code
    let mut client_code = None;
    while let Ok(ev) = client_ev_rx.try_recv() {
        if let ClientEvent::PairingCodeReady {
            verification_code, ..
        } = ev
        {
            client_code = Some(verification_code);
        }
    }
    if client_code.is_none()
        && let Some(ClientEvent::PairingCodeReady {
            verification_code, ..
        }) = client_ev_rx.recv().await
    {
        client_code = Some(verification_code);
    }
    assert_eq!(
        client_code.as_deref(),
        Some(pending.verification_code.as_str()),
        "6-digit verification codes must match on both computers"
    );

    // Person One clicks Allow (both downloads & uploads allowed)
    let granted = PeerPermissions {
        allow_download: true,
        allow_upload: true,
    };
    server_one
        .approve_local_peer(
            pending.requester_name.clone(),
            pending.client_ca_cert_pem,
            &pending.client_leaf_cert_pem,
            granted,
        )
        .unwrap();
    pending.responder.send(Some(granted)).unwrap();

    let approved = pair_task.await.unwrap().expect("pairing should succeed");
    assert_eq!(approved.remote_name, "Person-One-PC");

    // 3. Start crosswired client session on Person Two (verifying non-ASCII machine name works over HTTP headers)
    let (sess_ev_tx, mut sess_ev_rx) = mpsc::unbounded_channel();
    let session_two = start_client_session(
        approved.key_file,
        approved.remote_name,
        "Alan’s Laptop".to_string(),
        approved.permissions,
        vault_two.clone(),
        sess_ev_tx,
        None,
    )
    .await
    .unwrap();

    // Person Two drops a new file into Person Two's `IN/` after connecting
    let beta_src = tmp.path().join("from_person_two.txt");
    fs::write(&beta_src, b"hello-from-computer-two").unwrap();
    vault_two.stage_local_path_to_in(&beta_src).unwrap();
    session_two.sync_now();

    // Wait for both directions (`Person 1 IN -> Person 2 OUT` and `Person 2 IN -> Person 1 OUT`) to complete
    let mut got_received = false;
    let mut got_sent = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    while !(got_received && got_sent) && tokio::time::Instant::now() < deadline {
        if let Ok(Some(ev)) =
            tokio::time::timeout(Duration::from_millis(500), sess_ev_rx.recv()).await
        {
            match ev {
                ClientEvent::FileReceived { receipt }
                    if receipt.stored_path == "from_person_one.txt" =>
                {
                    got_received = true;
                }
                ClientEvent::FileSent { local_path, .. }
                    if local_path == "from_person_two.txt" =>
                {
                    got_sent = true;
                }
                _ => {}
            }
        }
    }

    assert!(got_received, "Person Two OUT/ did not receive Person One's IN/ file");
    assert!(got_sent, "Person Two IN/ file was not sent to Person One's OUT/");
    assert_eq!(
        fs::read(vault_two.out_dir().join("from_person_one.txt")).unwrap(),
        b"hello-from-computer-one"
    );
    assert_eq!(
        fs::read(vault_one.out_dir().join("from_person_two.txt")).unwrap(),
        b"hello-from-computer-two"
    );

    session_two.disconnect();

    // 4. Verify restricted permissions (`allow_download = true, allow_upload = false`) & Denied request
    let (ev3_tx, _ev3_rx) = mpsc::unbounded_channel();
    let pair3 = tokio::spawn(async move {
        request_local_pairing(
            "127.0.0.1",
            pair_port,
            "ReadOnly-Guest",
            None,
            None,
            ev3_tx,
            None,
        )
        .await
    });

    let req3 = tokio::time::timeout(Duration::from_secs(5), approval_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let ro_perms = PeerPermissions {
        allow_download: true,
        allow_upload: false,
    };
    server_one
        .approve_local_peer(
            req3.requester_name,
            req3.client_ca_cert_pem,
            &req3.client_leaf_cert_pem,
            ro_perms,
        )
        .unwrap();
    req3.responder.send(Some(ro_perms)).unwrap();
    let approved3 = pair3.await.unwrap().unwrap();

    // Build a direct mTLS client with Guest's approved key and verify POST /api/v1/out is 403 Forbidden
    let server_ca =
        reqwest::Certificate::from_pem(approved3.key_file.server_cert_pem.as_bytes()).unwrap();
    let guest_id = reqwest::Identity::from_pem(
        format!(
            "{}\n{}",
            approved3.key_file.client_cert_pem.trim(),
            approved3.key_file.client_key_pem.trim()
        )
        .as_bytes(),
    )
    .unwrap();
    let guest_client = reqwest::Client::builder()
        .no_proxy()
        .use_rustls_tls()
        .tls_built_in_root_certs(false)
        .add_root_certificate(server_ca)
        .identity(guest_id)
        .build()
        .unwrap();

    let base_url = format!("https://127.0.0.1:{main_port}");
    let get_ok = guest_client
        .get(format!("{base_url}/api/v1/in"))
        .send()
        .await
        .unwrap();
    assert_eq!(get_ok.status(), reqwest::StatusCode::OK);

    let post_forbidden = guest_client
        .post(format!("{base_url}/api/v1/out/blocked.txt"))
        .body("not-allowed")
        .send()
        .await
        .unwrap();
    assert_eq!(post_forbidden.status(), reqwest::StatusCode::FORBIDDEN);
    assert!(!vault_one.out_dir().join("blocked.txt").exists());

    // 5. Security regression test (Finding #1):
    // Even if a read-only approved peer holds the private key to its approved Client CA and signs a
    // second unapproved leaf certificate, the server MUST reject any TLS connection whose leaf
    // fingerprint is not explicitly registered in `peer_grants` (never falling back to full permissions).
    {
        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, DnType,
            ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SerialNumber, date_time_ymd,
        };

        let rogue_ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        ca_params.not_before = date_time_ymd(2024, 1, 1);
        ca_params.not_after = date_time_ymd(2036, 1, 1);
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(DnType::CommonName, "Rogue Test Peer CA");
        ca_params.distinguished_name = ca_dn;
        let rogue_ca = ca_params.self_signed(&rogue_ca_key).unwrap();

        let make_leaf = |serial: u64, cn: &str| {
            let k = KeyPair::generate().unwrap();
            let mut lp = CertificateParams::default();
            lp.is_ca = IsCa::NoCa;
            lp.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            lp.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
            lp.not_before = date_time_ymd(2024, 1, 1);
            lp.not_after = date_time_ymd(2036, 1, 1);
            lp.serial_number = Some(SerialNumber::from(serial));
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, cn);
            lp.distinguished_name = dn;
            let c = lp.signed_by(&k, &rogue_ca, &rogue_ca_key).unwrap();
            (c.pem(), k.serialize_pem())
        };

        let (leaf1_pem, _leaf1_key) = make_leaf(101, "approved-readonly-leaf");
        let (leaf2_pem, leaf2_key) = make_leaf(102, "unapproved-second-leaf");

        // Host approves ONLY `leaf1_pem` with read-only permissions (`allow_upload: false`)
        server_one
            .approve_local_peer(
                "ReadOnly-CA-Holder".to_string(),
                rogue_ca.pem(),
                &leaf1_pem,
                PeerPermissions {
                    allow_download: true,
                    allow_upload: false,
                },
            )
            .unwrap();

        // Attempt to connect and upload using `leaf2_pem` signed by the same approved `rogue_ca`
        let server_ca2 =
            reqwest::Certificate::from_pem(approved3.key_file.server_cert_pem.as_bytes()).unwrap();
        let rogue_id = reqwest::Identity::from_pem(
            format!("{}\n{}", leaf2_pem.trim(), leaf2_key.trim()).as_bytes(),
        )
        .unwrap();
        let rogue_client = reqwest::Client::builder()
            .no_proxy()
            .use_rustls_tls()
            .tls_built_in_root_certs(false)
            .add_root_certificate(server_ca2)
            .identity(rogue_id)
            .build()
            .unwrap();

        let esc_res = rogue_client
            .post(format!("{base_url}/api/v1/out/escalated.txt"))
            .body("privilege-escalation-attempt")
            .send()
            .await;
        assert!(
            esc_res.is_err(),
            "server must drop ungranted second leaf cert signed by peer CA, got: {esc_res:?}"
        );
        assert!(!vault_one.out_dir().join("escalated.txt").exists());
    }

    // 6. Verify Denied pairing request fails cleanly
    let (ev4_tx, _ev4_rx) = mpsc::unbounded_channel();
    let pair4 = tokio::spawn(async move {
        request_local_pairing(
            "127.0.0.1",
            pair_port,
            "Stranger-PC",
            None,
            None,
            ev4_tx,
            None,
        )
        .await
    });
    let req4 = tokio::time::timeout(Duration::from_secs(5), approval_rx.recv())
        .await
        .unwrap()
        .unwrap();
    req4.responder.send(None).unwrap();
    assert!(pair4.await.unwrap().is_err());

    local_host.stop();
    server_one.stop();
}
