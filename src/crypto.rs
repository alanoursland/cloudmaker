use std::io::BufReader;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType, SerialNumber, date_time_ymd,
};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Persisted cryptographic material stored locally on the home PC (never shared in full).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredIdentity {
    pub key_id: String,
    pub bound_host: String,
    pub server_ca_cert_pem: String,
    pub server_leaf_cert_pem: String,
    pub server_leaf_key_pem: String,
    pub client_ca_cert_pem: String,
    pub client_leaf_cert_pem: String,
    pub client_leaf_key_pem: String,
}

/// Exported `cloudmaker.key` connection file given to the remote cloud runtime.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionKeyFile {
    pub version: u32,
    pub host: String,
    pub port: u16,
    pub key_id: String,
    pub server_cert_pem: String,
    pub client_cert_pem: String,
    pub client_key_pem: String,
}

impl StoredIdentity {
    /// Generates a fresh Mutual-TLS 1.3 ECDSA P-256 identity (Server CA + Leaf, Client CA + Leaf).
    pub fn generate(host: &str) -> Result<Self> {
        let clean_host = if host.trim().is_empty() {
            "127.0.0.1"
        } else {
            host.trim()
        };

        // 1. Server Root CA
        let server_ca_key = KeyPair::generate().context("failed to generate server CA key")?;
        let mut server_ca_params = CertificateParams::default();
        server_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        server_ca_params.key_usages =
            vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        server_ca_params.not_before = date_time_ymd(2024, 1, 1);
        server_ca_params.not_after = date_time_ymd(2036, 1, 1);
        server_ca_params.serial_number = Some(SerialNumber::from(1u64));
        let mut s_ca_dn = DistinguishedName::new();
        s_ca_dn.push(DnType::CommonName, "Cloudmaker Server Root CA");
        server_ca_params.distinguished_name = s_ca_dn;
        let server_ca_cert = server_ca_params
            .self_signed(&server_ca_key)
            .context("failed to self-sign server CA")?;

        // 2. Server Leaf Certificate (includes configured host + localhost + 127.0.0.1 SANs)
        let server_leaf_key = KeyPair::generate().context("failed to generate server leaf key")?;
        let mut server_leaf_params = CertificateParams::default();
        server_leaf_params.is_ca = IsCa::NoCa;
        server_leaf_params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        server_leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        server_leaf_params.not_before = date_time_ymd(2024, 1, 1);
        server_leaf_params.not_after = date_time_ymd(2036, 1, 1);
        server_leaf_params.serial_number = Some(SerialNumber::from(2u64));
        let mut s_leaf_dn = DistinguishedName::new();
        s_leaf_dn.push(DnType::CommonName, clean_host);
        server_leaf_params.distinguished_name = s_leaf_dn;

        let mut sans = vec![
            SanType::IpAddress(IpAddr::from([127, 0, 0, 1])),
            SanType::DnsName("localhost".try_into().expect("valid static DNS name")),
        ];
        if let Ok(ip) = clean_host.parse::<IpAddr>() {
            if !sans.contains(&SanType::IpAddress(ip)) {
                sans.push(SanType::IpAddress(ip));
            }
        } else if let Ok(dns) = clean_host.try_into() {
            let san = SanType::DnsName(dns);
            if !sans.contains(&san) {
                sans.push(san);
            }
        }
        server_leaf_params.subject_alt_names = sans;
        let server_leaf_cert = server_leaf_params
            .signed_by(&server_leaf_key, &server_ca_cert, &server_ca_key)
            .context("failed to sign server leaf certificate")?;

        // 3. Client Root CA (rotatable per key)
        let client_ca_key = KeyPair::generate().context("failed to generate client CA key")?;
        let mut client_ca_params = CertificateParams::default();
        client_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        client_ca_params.key_usages =
            vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        client_ca_params.not_before = date_time_ymd(2024, 1, 1);
        client_ca_params.not_after = date_time_ymd(2036, 1, 1);
        client_ca_params.serial_number = Some(SerialNumber::from(3u64));
        let mut c_ca_dn = DistinguishedName::new();
        c_ca_dn.push(DnType::CommonName, "Cloudmaker Client Auth CA");
        client_ca_params.distinguished_name = c_ca_dn;
        let client_ca_cert = client_ca_params
            .self_signed(&client_ca_key)
            .context("failed to self-sign client CA")?;

        // 4. Client Leaf Certificate
        let client_leaf_key = KeyPair::generate().context("failed to generate client leaf key")?;
        let mut client_leaf_params = CertificateParams::default();
        client_leaf_params.is_ca = IsCa::NoCa;
        client_leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        client_leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        client_leaf_params.not_before = date_time_ymd(2024, 1, 1);
        client_leaf_params.not_after = date_time_ymd(2036, 1, 1);
        client_leaf_params.serial_number = Some(SerialNumber::from(4u64));
        let mut c_leaf_dn = DistinguishedName::new();
        c_leaf_dn.push(DnType::CommonName, "cloudmaker-worker");
        client_leaf_params.distinguished_name = c_leaf_dn;
        let client_leaf_cert = client_leaf_params
            .signed_by(&client_leaf_key, &client_ca_cert, &client_ca_key)
            .context("failed to sign client leaf certificate")?;

        let client_leaf_cert_pem = client_leaf_cert.pem();
        let digest = Sha256::digest(client_leaf_cert_pem.as_bytes());
        let key_id = hex::encode(&digest[..8]);

        Ok(Self {
            key_id,
            bound_host: clean_host.to_string(),
            server_ca_cert_pem: server_ca_cert.pem(),
            server_leaf_cert_pem: server_leaf_cert.pem(),
            server_leaf_key_pem: server_leaf_key.serialize_pem(),
            client_ca_cert_pem: client_ca_cert.pem(),
            client_leaf_cert_pem,
            client_leaf_key_pem: client_leaf_key.serialize_pem(),
        })
    }

    pub fn load_or_generate(path: &Path, host: &str) -> Result<Self> {
        if path.exists() {
            if let Ok(raw) = std::fs::read_to_string(path) {
                if let Ok(existing) = serde_json::from_str::<Self>(&raw) {
                    if existing.bound_host == host.trim() {
                        return Ok(existing);
                    }
                }
            }
        }
        let fresh = Self::generate(host)?;
        fresh.save(path)?;
        Ok(fresh)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let raw = serde_json::to_string_pretty(self)?;
        std::fs::write(path, raw)?;
        Ok(())
    }

    pub fn to_connection_key_file(&self, host: &str, port: u16) -> ConnectionKeyFile {
        ConnectionKeyFile {
            version: 1,
            host: host.trim().to_string(),
            port,
            key_id: self.key_id.clone(),
            server_cert_pem: self.server_ca_cert_pem.clone(),
            client_cert_pem: self.client_leaf_cert_pem.clone(),
            client_key_pem: self.client_leaf_key_pem.clone(),
        }
    }

    /// Builds a strict TLS 1.3-only `rustls::ServerConfig` enforcing mandatory client certificate auth.
    pub fn build_rustls_server_config(&self) -> Result<Arc<rustls::ServerConfig>> {
        let provider = ring_crypto_provider();

        // Trust ONLY our active Client CA
        let mut client_roots = RootCertStore::empty();
        for cert in parse_certs(&self.client_ca_cert_pem)? {
            client_roots
                .add(cert)
                .context("failed to add client CA to RootCertStore")?;
        }

        let client_verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), provider.clone())
                .build()
                .context("failed to build WebPkiClientVerifier")?;

        let mut server_chain = parse_certs(&self.server_leaf_cert_pem)?;
        server_chain.extend(parse_certs(&self.server_ca_cert_pem)?);
        let server_key = parse_private_key(&self.server_leaf_key_pem)?;

        let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .context("failed to select TLS 1.3 protocol version")?
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(server_chain, server_key)
            .context("failed to build rustls ServerConfig")?;

        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(Arc::new(cfg))
    }
}

#[allow(deprecated)]
pub fn ring_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

#[allow(deprecated)]
pub fn install_default_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

pub fn parse_certs(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    let mut reader = BufReader::new(pem.as_bytes());
    let certs = rustls_pemfile::certs(&mut reader)
        .collect::< std::result::Result<Vec<_>, _> >()
        .context("failed to parse PEM certificates")?;
    if certs.is_empty() {
        anyhow::bail!("no certificates found in PEM");
    }
    Ok(certs)
}

pub fn parse_private_key(pem: &str) -> Result<PrivateKeyDer<'static>> {
    let mut reader = BufReader::new(pem.as_bytes());
    rustls_pemfile::private_key(&mut reader)
        .context("failed to parse PEM private key")?
        .context("no private key found in PEM")
}
