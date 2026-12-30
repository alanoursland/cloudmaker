use std::io::BufReader;
use std::net::{IpAddr, Ipv6Addr};
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType, SerialNumber, date_time_ymd,
};
use rustls::RootCertStore;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Persisted cryptographic material stored locally on the home PC (never shared in full).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredIdentity {
    #[serde(default)]
    pub schema_version: u32,
    pub key_id: String,
    pub bound_host: String,
    #[serde(default)]
    pub covered_ips: Vec<String>,
    pub server_ca_cert_pem: String,
    #[serde(default)]
    pub server_ca_key_pem: String,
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
    /// Generates a fresh Mutual-TLS 1.3 ECDSA P-256 identity (Server CA + Leaf, Client CA + Leaf),
    /// embedding SANs for `host`, localhost, IPv4/IPv6 loopback, and all active local/Tailscale NIC IPs.
    pub fn generate(host: &str) -> Result<Self> {
        let clean_host = normalize_host(host);

        // 1. Server Root CA
        let server_ca_key = KeyPair::generate().context("failed to generate server CA key")?;
        let server_ca_cert = build_server_ca_params()
            .self_signed(&server_ca_key)
            .context("failed to self-sign server CA")?;

        // 2. Server Leaf Certificate
        let local_ips = crate::upnp::detect_all_local_ips();
        let (server_leaf_cert_pem, server_leaf_key_pem, covered_ips) =
            sign_server_leaf(clean_host, &local_ips, &server_ca_cert, &server_ca_key)?;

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
            schema_version: 4,
            key_id,
            bound_host: clean_host.to_string(),
            covered_ips,
            server_ca_cert_pem: server_ca_cert.pem(),
            server_ca_key_pem: server_ca_key.serialize_pem(),
            server_leaf_cert_pem,
            server_leaf_key_pem,
            client_ca_cert_pem: client_ca_cert.pem(),
            client_leaf_cert_pem,
            client_leaf_key_pem: client_leaf_key.serialize_pem(),
        })
    }

    /// Checks whether this identity matches `host` and its server leaf SANs cover all active local IPs.
    pub fn covers_current_network(&self, host: &str) -> bool {
        let clean_host = normalize_host(host);
        if self.schema_version < 4
            || self.server_ca_key_pem.is_empty()
            || self.bound_host != clean_host
        {
            return false;
        }
        crate::upnp::detect_all_local_ips()
            .into_iter()
            .all(|ip| ip.is_loopback() || self.covered_ips.contains(&ip.to_string()))
    }

    /// Ensures the server leaf certificate covers `host` and all currently active local/Tailscale/IPv6
    /// addresses by re-signing **only** `server_leaf_cert_pem` with `server_ca_key_pem`.
    /// Preserves `server_ca_cert_pem`, `client_ca_cert_pem`, `client_leaf_cert_pem`, and `key_id`
    /// so previously exported `cloudmaker.key` files remain valid across Wi-Fi, VPN, or SLAAC IPv6 changes.
    pub fn ensure_network_coverage(&mut self, host: &str) -> Result<bool> {
        if self.covers_current_network(host) {
            return Ok(false);
        }
        let local_ips = crate::upnp::detect_all_local_ips();
        self.refresh_server_leaf_with_ips(host, &local_ips)?;
        Ok(true)
    }

    pub fn refresh_server_leaf_with_ips(&mut self, host: &str, local_ips: &[IpAddr]) -> Result<()> {
        let clean_host = normalize_host(host);
        if self.server_ca_key_pem.trim().is_empty() {
            // One-time upgrade path for legacy pre-v4 `.identity.json` files lacking `server_ca_key_pem`
            *self = Self::generate(clean_host)?;
            return Ok(());
        }

        let server_ca_key = KeyPair::from_pem(&self.server_ca_key_pem)
            .context("failed parsing stored server_ca_key_pem")?;
        let server_ca_issuer = build_server_ca_params()
            .self_signed(&server_ca_key)
            .context("failed reconstructing Server CA issuer")?;

        let (leaf_cert_pem, leaf_key_pem, covered_ips) =
            sign_server_leaf(clean_host, local_ips, &server_ca_issuer, &server_ca_key)?;

        self.schema_version = 4;
        self.bound_host = clean_host.to_string();
        self.covered_ips = covered_ips;
        self.server_leaf_cert_pem = leaf_cert_pem;
        self.server_leaf_key_pem = leaf_key_pem;
        Ok(())
    }

    pub fn load_or_generate(path: &Path, host: &str) -> Result<Self> {
        if path.exists()
            && let Ok(raw) = std::fs::read_to_string(path)
            && let Ok(mut existing) = serde_json::from_str::<Self>(&raw)
        {
            if existing.ensure_network_coverage(host)? {
                existing.save(path)?;
            }
            return Ok(existing);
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

    /// Builds a strict TLS 1.3-only `rustls::ServerConfig` enforcing mandatory client certificate auth
    /// for the primary `cloudmaker.key` identity.
    pub fn build_rustls_server_config(&self) -> Result<Arc<rustls::ServerConfig>> {
        self.build_rustls_server_config_with_extra_roots(&[])
    }

    /// Builds a strict TLS 1.3-only `rustls::ServerConfig` trusting the primary `client_ca_cert_pem`
    /// plus any approved local peer Client CA certificates.
    pub fn build_rustls_server_config_with_extra_roots(
        &self,
        extra_client_ca_pems: &[String],
    ) -> Result<Arc<rustls::ServerConfig>> {
        let provider = ring_crypto_provider();

        let mut client_roots = RootCertStore::empty();
        for cert in parse_certs(&self.client_ca_cert_pem)? {
            client_roots
                .add(cert)
                .context("failed to add primary client CA to RootCertStore")?;
        }
        for extra_pem in extra_client_ca_pems {
            for cert in parse_certs(extra_pem)? {
                client_roots
                    .add(cert)
                    .context("failed to add approved peer client CA to RootCertStore")?;
            }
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

    /// Builds a TLS 1.3 `rustls::ServerConfig` using this server's certificate without mandatory
    /// pre-existing client cert auth — used exclusively on the LAN-only local pairing endpoint.
    pub fn build_rustls_pairing_server_config(&self) -> Result<Arc<rustls::ServerConfig>> {
        let provider = ring_crypto_provider();

        let mut server_chain = parse_certs(&self.server_leaf_cert_pem)?;
        server_chain.extend(parse_certs(&self.server_ca_cert_pem)?);
        let server_key = parse_private_key(&self.server_leaf_key_pem)?;

        let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .context("failed to select TLS 1.3 protocol version")?
            .with_no_client_auth()
            .with_single_cert(server_chain, server_key)
            .context("failed to build pairing rustls ServerConfig")?;

        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(Arc::new(cfg))
    }
}

/// Builds a TLS 1.3 `rustls::ClientConfig` cryptographically pinned to a single `server_ca_pem`
/// (with optional client cert+key for mTLS). Verifies the full X.509 signature chain to `server_ca_pem`
/// regardless of which local NIC / Tailscale / IPv6 IP address was used to reach the host.
pub fn build_pinned_ca_client_config(
    server_ca_pem: &str,
    client_identity: Option<(&str, &str)>,
) -> Result<rustls::ClientConfig> {
    let provider = ring_crypto_provider();
    let mut roots = RootCertStore::empty();
    for cert in parse_certs(server_ca_pem)? {
        roots
            .add(cert)
            .context("failed to add pinned server CA to RootCertStore")?;
    }

    let inner_verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .context("failed to build WebPkiServerVerifier")?;

    let verifier = Arc::new(PinnedServerCaVerifier {
        inner: inner_verifier,
    });

    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("failed to select TLS 1.3")?
        .dangerous()
        .with_custom_certificate_verifier(verifier);

    let mut cfg = match client_identity {
        Some((cert_pem, key_pem)) => {
            let certs = parse_certs(cert_pem)?;
            let key = parse_private_key(key_pem)?;
            builder
                .with_client_auth_cert(certs, key)
                .context("failed setting mTLS client certificate")?
        }
        None => builder.with_no_client_auth(),
    };
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(cfg)
}

#[derive(Debug)]
struct PinnedServerCaVerifier {
    inner: Arc<WebPkiServerVerifier>,
}

impl ServerCertVerifier for PinnedServerCaVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        match self
            .inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
        {
            Ok(ok) => Ok(ok),
            Err(
                rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidForName)
                | rustls::Error::InvalidCertificate(
                    rustls::CertificateError::NotValidForNameContext { .. },
                ),
            ) => {
                // Every Cloudmaker server leaf carries `DNS:localhost` and is signed by the single
                // pinned Server CA in `self.inner`; re-verifying against `"localhost"` enforces the
                // full cryptographic chain, EKU, and validity window while allowing multi-NIC/Tailscale/IPv6 IPs.
                let fallback = ServerName::try_from("localhost")
                    .expect("valid static ServerName");
                self.inner
                    .verify_server_cert(end_entity, intermediates, &fallback, ocsp_response, now)
            }
            Err(other) => Err(other),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Ephemeral in-memory ECDSA P-256 client identity generated by a Cloudmaker GUI Client when
/// requesting local pairing with another Cloudmaker machine. The private key never leaves RAM.
#[derive(Debug, Clone)]
pub struct EphemeralPeerIdentity {
    pub client_ca_cert_pem: String,
    pub client_leaf_cert_pem: String,
    pub client_leaf_key_pem: String,
}

impl EphemeralPeerIdentity {
    pub fn generate(peer_name: &str) -> Result<Self> {
        let clean_name = if peer_name.trim().is_empty() {
            "cloudmaker-peer"
        } else {
            peer_name.trim()
        };

        let ca_key = KeyPair::generate().context("failed to generate peer CA key")?;
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        ca_params.not_before = date_time_ymd(2024, 1, 1);
        ca_params.not_after = date_time_ymd(2036, 1, 1);
        ca_params.serial_number = Some(SerialNumber::from(10u64));
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(DnType::CommonName, format!("Cloudmaker Peer CA ({clean_name})"));
        ca_params.distinguished_name = ca_dn;
        let ca_cert = ca_params
            .self_signed(&ca_key)
            .context("failed to self-sign peer CA")?;

        let leaf_key = KeyPair::generate().context("failed to generate peer leaf key")?;
        let mut leaf_params = CertificateParams::default();
        leaf_params.is_ca = IsCa::NoCa;
        leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        leaf_params.not_before = date_time_ymd(2024, 1, 1);
        leaf_params.not_after = date_time_ymd(2036, 1, 1);
        leaf_params.serial_number = Some(SerialNumber::from(11u64));
        let mut leaf_dn = DistinguishedName::new();
        leaf_dn.push(DnType::CommonName, clean_name);
        leaf_params.distinguished_name = leaf_dn;
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &ca_cert, &ca_key)
            .context("failed to sign peer leaf cert")?;

        Ok(Self {
            client_ca_cert_pem: ca_cert.pem(),
            client_leaf_cert_pem: leaf_cert.pem(),
            client_leaf_key_pem: leaf_key.serialize_pem(),
        })
    }
}

/// Computes the hex SHA-256 fingerprint of raw DER certificate bytes.
pub fn cert_der_fingerprint(der: &[u8]) -> String {
    hex::encode(Sha256::digest(der))
}

/// Computes the hex SHA-256 fingerprint of the first certificate in a PEM string.
pub fn cert_pem_fingerprint(pem: &str) -> Result<String> {
    let certs = parse_certs(pem)?;
    Ok(cert_der_fingerprint(certs[0].as_ref()))
}

/// Computes a deterministic 6-digit Short Authentication String (e.g. `"482-910"`) from both
/// the server's CA certificate DER and the requesting client's leaf certificate DER so both users
/// can visually verify zero Man-in-the-Middle tampering during local approval.
pub fn compute_pairing_code(server_ca_pem: &str, client_leaf_pem: &str) -> Result<String> {
    let server_certs = parse_certs(server_ca_pem)?;
    let client_certs = parse_certs(client_leaf_pem)?;
    let mut hasher = Sha256::new();
    hasher.update(b"CLOUDMAKER_SAS_V1:");
    hasher.update(server_certs[0].as_ref());
    hasher.update(b":");
    hasher.update(client_certs[0].as_ref());
    let digest = hasher.finalize();
    let raw_num = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000;
    Ok(format!("{:03}-{:03}", raw_num / 1000, raw_num % 1000))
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
        .collect::<std::result::Result<Vec<_>, _>>()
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

fn normalize_host(host: &str) -> &str {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        "127.0.0.1"
    } else {
        trimmed
    }
}

fn build_server_ca_params() -> CertificateParams {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.not_before = date_time_ymd(2024, 1, 1);
    params.not_after = date_time_ymd(2036, 1, 1);
    params.serial_number = Some(SerialNumber::from(1u64));
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "Cloudmaker Server Root CA");
    params.distinguished_name = dn;
    params
}

fn sign_server_leaf(
    clean_host: &str,
    local_ips: &[IpAddr],
    server_ca_cert: &rcgen::Certificate,
    server_ca_key: &KeyPair,
) -> Result<(String, String, Vec<String>)> {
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
    // Leave `serial_number = None` so `rcgen` mints a fresh random 20-byte RFC 5280 serial
    // every time the server leaf certificate is generated or refreshed under the same Server CA.
    server_leaf_params.serial_number = None;
    let mut s_leaf_dn = DistinguishedName::new();
    s_leaf_dn.push(DnType::CommonName, clean_host);
    server_leaf_params.distinguished_name = s_leaf_dn;

    let mut sans = vec![
        SanType::IpAddress(IpAddr::from([127, 0, 0, 1])),
        SanType::IpAddress(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        SanType::DnsName("localhost".try_into().expect("valid static DNS name")),
    ];
    let mut covered_ips = Vec::with_capacity(local_ips.len());
    for &ip in local_ips {
        covered_ips.push(ip.to_string());
        let san = SanType::IpAddress(ip);
        if !sans.contains(&san) {
            sans.push(san);
        }
    }

    let unbracketed_host = clean_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(clean_host);
    if let Ok(ip) = unbracketed_host.parse::<IpAddr>() {
        let san = SanType::IpAddress(ip);
        if !sans.contains(&san) {
            sans.push(san);
        }
    } else if let Ok(dns) = unbracketed_host.try_into() {
        let san = SanType::DnsName(dns);
        if !sans.contains(&san) {
            sans.push(san);
        }
    }
    server_leaf_params.subject_alt_names = sans;
    let server_leaf_cert = server_leaf_params
        .signed_by(&server_leaf_key, server_ca_cert, server_ca_key)
        .context("failed to sign server leaf certificate")?;

    Ok((
        server_leaf_cert.pem(),
        server_leaf_key.serialize_pem(),
        covered_ips,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn refreshes_server_leaf_sans_without_invalidating_exported_key() {
        let mut identity = StoredIdentity::generate("192.168.1.10").unwrap();
        let exported_key = identity.to_connection_key_file("192.168.1.10", 9443);

        // Simulate temporary IPv6 SLAAC rotation + Tailscale adapter appearing + new WAN host
        let new_tailscale: IpAddr = "100.84.99.12".parse().unwrap();
        let new_ipv6: IpAddr = "fd00::42".parse().unwrap();
        identity
            .refresh_server_leaf_with_ips("203.0.113.55", &[new_tailscale, new_ipv6])
            .unwrap();

        // Previously exported `cloudmaker.key` identity & pinned Server CA must remain unchanged
        assert_eq!(identity.key_id, exported_key.key_id);
        assert_eq!(identity.server_ca_cert_pem, exported_key.server_cert_pem);
        assert_eq!(identity.client_leaf_cert_pem, exported_key.client_cert_pem);
        assert_eq!(identity.client_leaf_key_pem, exported_key.client_key_pem);

        // Standard strict RFC 5280 WebPKI verifier trusting ONLY the previously exported Server CA
        // must validate the newly re-issued server leaf for both new IPv4/Tailscale and IPv6 SANs!
        let mut roots = RootCertStore::empty();
        for c in parse_certs(&exported_key.server_cert_pem).unwrap() {
            roots.add(c).unwrap();
        }
        let verifier = WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            ring_crypto_provider(),
        )
        .build()
        .unwrap();

        let leaf_certs = parse_certs(&identity.server_leaf_cert_pem).unwrap();
        let now = UnixTime::since_unix_epoch(
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap(),
        );

        for target_ip in [
            new_tailscale,
            new_ipv6,
            "203.0.113.55".parse::<IpAddr>().unwrap(),
        ] {
            let server_name = ServerName::IpAddress(target_ip.into());
            verifier
                .verify_server_cert(&leaf_certs[0], &[], &server_name, &[], now)
                .expect("refreshed server leaf must verify against original pinned Server CA");
        }
    }
}
