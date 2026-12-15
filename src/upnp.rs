use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::Duration;

use anyhow::{Context, Result};
use igd_next::{PortMappingProtocol, SearchOptions};

#[derive(Debug, Clone)]
pub struct UpnpLease {
    pub external_ip: IpAddr,
    pub external_port: u16,
    pub local_addr: SocketAddr,
}

/// Requests a UPnP IGD TCP port forward on the local router and returns the discovered external WAN IP.
pub fn map_upnp_port(port: u16) -> Result<UpnpLease> {
    let opts = SearchOptions {
        timeout: Some(Duration::from_secs(4)),
        ..Default::default()
    };
    let gateway = igd_next::search_gateway(opts)
        .context("UPnP gateway not found on local network (check if UPnP is enabled on router)")?;

    // Determine which local interface routes to the discovered gateway
    let probe = UdpSocket::bind("0.0.0.0:0").context("failed to bind UDP probe socket")?;
    probe
        .connect(gateway.addr)
        .context("failed to route probe socket to gateway")?;
    let local_ip = probe.local_addr()?.ip();
    let local_addr = SocketAddr::new(local_ip, port);

    // Best-effort cleanup of any stale mapping on the same port first
    let _ = gateway.remove_port(PortMappingProtocol::TCP, port);

    gateway
        .add_port(
            PortMappingProtocol::TCP,
            port,
            local_addr,
            0, // 0 = indefinite lease until Cloudmaker removes it on shutdown
            "Cloudmaker mTLS",
        )
        .context("router rejected UPnP TCP port mapping")?;

    let external_ip = gateway
        .get_external_ip()
        .unwrap_or(local_ip);

    Ok(UpnpLease {
        external_ip,
        external_port: port,
        local_addr,
    })
}

/// Removes an active UPnP TCP port mapping on shutdown.
pub fn unmap_upnp_port(port: u16) {
    let opts = SearchOptions {
        timeout: Some(Duration::from_secs(2)),
        ..Default::default()
    };
    if let Ok(gateway) = igd_next::search_gateway(opts) {
        let _ = gateway.remove_port(PortMappingProtocol::TCP, port);
    }
}

/// Detects the primary outbound LAN IPv4 address for display/diagnostics.
pub fn detect_lan_ip() -> Option<IpAddr> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("1.1.1.1:80").ok()?;
    Some(sock.local_addr().ok()?.ip())
}
