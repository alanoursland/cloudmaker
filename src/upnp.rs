use std::net::{IpAddr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::Duration;

use anyhow::{Context, Result};
use igd_next::{PortMappingProtocol, SearchOptions};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::TcpListener;

#[derive(Debug, Clone)]
pub struct UpnpLease {
    pub external_ip: IpAddr,
    pub external_port: u16,
    pub local_addr: SocketAddr,
}

/// Normalizes dual-stack IPv4-mapped IPv6 addresses (`[::ffff:192.168.1.42]:port`) back to canonical
/// `SocketAddr::V4` (`192.168.1.42:port`) so UI prompts, audit logs, and per-IP rate limit maps stay clean.
pub fn normalize_peer_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => SocketAddr::V6(v6),
        },
        SocketAddr::V4(_) => addr,
    }
}

/// Enables `SO_EXCLUSIVEADDRUSE` on Windows so no other process (including an `AF_INET` `0.0.0.0`
/// socket overlapping a dual-stack `AF_INET6` `[::]` listener) can hijack or share the bound port.
#[cfg(windows)]
fn set_windows_exclusive_addr_use(sock: &Socket) -> std::io::Result<()> {
    use std::os::windows::io::AsRawSocket;

    const SOL_SOCKET: i32 = 0xFFFF;
    const SO_REUSEADDR: i32 = 0x0004;
    const SO_EXCLUSIVEADDRUSE: i32 = !SO_REUSEADDR;

    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn setsockopt(
            s: usize,
            level: i32,
            optname: i32,
            optval: *const u8,
            optlen: i32,
        ) -> i32;
    }

    let optval: i32 = 1;
    let rc = unsafe {
        setsockopt(
            sock.as_raw_socket() as usize,
            SOL_SOCKET,
            SO_EXCLUSIVEADDRUSE,
            (&raw const optval).cast::<u8>(),
            std::mem::size_of::<i32>() as i32,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Binds a Tokio `TcpListener` that accepts both IPv6 and IPv4 connections when given an unspecified
/// wildcard address (`0.0.0.0:port` or `[::]:port`), falling back cleanly to IPv4 only if IPv6 is unavailable.
///
/// Security: Uses `SO_EXCLUSIVEADDRUSE` on Windows and `SO_REUSEADDR` only on Unix (`#[cfg(unix)]`),
/// preventing cross-family `0.0.0.0` vs `[::]` port hijacking and detecting occupied ports reliably.
pub fn bind_dual_stack_tcp_listener(bind_addr: SocketAddr) -> Result<TcpListener> {
    if bind_addr.ip().is_unspecified()
        && let Ok(sock) = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))
        && sock.set_only_v6(false).is_ok()
    {
        #[cfg(windows)]
        set_windows_exclusive_addr_use(&sock)
            .context("failed setting SO_EXCLUSIVEADDRUSE on dual-stack socket")?;
        #[cfg(unix)]
        let _ = sock.set_reuse_address(true);
        sock.set_nonblocking(true)?;
        let v6_wild = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), bind_addr.port());
        match sock.bind(&v6_wild.into()) {
            Ok(()) => {
                sock.listen(128).with_context(|| {
                    format!("failed listening on dual-stack port {}", bind_addr.port())
                })?;
                let std_listener: std::net::TcpListener = sock.into();
                return TcpListener::from_std(std_listener)
                    .context("failed converting dual-stack TcpListener to Tokio");
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
                ) =>
            {
                return Err(err).with_context(|| {
                    format!("TCP port {} is already in use", bind_addr.port())
                });
            }
            Err(_) => {
                // IPv6 or dual-stack unsupported on this machine; fall back to IPv4 below
            }
        }
    }

    let domain = if bind_addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
        .with_context(|| format!("failed creating TCP socket for {bind_addr}"))?;
    #[cfg(windows)]
    set_windows_exclusive_addr_use(&sock)
        .context("failed setting SO_EXCLUSIVEADDRUSE on TCP socket")?;
    #[cfg(unix)]
    let _ = sock.set_reuse_address(true);
    sock.set_nonblocking(true)?;
    sock.bind(&bind_addr.into())
        .with_context(|| format!("failed to bind TCP listener on {bind_addr}"))?;
    sock.listen(128)?;
    let std_listener: std::net::TcpListener = sock.into();
    TcpListener::from_std(std_listener).context("failed converting std TcpListener to Tokio")
}

/// Requests a UPnP IGD TCP port forward on the local router and returns the discovered external WAN IP.
pub fn map_upnp_port(port: u16) -> Result<UpnpLease> {
    let opts = SearchOptions {
        timeout: Some(Duration::from_secs(4)),
        ..Default::default()
    };
    let gateway = igd_next::search_gateway(opts)
        .context("UPnP gateway not found on local network (check if UPnP is enabled on router)")?;

    let probe = UdpSocket::bind("0.0.0.0:0").context("failed to bind UDP probe socket")?;
    probe
        .connect(gateway.addr)
        .context("failed to route probe socket to gateway")?;
    let local_ip = probe.local_addr()?.ip();
    let local_addr = SocketAddr::new(local_ip, port);

    let _ = gateway.remove_port(PortMappingProtocol::TCP, port);

    gateway
        .add_port(
            PortMappingProtocol::TCP,
            port,
            local_addr,
            0,
            "Cloudmaker mTLS",
        )
        .context("router rejected UPnP TCP port mapping")?;

    let external_ip = gateway.get_external_ip().unwrap_or(local_ip);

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

/// Detects the primary outbound LAN IPv4 address (including on air-gapped private LANs or Tailscale).
pub fn detect_lan_ip() -> Option<IpAddr> {
    const PROBES_V4: &[&str] = &[
        "1.1.1.1:80",
        "192.168.1.1:80",
        "192.168.0.1:80",
        "10.0.0.1:80",
        "172.16.0.1:80",
        "100.100.100.100:80",
    ];
    for target in PROBES_V4 {
        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0")
            && sock.connect(target).is_ok()
            && let Ok(addr) = sock.local_addr()
        {
            let ip = addr.ip();
            if !ip.is_unspecified() && !ip.is_loopback() {
                return Some(ip);
            }
        }
    }
    detect_all_local_ips()
        .into_iter()
        .find(|ip| ip.is_ipv4() && !ip.is_loopback())
}

/// Enumerates all discoverable local interface IPs (Ethernet, Wi-Fi, Tailscale `100.64.0.0/10`,
/// air-gapped LANs, and IPv6) via OS hostname resolution and routing-table UDP probes.
pub fn detect_all_local_ips() -> Vec<IpAddr> {
    let mut ips: Vec<IpAddr> = Vec::new();
    let mut push_unique = |ip: IpAddr| {
        if !ip.is_unspecified() && !ips.contains(&ip) {
            ips.push(ip);
        }
    };

    // 1. Enumerate all active NIC IPv4 & IPv6 addresses via OS `getaddrinfo` on own hostname
    for var in ["COMPUTERNAME", "HOSTNAME"] {
        if let Ok(host) = std::env::var(var) {
            let trimmed = host.trim();
            if !trimmed.is_empty()
                && let Ok(addrs) = (trimmed, 0u16).to_socket_addrs()
            {
                for sa in addrs {
                    push_unique(sa.ip());
                }
            }
        }
    }

    // 2. Routing-table UDP probes (no packets transmitted) covering WAN, RFC1918, Tailscale, & IPv6
    for target in [
        "1.1.1.1:80",
        "192.168.1.1:80",
        "10.0.0.1:80",
        "172.16.0.1:80",
        "100.100.100.100:80",
    ] {
        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0")
            && sock.connect(target).is_ok()
            && let Ok(addr) = sock.local_addr()
        {
            push_unique(addr.ip());
        }
    }
    for target in ["[2606:4700:4700::1111]:80", "[fc00::1]:80"] {
        if let Ok(sock) = UdpSocket::bind("[::]:0")
            && sock.connect(target).is_ok()
            && let Ok(addr) = sock.local_addr()
        {
            push_unique(addr.ip());
        }
    }

    ips
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_ipv4_mapped_ipv6_addresses() {
        let mapped: SocketAddr = "[::ffff:192.168.1.42]:54321".parse().unwrap();
        assert_eq!(
            normalize_peer_addr(mapped),
            "192.168.1.42:54321".parse().unwrap()
        );

        let native_v6: SocketAddr = "[fd00::1]:9443".parse().unwrap();
        assert_eq!(normalize_peer_addr(native_v6), native_v6);
    }

    #[tokio::test]
    async fn prevents_duplicate_port_bind_collisions() {
        // 1. Explicit loopback collision check
        let first =
            bind_dual_stack_tcp_listener(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let port = first.local_addr().unwrap().port();
        let second = bind_dual_stack_tcp_listener(SocketAddr::from(([127, 0, 0, 1], port)));
        assert!(
            second.is_err(),
            "second bind to occupied loopback port {port} must fail"
        );

        // 2. Wildcard dual-stack (`0.0.0.0:port` -> `[::]:port`) collision & cross-family hijack check
        let wild_first =
            bind_dual_stack_tcp_listener(SocketAddr::from(([0, 0, 0, 0], 0))).unwrap();
        let wild_port = wild_first.local_addr().unwrap().port();
        let wild_second =
            bind_dual_stack_tcp_listener(SocketAddr::from(([0, 0, 0, 0], wild_port)));
        assert!(
            wild_second.is_err(),
            "second dual-stack wildcard bind on port {wild_port} must fail instead of falling back to IPv4"
        );
        let ipv4_steal = std::net::TcpListener::bind(SocketAddr::from(([0, 0, 0, 0], wild_port)));
        assert!(
            ipv4_steal.is_err(),
            "AF_INET 0.0.0.0 bind on port {wild_port} must be blocked by SO_EXCLUSIVEADDRUSE"
        );
    }
}
