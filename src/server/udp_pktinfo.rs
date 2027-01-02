//! Per-datagram local IPv4 destination capture and source pinning (`IP_PKTINFO`)
//! for wildcard IPv4 UDP listeners on multihomed Linux hosts (issue #94).
//!
//! Specifically bound sockets and IPv6 sockets stay on the standard
//! `recv_from` / `send_to` path with zero extra overhead. On a wildcard IPv4
//! bind (`0.0.0.0`), Linux `IP_PKTINFO` captures the arrival unicast IPv4 on
//! `recvmsg` and pins it on `sendmsg` for the matching direct reply. If the
//! kernel refuses the pinned send (for example after an address is removed),
//! the send falls back once to unpinned `send_to` and increments
//! `udp_reply_src_pin_failed`.

use crate::state::ServerState;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use tokio::net::UdpSocket;
#[cfg(target_os = "linux")]
use tracing::debug;

/// Only permit non-unspecified, non-broadcast, non-multicast IPv4 unicast
/// addresses obtained from the OS.
#[inline]
pub(crate) fn is_permitted_local_v4(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_broadcast() && !ip.is_multicast()
}

/// Enable `IP_PKTINFO` on a wildcard IPv4 UDP socket (Linux only).
/// Returns `true` only when enabled; explicit binds and IPv6 sockets return `false`.
pub(crate) fn enable_ipv4_pktinfo(socket: &UdpSocket) -> bool {
    let is_wildcard_v4 = matches!(
        socket.local_addr().ok().map(|a| a.ip()),
        Some(std::net::IpAddr::V4(v4)) if v4.is_unspecified()
    );
    if !is_wildcard_v4 {
        return false;
    }

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let on: libc::c_int = 1;
        let rc = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_PKTINFO,
                &on as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc == 0 {
            true
        } else {
            debug!(
                error = %io::Error::last_os_error(),
                "UDP IP_PKTINFO unavailable on wildcard IPv4 listener; replies use kernel source choice"
            );
            false
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = socket;
        false
    }
}

/// Receive a datagram, capturing the local arrival IPv4 address when
/// `pktinfo_enabled` is true.
pub(crate) async fn recv_from_with_local_v4(
    socket: &UdpSocket,
    buf: &mut [u8],
    pktinfo_enabled: bool,
) -> io::Result<(usize, SocketAddr, Option<Ipv4Addr>)> {
    if !pktinfo_enabled {
        return socket.recv_from(buf).await.map(|(n, a)| (n, a, None));
    }

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let fd = socket.as_raw_fd();
        socket
            .async_io(tokio::io::Interest::READABLE, || {
                recvmsg_v4_pktinfo(fd, buf)
            })
            .await
    }

    #[cfg(not(target_os = "linux"))]
    {
        socket.recv_from(buf).await.map(|(n, a)| (n, a, None))
    }
}

/// Send a datagram pinned to `local_ip` when present and permitted. On Linux
/// `sendmsg` failure (e.g. removed address), increments `udp_reply_src_pin_failed`
/// and falls back to unpinned `send_to`.
pub(crate) async fn send_to_with_local_v4(
    socket: &UdpSocket,
    wire: &[u8],
    peer: SocketAddr,
    local_ip: Option<Ipv4Addr>,
    state: Option<&ServerState>,
) -> io::Result<usize> {
    let (Some(src_v4), SocketAddr::V4(peer_v4)) = (local_ip, peer) else {
        return socket.send_to(wire, peer).await;
    };
    if !is_permitted_local_v4(src_v4) {
        return socket.send_to(wire, peer).await;
    }

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let fd = socket.as_raw_fd();
        match socket
            .async_io(tokio::io::Interest::WRITABLE, || {
                sendmsg_v4_pktinfo(fd, wire, peer_v4, src_v4)
            })
            .await
        {
            Ok(n) => Ok(n),
            Err(e) => {
                if let Some(st) = state {
                    crate::server::holepunch::count(st, "udp_reply_src_pin_failed");
                }
                debug!(
                    src = %src_v4,
                    peer = %peer,
                    error = %e,
                    "UDP IP_PKTINFO send refused — falling back to kernel source selection"
                );
                socket.send_to(wire, peer).await
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (src_v4, peer_v4, state);
        socket.send_to(wire, peer).await
    }
}

#[cfg(target_os = "linux")]
fn recvmsg_v4_pktinfo(
    fd: std::os::unix::io::RawFd,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, Option<Ipv4Addr>)> {
    use std::mem::{size_of, zeroed};
    use std::net::SocketAddrV4;

    let mut addr: libc::sockaddr_in = unsafe { zeroed() };
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };
    // Aligned control buffer large enough for IP_PKTINFO (and any sibling cmsg).
    let mut cmsg_buf = [0u64; 16];
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_name = &mut addr as *mut _ as *mut libc::c_void;
    msg.msg_namelen = size_of::<libc::sockaddr_in>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = size_of::<[u64; 16]>();

    let n = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_DONTWAIT) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }

    let peer_ip = Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes());
    let peer_port = u16::from_be(addr.sin_port);
    let peer = SocketAddr::V4(SocketAddrV4::new(peer_ip, peer_port));

    let mut local_ip = None;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::IPPROTO_IP && (*cmsg).cmsg_type == libc::IP_PKTINFO {
                let data_len = (*cmsg).cmsg_len.saturating_sub(libc::CMSG_LEN(0) as usize);
                if data_len >= size_of::<libc::in_pktinfo>() {
                    let info: libc::in_pktinfo =
                        std::ptr::read_unaligned(libc::CMSG_DATA(cmsg) as *const libc::in_pktinfo);
                    let dst = Ipv4Addr::from(info.ipi_addr.s_addr.to_ne_bytes());
                    if is_permitted_local_v4(dst) {
                        local_ip = Some(dst);
                        break;
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }

    Ok((n as usize, peer, local_ip))
}

#[cfg(target_os = "linux")]
fn sendmsg_v4_pktinfo(
    fd: std::os::unix::io::RawFd,
    wire: &[u8],
    peer: std::net::SocketAddrV4,
    src_v4: Ipv4Addr,
) -> io::Result<usize> {
    use std::mem::{size_of, zeroed};

    let mut addr: libc::sockaddr_in = unsafe { zeroed() };
    addr.sin_family = libc::AF_INET as libc::sa_family_t;
    addr.sin_port = peer.port().to_be();
    addr.sin_addr.s_addr = u32::from_ne_bytes(peer.ip().octets());

    let mut iov = libc::iovec {
        iov_base: wire.as_ptr() as *mut libc::c_void,
        iov_len: wire.len(),
    };

    let mut cmsg_buf = [0u64; 16];
    let cmsg_space = unsafe { libc::CMSG_SPACE(size_of::<libc::in_pktinfo>() as u32) as usize };
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_name = &mut addr as *mut _ as *mut libc::c_void;
    msg.msg_namelen = size_of::<libc::sockaddr_in>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = cmsg_space;

    let info = libc::in_pktinfo {
        ipi_ifindex: 0,
        ipi_spec_dst: libc::in_addr {
            s_addr: u32::from_ne_bytes(src_v4.octets()),
        },
        ipi_addr: libc::in_addr { s_addr: 0 },
    };
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::IPPROTO_IP;
        (*cmsg).cmsg_type = libc::IP_PKTINFO;
        (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<libc::in_pktinfo>() as u32) as usize;
        std::ptr::write_unaligned(libc::CMSG_DATA(cmsg) as *mut libc::in_pktinfo, info);
    }

    let n = unsafe { libc::sendmsg(fd, &msg, libc::MSG_DONTWAIT) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(n as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permitted_local_v4_filters_non_unicast() {
        assert!(!is_permitted_local_v4(Ipv4Addr::UNSPECIFIED));
        assert!(!is_permitted_local_v4(Ipv4Addr::BROADCAST));
        assert!(!is_permitted_local_v4(Ipv4Addr::new(224, 0, 0, 1)));
        assert!(is_permitted_local_v4(Ipv4Addr::LOCALHOST));
        assert!(is_permitted_local_v4(Ipv4Addr::new(127, 0, 0, 2)));
        assert!(is_permitted_local_v4(Ipv4Addr::new(198, 51, 100, 7)));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn wildcard_ipv4_captures_and_pins_queried_destination() {
        let srv = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let enabled = enable_ipv4_pktinfo(&srv);
        assert!(enabled, "IP_PKTINFO should enable on wildcard IPv4 socket");
        let port = srv.local_addr().unwrap().port();

        let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 64];
        let mut rbuf = [0u8; 64];

        for dst in [Ipv4Addr::new(127, 0, 0, 1), Ipv4Addr::new(127, 0, 0, 2)] {
            cli.send_to(b"ping", SocketAddr::from((dst, port)))
                .await
                .unwrap();
            let (n, peer, local_ip) = recv_from_with_local_v4(&srv, &mut buf, enabled)
                .await
                .unwrap();
            assert_eq!(&buf[..n], b"ping");
            assert_eq!(local_ip, Some(dst));

            send_to_with_local_v4(&srv, b"pong", peer, local_ip, None)
                .await
                .unwrap();
            let (rn, from) = cli.recv_from(&mut rbuf).await.unwrap();
            assert_eq!(&rbuf[..rn], b"pong");
            assert_eq!(from.ip(), std::net::IpAddr::V4(dst));
            assert_eq!(from.port(), port);
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn explicit_bind_keeps_pktinfo_disabled() {
        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        assert!(!enable_ipv4_pktinfo(&srv));
        let srv_v6 = match UdpSocket::bind("[::1]:0").await {
            Ok(s) => s,
            Err(_) => return, // host without IPv6
        };
        assert!(!enable_ipv4_pktinfo(&srv_v6));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn unassigned_local_address_falls_back_and_counts() {
        let cfg = crate::config::Config::minimal_test_config();
        let state = std::sync::Arc::new(ServerState::new(
            std::sync::Arc::new(crate::filter::ContentFilter::new()),
            std::sync::Arc::new(cfg),
        ));
        let srv = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        assert!(enable_ipv4_pktinfo(&srv));
        let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cli_addr = cli.local_addr().unwrap();

        // TEST-NET-2 address is not assigned locally; sendmsg refuses and falls back.
        let bad_local = Some(Ipv4Addr::new(198, 51, 100, 99));
        send_to_with_local_v4(&srv, b"fallback", cli_addr, bad_local, Some(&state))
            .await
            .unwrap();
        let mut rbuf = [0u8; 64];
        let (n, _) = cli.recv_from(&mut rbuf).await.unwrap();
        assert_eq!(&rbuf[..n], b"fallback");
        assert_eq!(
            state
                .block_stats
                .get("udp_reply_src_pin_failed")
                .map(|v| *v)
                .unwrap_or(0),
            1
        );
    }
}
