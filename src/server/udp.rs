//! UDP listener (SPEC.md §3.8, §3.10).
//!
//! Handles 96% of real server traffic (empirical, §A.7):
//!
//!   0x9A  GLOBGETSOURCES     — single-hash source lookup
//!   0x94  GLOBGETSOURCES2    — packed multi-hash source lookup (up to 33 hashes)
//!   0x96  GLOBSERVSTATREQ    — server status / load probe
//!   0xA2  SERVER_DESC_REQ    — server name + description
//!   0x98  GLOBSEARCHREQ      — UDP search (limited results)
//!   0x90  GLOBSEARCHREQ3     — UDP search with leading tagset (ignored for now)
//!
//! All responses are sent back to the originating address as individual
//! datagrams (UDP is connectionless, no state retained per sender).
//!
//! Protocol marker for all UDP eD2k frames: 0xE3.
//! UDP frames have no length prefix — each datagram is exactly one frame.

use crate::config::Config;
use crate::proto::{
    opcodes::*,
    search::{
        collect_terms, evaluate_prepared, parse as parse_search, uses_complete_sources,
    },
    tags::{read_tag, write_tag_list_with_format, Tag, TagName, TagValue},
};
use crate::server::search::SearchReplyCaps;
use crate::state::ServerState;
use anyhow::Result;
use bytes::{BufMut, BytesMut};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::UdpSocket;
use tracing::{debug, info, warn};

/// Maximum sources returned in a single UDP GLOBFOUNDSOURCES response.
const UDP_MAX_SOURCES: usize = 30;
/// eMule's largest file, 256 GiB. A size above it is not a size.
const MAX_ED2K_FILE_SIZE: u64 = 256 << 30;

/// The UDP flags word of our `0x97` (and of server.met for this server):
/// the same as ST_UDPFLAGS at login, plus the IPv6 and NAT-callback bits
/// the configuration turns on.
pub fn server_udp_flags(live: &crate::config::Config) -> u32 {
    let mut f: u32 = crate::proto::opcodes::SERVER_UDP_FLAGS;
    if live.network.ipv6_publish_sources {
        f |= crate::server::login::SRV_TCPFLG_IPV6;
    }
    if crate::server::lugdunum_natt::foreign_enabled(live) {
        f |= crate::proto::opcodes::SRVFLG_HOLEPUNCH_EXT;
    }
    f
}

/// True when the 16 bytes at `at` form a hash `known` accepts — i.e. a 0x94
/// record whose 0 size was not followed by a u64 would resume there.
fn bad_size_realigns(payload: &[u8], at: usize, known: impl Fn(&[u8; 16]) -> bool) -> bool {
    payload
        .get(at..at + 16)
        .and_then(|b| <&[u8; 16]>::try_from(b).ok())
        .is_some_and(known)
}
/// Sources looked at to fill a UDP answer, HighIDs first (issue #49).
const UDP_SOURCE_SCAN: usize = 200;

/// Maximum search results in a single UDP GLOBSEARCHRES response.
const UDP_MAX_SEARCH_RESULTS: usize = 10;

pub struct UdpServer {
    cfg: Arc<Config>,
    state: Arc<ServerState>,
    socket: Arc<UdpSocket>,
    /// 16-byte secret for server-to-server UDP obfuscation. Resolved once
    /// at bind time from config (hex string) or randomly generated.
    seckey: [u8; 16],
    /// True only on wildcard IPv4 sockets where Linux `IP_PKTINFO` was enabled
    /// (issue #94). Explicit binds and IPv6 sockets leave this false.
    pktinfo_enabled: bool,
}

/// Resolve the 16-byte server secret from config. Accepts a 32-char hex
/// string; falls back to a process-random key if unset or malformed.
/// Call ONCE in main and pass the result to all UDP listeners so they
/// share a consistent key (all three listeners must derive the same
/// per-peer keys, or the server can't decrypt its own peers consistently).
/// Derive the server-to-server obfuscation secret from **server IP + TCP port
/// only**. The seckey seeds per-peer ServerKeys = IPObfuscate(seckey, peer_ip),
/// which seeds cache; it must be STABLE for a given identity so caches stay
/// valid across restarts, and must ROTATE when the identity genuinely changes.
///
/// IP+port *is* the server's network identity: a different IP or port is, for
/// all practical purposes, a different server, so rotating the seckey then is
/// correct and happens automatically. Crucially the key does NOT depend on the
/// server name/description, so renaming the server no longer breaks the
/// obfuscation handshake. It is never read from or written to config — it is
/// purely derived and shown only in the web UI.
///
/// The key is not cryptographically secret; it only needs to be stable.
///
/// `this_ip` must be set in config (a mandatory setup parameter). If it cannot
/// be determined, we fall back to a port-only key and warn — degraded but
/// functional, so the server still starts.
pub fn resolve_seckey(cfg: &Config) -> [u8; 16] {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    let ip = cfg.server.this_ip.trim();
    let have_ip = !ip.is_empty() && ip != "0.0.0.0";
    // Several paths derive the key (startup, the server hash in
    // OP_SERVERIDENT, the hairpin check, the admin page). Say it once.
    static WARNED: std::sync::Once = std::sync::Once::new();
    if !have_ip {
        WARNED.call_once(|| {
            tracing::warn!(
                "server.this_ip is not set — deriving seckey from TCP port only \
                 (degraded). Set this_ip in config: it is required for a stable \
                 obfuscation seckey."
            );
        });
    }

    // Two independent hashes fill the 16-byte key. Both fold in the IP (when
    // known) and the TCP port, with a small offset on the second so the halves
    // differ. No server name/desc — rename must not change the key.
    let mut h1 = DefaultHasher::new();
    if have_ip {
        ip.hash(&mut h1);
    }
    cfg.network.tcp_port.hash(&mut h1);
    let v1 = h1.finish();

    let mut h2 = DefaultHasher::new();
    cfg.network.tcp_port.wrapping_add(0x9E37).hash(&mut h2);
    if have_ip {
        ip.hash(&mut h2);
    }
    let v2 = h2.finish();

    let mut key = [0u8; 16];
    key[..8].copy_from_slice(&v1.to_le_bytes());
    key[8..].copy_from_slice(&v2.to_le_bytes());
    key
}

#[cfg(test)]
mod ipv6_tests {
    #[test]
    fn the_udp_sentinel_gate_is_the_query_address_family() {
        // UDP has no session, so there is nothing else to gate on. A datagram
        // that arrived over IPv6 came from a peer that necessarily speaks it; a
        // peer on IPv4 might be anything.
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
        let v6 = SocketAddr::new(IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap()), 4665);
        let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 4665);
        assert!(v6.is_ipv6());
        assert!(!v4.is_ipv6());
        // An IPv4-mapped address must NOT be treated as an IPv6 peer. The TCP
        // path normalises those away before anything sees them; here the socket
        // is v6-only, so one can only appear if that ever changes.
        let mapped: Ipv6Addr = "::ffff:1.2.3.4".parse().unwrap();
        assert!(mapped.to_ipv4_mapped().is_some(), "still an IPv4 peer");
    }

    #[test]
    fn one_file_block_per_datagram_is_what_makes_the_sentinel_safe() {
        // A legacy client walks a chained datagram with a fixed count*6 stride,
        // so a single 22-byte record inside one desynchronises everything after
        // it. This reply path sends one hash per datagram, which is the whole
        // reason the sentinel is permitted here at all. If multiple hashes are
        // ever batched into one datagram, the sentinel must be disabled for it.
        const CLASSIC_RECORD: usize = 4 + 2;
        const SENTINEL_RECORD: usize = 4 + 2 + 16;
        assert_eq!(SENTINEL_RECORD - CLASSIC_RECORD, 16);
    }
}

#[cfg(test)]
mod searchreq_tests {
    use super::*;

    #[test]
    fn searchreq2_payload_is_a_bare_tree_like_searchreq1() {
        // 0x92 and 0x98 carry the same thing: a bare expression tree. Frames
        // captured live from four peers, byte for byte:
        //
        //   0x92:  01 19 00 "El día de la revelación"
        //   0x98:  01 0f 00 "febrero de 1933"
        //
        // Same leading 01 (string node), same u16 length, same text. 0x92 was
        // reaching no handler at all — 114 datagrams in one capture, each peer
        // retrying an unanswered query.
        //
        // The tag set that distinguishes 0x90 must NOT be stripped from either,
        // which is what this checks: strip_searchreq3_tags would eat the first
        // four bytes and leave a truncated tree.
        let bare: &[u8] = &[0x01, 0x0f, 0x00, b'f', b'e', b'b'];
        assert_eq!(
            strip_searchreq3_tags(bare).map(<[u8]>::len),
            // A bare tree read as a tag set gives count = 0x000f0f01, far past
            // the sanity bound, so it is rejected rather than mangled.
            None,
            "a bare tree must not survive tag-stripping — it is not a 0x90 payload"
        );
    }

    #[test]
    fn searchreq3_tagset_is_stripped_to_the_same_shape() {
        // A real 0x90 frame from the capture, byte for byte:
        //
        //   01 00 00 00        tag count = 1
        //   89                 type 0x09 (u8) with the short-name bit set
        //   0e                 tag name
        //   01                 value
        //   01 0a 00 "dampyr 313"   <- the tree
        //
        // What is left after stripping must look exactly like a 0x92/0x98
        // payload: a string node whose u16 length matches the text that follows.
        let framed: &[u8] = &[
            0x01, 0x00, 0x00, 0x00, // tag count = 1
            0x89, 0x0e, 0x01, // one u8 tag, short name
            0x01, 0x0a, 0x00, b'd', b'a', b'm', b'p', b'y', b'r', b' ', b'3', b'1', b'3',
        ];
        let tree = strip_searchreq3_tags(framed).expect("tag set must strip");
        assert_eq!(
            tree[0], 0x01,
            "what remains starts a string node, as 0x98 does"
        );
        assert_eq!(
            u16::from_le_bytes([tree[1], tree[2]]) as usize,
            tree.len() - 3,
            "the declared term length must match what follows it"
        );
        assert_eq!(&tree[3..], b"dampyr 313");
    }
}

/// Strip the leading tag set from an `OP_GLOBSEARCHREQ3` (0x90) payload,
/// returning the expression tree that follows.
///
/// 0x90 is NOT 0x98-with-a-different-number. It prefixes the search tree with a
/// tag list — a `u32` count followed by that many tags — used to carry search
/// options the tree cannot express. Feeding the whole payload to the tree parser
/// makes it read the tag count as the first tree node, which fails or produces
/// nonsense.
///
/// Live capture, 30 minutes on a production server: 357 of these arrived and the
/// server answered NONE of them. Every 0x90 search was silently lost. A typical
/// frame:
///
/// ```text
///   e3 90 | 01 00 00 00 | 89 0e 01 01 0a 00 | "dampyur 313"
///           tag count=1   tag: 0x89 FT_FILETYPE ...   tree
/// ```
///
/// Clients pick 0x90 over 0x98 when the server advertises support for it in its
/// UDP flags, which this server does — so the more capable the client, the more
/// likely its searches vanished.
///
/// Returns `None` if the tag section is malformed or runs past the end, so a
/// truncated or hostile frame is dropped rather than parsed as a tree.
/// Option tag carried in `OP_GLOBSEARCHREQ3` (0x90) before the search tree.
/// Bit 0 (`SRVCAP_UDP_NEWTAGS_LARGEFILES = 0x01`) selects compact tags and
/// >4 GiB results; clients like eMuleQt may OR higher bits into the same tag.
const CT_SERVER_UDPSEARCH_FLAGS: u8 = 0x0E;
const SRVCAP_UDP_NEWTAGS_LARGEFILES: u32 = 0x01;

/// Parse the leading tag set from an `OP_GLOBSEARCHREQ3` (0x90) payload,
/// returning the remaining search expression tree and the negotiated reply
/// capabilities (issue #78).
///
/// Uses `proto::tags::read_tag` directly (fixing the legacy `skip_one_tag`
/// mismatch on 0x08/0x0A and decoding both compact and classic integer
/// encodings of `0x0E`). Returns `None` if the tag section is truncated,
/// exceeds 16 tags, or contains an unsupported tag type.
fn parse_searchreq3(payload: &[u8]) -> Option<(&[u8], SearchReplyCaps)> {
    if payload.len() < 4 {
        return None;
    }
    let count = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
    // Sanity bound: this is an options list, not a data structure. Anything past
    // a handful of tags is a malformed or hostile frame, and the loop below must
    // not be driven by an attacker-supplied u32.
    if count > 16 {
        return None;
    }
    let mut rest = &payload[4..];
    let mut opt_0e: u32 = 0;
    for _ in 0..count {
        let tag = read_tag(&mut rest).ok()?;
        if tag.name == TagName::Byte(CT_SERVER_UDPSEARCH_FLAGS) {
            if let Some(v) = tag.as_u32().or_else(|| tag.as_u64().map(|v| v as u32)) {
                opt_0e = v;
            }
        }
    }
    let modern = (opt_0e & SRVCAP_UDP_NEWTAGS_LARGEFILES) != 0;
    Some((
        rest,
        SearchReplyCaps {
            new_tags: modern,
            large_files: modern,
        },
    ))
}

#[cfg(test)]
fn strip_searchreq3_tags(payload: &[u8]) -> Option<&[u8]> {
    parse_searchreq3(payload).map(|(tree, _)| tree)
}

/// The TCP port of the server a 0x97 came from; see
/// `UdpServer::reply_server_port`. `pinged(p)`: we sent an OBF ping to the
/// server on TCP port `p` at this address; `listed(p)`: it is in our server
/// list.
fn pick_reply_server_port(
    src_port: u16,
    obfuscated: bool,
    udpobf: Option<u16>,
    pinged: impl Fn(u16) -> bool,
    listed: impl Fn(u16) -> bool,
) -> u16 {
    let plain = src_port.saturating_sub(4);
    if !obfuscated {
        return plain;
    }
    let advertised = udpobf.and_then(|u| u.checked_sub(14));
    let mut candidates: Vec<u16> = [12u16, 14, 4, 8]
        .iter()
        .filter_map(|d| src_port.checked_sub(*d))
        .collect();
    candidates.extend(advertised);
    candidates
        .iter()
        .copied()
        .find(|p| pinged(*p))
        .or_else(|| candidates.iter().copied().find(|p| listed(*p)))
        .or(advertised)
        .unwrap_or(plain)
}

impl UdpServer {
    pub async fn bind(cfg: Arc<Config>, state: Arc<ServerState>, seckey: [u8; 16]) -> Result<Self> {
        let bind_addr = format!("{}:{}", cfg.network.listen_ip, cfg.network.udp_port());
        let socket = UdpSocket::bind(&bind_addr).await?;
        let pktinfo_enabled = crate::server::udp_pktinfo::enable_ipv4_pktinfo(&socket);
        tracing::info!(addr = %bind_addr, pktinfo = pktinfo_enabled, "UDP listener ready");
        let socket = Arc::new(socket);
        state
            .udp_sockets
            .insert(cfg.network.udp_port(), Arc::clone(&socket));
        Ok(Self {
            cfg,
            state,
            socket,
            seckey,
            pktinfo_enabled,
        })
    }

    /// Bind the IPv6 UDP listener, on the same port as the IPv4 one.
    ///
    /// A second socket rather than a dual-stack one, for the same reason the TCP
    /// side uses two: the IPv4 path stays exactly as it was, and a host without
    /// IPv6 loses nothing.
    ///
    /// ⚠ NOT registered in `state.udp_sockets`. That map is keyed by PORT alone
    ///   and is what gossip and the obfuscated reply path use to find "the
    ///   socket for port N" — inserting a v6 socket under the same port would
    ///   REPLACE the v4 one, and server-to-server traffic that must originate
    ///   from the v4 address would start leaving the v6 socket instead. The web
    ///   UI reads the same map to report which ports are bound.
    ///
    ///   The consequence is deliberate and worth stating: this listener answers
    ///   queries that arrive on it, and nothing else in the server sends
    ///   through it. Gossip stays IPv4-only, which is correct — the server list
    ///   format carries 4-byte addresses and has nowhere to put a v6 one.
    pub async fn bind_v6(
        cfg: Arc<Config>,
        state: Arc<ServerState>,
        port: u16,
        seckey: [u8; 16],
    ) -> Result<Self> {
        let bind_addr = format!("[{}]:{}", cfg.network.listen_ip6, port);
        // ⚠ IPV6_V6ONLY, same reason as the TCP listener. On Linux
        //   `net.ipv6.bindv6only` defaults to 0, so a socket on `[::]` also
        //   claims the IPv4 wildcard for that port — and the IPv4 UDP listener
        //   already holds it. Without the flag this bind fails with EADDRINUSE
        //   and, because the failure is non-fatal, the server runs looking
        //   healthy while answering nothing over IPv6.
        let socket = {
            use socket2::{Domain, Protocol, Socket, Type};
            let sa: std::net::SocketAddr = bind_addr
                .parse()
                .map_err(|e| anyhow::anyhow!("bad IPv6 bind address {bind_addr}: {e}"))?;
            let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
            sock.set_only_v6(true)?;
            sock.set_reuse_address(true)?;
            sock.set_nonblocking(true)?;
            sock.bind(&sa.into())?;
            UdpSocket::from_std(std::net::UdpSocket::from(sock))?
        };
        tracing::info!(addr = %bind_addr, "IPv6 UDP listener ready");
        Ok(Self {
            cfg,
            state,
            socket: Arc::new(socket),
            seckey,
            pktinfo_enabled: false,
        })
    }

    /// Bind an additional UDP listener on a specific port — used for Lugdunum-style
    /// multi-channel UDP (port_4669 = TCP+8, portUDPobf = TCP+14).
    /// All listeners share the same dispatch logic.
    pub async fn bind_on_port(
        cfg: Arc<Config>,
        state: Arc<ServerState>,
        port: u16,
        seckey: [u8; 16],
    ) -> Result<Self> {
        let bind_addr = format!("{}:{}", cfg.network.listen_ip, port);
        let socket = UdpSocket::bind(&bind_addr).await?;
        let pktinfo_enabled = crate::server::udp_pktinfo::enable_ipv4_pktinfo(&socket);
        tracing::info!(addr = %bind_addr, pktinfo = pktinfo_enabled, "additional UDP listener ready");
        let socket = Arc::new(socket);
        state.udp_sockets.insert(port, Arc::clone(&socket));
        Ok(Self {
            cfg,
            state,
            socket,
            seckey,
            pktinfo_enabled,
        })
    }

    /// Returns a clone of the shared UDP socket.
    /// Used by gossip to send requests FROM the server's real UDP port (4665)
    /// so that seed servers recognise us as a valid eD2k server.
    pub fn socket(&self) -> Arc<UdpSocket> {
        Arc::clone(&self.socket)
    }

    pub async fn run(self) {
        let mut buf = vec![0u8; 65535];
        // The socket never changes, so ask for its port once instead of a
        // getsockname() system call per obfuscated datagram.
        let local_port = self.socket.local_addr().map(|a| a.port()).unwrap_or(0);
        loop {
            let (len, peer, local_ip) = match crate::server::udp_pktinfo::recv_from_with_local_v4(
                &self.socket,
                &mut buf,
                self.pktinfo_enabled,
            )
            .await
            {
                Ok(x) => x,
                Err(e) => {
                    warn!(error = %e, "UDP recv error");
                    continue;
                }
            };

            let data = &buf[..len];
            if data.len() < 2 {
                continue;
            }

            // Drop datagrams from temporarily-banned flood bots BEFORE any
            // parsing, crypto, or response. One DashMap lookup; the bot's entire
            // flood becomes essentially free. Ban is set by the bot detector
            // (24h TTL, swept by the 60s cleanup task).
            if self.state.is_bot_banned(peer.ip()) {
                crate::server::bot_detector::note_banned(&self.state, peer.ip(), data);
                continue;
            }
            // A throttled source: `bots.throttle_qpm` gets through, the rest
            // is dropped like a banned source's, and counted the same way.
            if self.state.bot_throttle_admit(peer.ip()) == Some(false) {
                crate::server::bot_detector::note_banned(&self.state, peer.ip(), data);
                continue;
            }
            // The IP filter applies to UDP too: an address added to it for
            // scanning (server::bot_ipfilter) mostly scans over UDP. try_read:
            // during the rare swap of a reloaded filter, let the packet pass
            // rather than stall the receive loop.
            if let std::net::IpAddr::V4(v4) = peer.ip() {
                if let Ok(f) = self.state.ip_filter.try_read() {
                    if f.is_blocked(v4) {
                        drop(f);
                        *self
                            .state
                            .block_stats
                            .entry("ipfilter_udp".to_string())
                            .or_insert(0) += 1;
                        continue;
                    }
                }
            }

            // admission (issue #25): every datagram is charged on arrival,
            // server-wide first and then to its source, before any parsing or
            // crypto. Shared by every UDP listener and both families.
            if !self
                .state
                .admission
                .udp_admit(peer.ip(), crate::admission::udp_cost::ARRIVAL)
            {
                continue;
            }

            // Plain eD2k datagram — first byte is the 0xE3 proto marker.
            // Anything else MAY be an obfuscated server-to-server datagram:
            // try to decrypt it with the key derived from our seckey and the
            // sender's IP. If that fails, drop it (it's noise or not for us).
            let (opcode, payload, decoded_buf);
            // How to encode a reply: None = plaintext, Some((key, formula)) =
            // obfuscated the same way the request arrived.
            let mut obf_ctx: Option<(u32, u8)> = None;
            if data[0] == PROTO_EDONKEY {
                opcode = data[1];
                payload = &data[2..];
            } else {
                // Pre-flight. An obfuscated eD2k datagram is at least 10 bytes
                // (1B random pad + 2B salt + 4B magic + 1B padlen + 2B inner),
                // and >1500 is never an obf s2s packet in practice — the typical
                // obfuscated 0xA1 reply is 50-300B. Skipping the crypto for those
                // is free.
                //
                // BUT the minimum must not apply on the obfping port. What
                // arrives there is not an obfuscated packet at all: it is a
                // peer's random_part in cleartext, 4 bytes plus up to 14 of
                // padding, and the decode-failure branch below is written to
                // accept exactly 4..=18. A blanket `< 10` cut those frames off
                // before that branch could ever see them, so the two rules
                // contradicted each other and the shorter half of every peer's
                // obf-ping was dropped in silence.
                //
                // Live capture, 30 minutes: 9825 datagrams reached the obfping
                // port and 3780 of them — 38% — were under 10 bytes. Lengths ran
                // evenly from 4 to 15, which is what random padding looks like,
                // so this was not a handful of odd peers but a constant loss
                // across all of them. Of 119 short frames checked, exactly one
                // got a reply.
                let on_obfping_port = local_port == self.cfg.network.tcp_port.wrapping_add(12);
                let min_len = if on_obfping_port { 4 } else { 10 };
                if data.len() < min_len || data.len() > 1500 {
                    continue;
                }

                // Obfuscated path.
                //
                // IPv6 (issue #69): clients requiring obfuscation derive their
                // ServerKey from our seckey and their /64 prefix, and send
                // with Formula::Obf6B (`0x6B`) — one key derivation + one
                // decode attempt, with no cache or neighbour table scan. A
                // short raw challenge on TCP+12 still answers via
                // reply_to_obf_ping with the /64 ServerKey.
                match canon_ip(peer.ip()) {
                    std::net::IpAddr::V6(v6) => {
                        if let Some((inner, key)) = try_decode_v6_obf(&self.seckey, data, v6) {
                            self.state
                                .obf_decode_hits
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            obf_ctx = Some((key, 2));
                            decoded_buf = inner;
                            opcode = decoded_buf[1];
                            payload = &decoded_buf[2..];
                        } else if on_obfping_port && is_crypt_ping(data) {
                            self.state
                                .obf_crypt_pings
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            let random_part =
                                u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
                            if let Err(e) = self.reply_to_obf_ping(peer, random_part, local_ip).await {
                                debug!(
                                    ip = %peer.ip(),
                                    error = %e,
                                    "failed to send OBF ping reply"
                                );
                            } else {
                                info!(
                                    ip = %peer.ip(),
                                    eph_port = peer.port(),
                                    random_part = format!("0x{:08x}", random_part),
                                    "replied to inbound IPv6 OBF ping with obfuscated 0x97"
                                );
                            }
                            continue;
                        } else {
                            self.state
                                .obf_decode_failed
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            continue;
                        }
                    }
                    std::net::IpAddr::V4(sender_v4) => {
                        let sender_ip_le = u32::from_le_bytes(sender_v4.octets());

                        // Try multiple key+formula combinations to decode the packet.
                        // Seeds can use different obfuscation channels depending on
                        // which socket they're replying from.
                        //
                        // Formula A (derive_cipher): MD5(key || salt || 0x00) — our main s2s encode/decode
                        // Formula B (decode_with_obfbyte 0xa5): MD5(key || 0xa5 || salt) — obfpingport replies
                        // Formula B (decode_with_obfbyte 0x6b): MD5(key || 0x6b || salt) — portUDPobf
                        //
                        // Keys to try (in order):
                        //  1. our_sent_random_parts for every server at the sender's
                        //     address — what a seed uses after our OBF ping
                        //  2. seed_server_keys for every server at that address
                        //     (several servers can share one IP, each with its own key)
                        //  3. ip_obfuscate(our_seckey, sender_ip) — fallback for unknown senders
                        //
                        // OPTIMIZATION (v0.9.31): cache the (key, formula) tuple that
                        // last worked for this sender. Trying it first turns a typical
                        // 9-attempt decode into 1 attempt for legitimate peers, saving
                        // ~8 MD5+RC4 ops per packet on the hot path.

                        use crate::proto::server_obfuscation::{
                            decode, decode_with_obfbyte, ip_obfuscate,
                        };

                        #[derive(Clone, Copy, PartialEq)]
                        enum Formula {
                            Plain,
                            ObfA5,
                            Obf6B,
                        }
                        fn try_decode(data: &[u8], key: u32, f: Formula) -> Option<Vec<u8>> {
                            let inner = match f {
                                Formula::Plain => decode(data, key)?,
                                Formula::ObfA5 => decode_with_obfbyte(data, key, 0xa5)?,
                                Formula::Obf6B => decode_with_obfbyte(data, key, 0x6b)?,
                            };
                            if inner.len() >= 2 && inner[0] == PROTO_EDONKEY {
                                Some(inner)
                            } else {
                                None
                            }
                        }

                        // Keyed by the sender's address AND port: several servers can
                        // share one IP, each with its own key, and keyed by IP alone
                        // their packets kept evicting each other's entry, sending
                        // every one of them down the cold path.
                        let sender_sock = std::net::SocketAddrV4::new(sender_v4, peer.port());
                        let last = self
                            .state
                            .obf_decode_cache
                            .get(&sender_sock)
                            .map(|e| (e.0, e.1));

                        // First: try the cached (key, formula) if any — covers 99% of legit packets.
                        let mut decoded_opt = last.and_then(|(k, f)| {
                            let formula = match f {
                                0 => Formula::Plain,
                                1 => Formula::ObfA5,
                                _ => Formula::Obf6B,
                            };
                            try_decode(data, k, formula)
                        });
                        if decoded_opt.is_some() {
                            self.state
                                .obf_decode_hits
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }

                        // Cold path: cache miss or stale entry — enumerate combinations.
                        if decoded_opt.is_none() {
                            // Up to nine MD5+RC4 attempts: charged before they run.
                            if !self
                                .state
                                .admission
                                .udp_admit(peer.ip(), crate::admission::udp_cost::OBF_COLD)
                            {
                                continue;
                            }
                            let ip_obf_key = ip_obfuscate(&self.seckey, sender_ip_le);
                            // Nearly every cold sender is a client, and a client
                            // writes with this server's key for its IP in the 0x6B
                            // direction: one attempt, before the scans of the peer
                            // server tables below (which only servers need).
                            if last != Some((ip_obf_key, 2)) {
                                if let Some(inner) = try_decode(data, ip_obf_key, Formula::Obf6B) {
                                    decoded_opt = Some(inner);
                                    self.state.obf_decode_cache.insert(
                                        sender_sock,
                                        (ip_obf_key, 2, self.state.file_slab.now_secs()),
                                    );
                                }
                            }
                        }
                        // A sender whose key was found at a neighbouring address
                        // (note_undecodable, issue #40): behind a per-flow exit every
                        // datagram comes from a new port, so the per-socket cache
                        // above never hits; the key is kept per address instead.
                        if decoded_opt.is_none() {
                            let rescued = self
                                .state
                                .rescued_obf_keys
                                .get(&sender_v4)
                                .filter(|e| e.1.elapsed() < std::time::Duration::from_secs(1800))
                                .map(|e| e.0);
                            if let Some(k) = rescued {
                                if let Some(inner) = try_decode(data, k, Formula::Obf6B) {
                                    decoded_opt = Some(inner);
                                    self.state.obf_decode_cache.insert(
                                        sender_sock,
                                        (k, 2, self.state.file_slab.now_secs()),
                                    );
                                    crate::server::holepunch::count(
                                        &self.state,
                                        "udp_decoded_by_neighbour_key",
                                    );
                                }
                            }
                        }
                        if decoded_opt.is_none() {
                            let ip_obf_key = ip_obfuscate(&self.seckey, sender_ip_le);
                            let mut keys_to_try: Vec<u32> = self
                                .state
                                .sent_random_parts_for_ip(sender_v4)
                                .into_iter()
                                .map(|(_, k)| k)
                                .collect();
                            keys_to_try.extend(
                                self.state
                                    .seed_keys_for_ip(sender_v4)
                                    .into_iter()
                                    .map(|(_, k)| k),
                            );
                            keys_to_try.push(ip_obf_key);
                            // A sender that is no server we know is a client, and a
                            // client writes with 0x6B: try that first. The order used
                            // to put it last, the ninth attempt for every client.
                            let formulas = if keys_to_try.len() == 1 {
                                [Formula::Obf6B, Formula::ObfA5, Formula::Plain]
                            } else {
                                [Formula::Plain, Formula::ObfA5, Formula::Obf6B]
                            };
                            'outer: for &k in &keys_to_try {
                                for &f in &formulas {
                                    // Skip the combination we already tried as the cached one.
                                    if let Some((lk, lf)) = last {
                                        let fnum = match f {
                                            Formula::Plain => 0u8,
                                            Formula::ObfA5 => 1u8,
                                            Formula::Obf6B => 2u8,
                                        };
                                        if lk == k && lf == fnum {
                                            continue;
                                        }
                                    }
                                    if let Some(inner) = try_decode(data, k, f) {
                                        decoded_opt = Some(inner);
                                        // Remember what worked so the next packet hits the fast path.
                                        let fnum = match f {
                                            Formula::Plain => 0u8,
                                            Formula::ObfA5 => 1u8,
                                            Formula::Obf6B => 2u8,
                                        };
                                        self.state.obf_decode_cache.insert(
                                            sender_sock,
                                            (k, fnum, self.state.file_slab.now_secs()),
                                        );
                                        break 'outer;
                                    }
                                }
                            }
                        }

                        if decoded_opt.is_some()
                            && self
                                .state
                                .obf_decode_cache
                                .get(&sender_sock)
                                .is_some_and(|e| Some((e.0, e.1)) != last)
                        {
                            self.state
                                .obf_decode_cold
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                        match decoded_opt {
                            Some(inner) => {
                                debug!(ip = %peer.ip(), "decoded obfuscated server-to-server UDP");
                                // Remember HOW this datagram was obfuscated, so the reply can
                                // be encoded the same way. A client that queries us over the
                                // obfuscated channel cannot read a plaintext answer, and the
                                // decode cache we just populated holds exactly the (key,
                                // formula) pair needed to encode it back.
                                obf_ctx = self
                                    .state
                                    .obf_decode_cache
                                    .get(&sender_sock)
                                    .map(|e| (e.0, e.1));
                                decoded_buf = inner;
                                opcode = decoded_buf[1];
                                payload = &decoded_buf[2..];
                            }
                            None => {
                                // Could not decode. The most important case here is
                                // an INBOUND OBF PING: a peer Lugdunum server sends
                                // 4 bytes of random_part + up to 14 bytes of padding
                                // to our TCP+12 (obfpingport). These bytes are NOT
                                // obfuscated eD2k — they ARE the random_part itself,
                                // delivered in cleartext. The peer expects us to
                                // reply with an obfuscated 0x97 GLOBSERVSTATRES
                                // encrypted using their random_part as the key.
                                //
                                // Without this reply, the peer never completes the
                                // obfuscated round-trip with us and won't propagate
                                // our IP in its 0xA1 responses to clients (this is
                                // the verification step Lugdunum requires before a
                                // peer "trusts" a new server for propagation).
                                //
                                // eMule clients send the same thing: their "crypt ping"
                                // (ServerList.cpp, CServerList::ServerStats) is a
                                // nonzero 4-byte challenge plus `rand() % 16` bytes of
                                // padding, so 4..=19 bytes, to TCP+12, and the reply
                                // is how eMule learns our UDP key. The range used to
                                // end at 18, which left every ping with 15 bytes of
                                // padding — one in sixteen — unanswered; eMule then
                                // waits 20 s and falls back to a plain ping.
                                //
                                // Heuristic: short packet (4..=19 bytes), not a
                                // plain eD2k frame (we're already in the obfuscated
                                // branch), arriving on our obfpingport (TCP+12).
                                // `on_obfping_port` was computed by the pre-flight above,
                                // which is also what lets a 4..=9 byte frame reach here.
                                let crypt_ping = on_obfping_port && is_crypt_ping(data);
                                let mut rescued: Option<(Vec<u8>, u32)> = None;
                                if crypt_ping {
                                    self.state
                                        .obf_crypt_pings
                                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                    self.state.note_crypt_ping_source(sender_v4);
                                } else {
                                    self.state
                                        .obf_decode_failed
                                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                    rescued = self.note_undecodable(peer, data, local_port);
                                }
                                // Obfuscated with the key of a neighbouring address
                                // (see note_undecodable): a 0x9F, whose token is what
                                // the handler trusts, or a global query, answered
                                // with the same key. The key is cached for the
                                // sender, so the rest of its flow decodes directly.
                                if let Some((inner, key)) = rescued {
                                    self.state.obf_decode_cache.insert(
                                        sender_sock_of(peer),
                                        (key, 2, self.state.file_slab.now_secs()),
                                    );
                                    self.state
                                        .rescued_obf_keys
                                        .insert(sender_v4, (key, std::time::Instant::now()));
                                    decoded_buf = inner;
                                    opcode = decoded_buf[1];
                                    payload = &decoded_buf[2..];
                                    if let Err(e) =
                                        self.dispatch(opcode, payload, peer, Some((key, 2)), local_ip).await
                                    {
                                        debug!(ip = %peer.ip(), error = %e, "rescued datagram: handler error");
                                    }
                                    continue;
                                }
                                if crypt_ping {
                                    // Extract peer's random_part (first 4 bytes, LE).
                                    let random_part = u32::from_le_bytes([
                                        data[0], data[1], data[2], data[3],
                                    ]);
                                    if let Err(e) =
                                        self.reply_to_obf_ping(peer, random_part, local_ip).await
                                    {
                                        debug!(ip = %peer.ip(), error = %e,
                                               "failed to send OBF ping reply");
                                    } else {
                                        info!(
                                            ip = %peer.ip(),
                                            eph_port = peer.port(),
                                            random_part = format!("0x{:08x}", random_part),
                                            "replied to inbound OBF ping with obfuscated 0x97"
                                        );
                                    }
                                    continue;
                                }

                                // Other undecodable: log if from a known seed,
                                // otherwise silently drop.
                                if self.state.is_gossiped_ip(sender_v4) {
                                    debug!(
                                        ip = %peer.ip(),
                                        pkt_len = data.len(),
                                        hex3 = format!("{:02x}{:02x}{:02x}", data[0], data[1], data.get(2).copied().unwrap_or(0)),
                                        "UDP: known seed sent undecodable obfuscated packet"
                                    );
                                }
                                continue;
                            }
                        }
                    }
                }
            }

            if let Err(e) = self.dispatch(opcode, payload, peer, obf_ctx, local_ip).await {
                if tracing::enabled!(tracing::Level::DEBUG) {
                    debug!(ip = %peer.ip(), opcode = format!("0x{opcode:02x}"), error = %e, "UDP handler error");
                }
            }
        }
    }

    /// Send a reply on the SAME socket the request arrived on, obfuscated the same
    /// way it came in.
    ///
    /// Both halves matter and both were wrong for OP_SERVER_DESC_RES:
    ///
    /// * **Port.** Clients match a server UDP reply by (IP, source port). Answering
    ///   from a different port than the one queried makes the client drop the
    ///   packet — it cannot tell which server it belongs to. Observed live: a
    ///   description request to portUDPobf (TCP+14) was answered from the main UDP
    ///   port, so eMule silently discarded it and the server's name, description
    ///   and version stayed blank in the server list.
    /// * **Obfuscation.** A client that asks over the obfuscated channel cannot
    ///   read a plaintext answer at all.
    async fn reply(
        &self,
        bytes: &[u8],
        peer: SocketAddr,
        obf: Option<(u32, u8)>,
        local_ip: Option<std::net::Ipv4Addr>,
    ) -> std::io::Result<usize> {
        send_reply_from(&self.socket, bytes, peer, obf, local_ip, Some(&self.state)).await
    }

    /// Lugdunum's NAT callback (`server::lugdunum_natt`): forward a 0xA6 to
    /// its target, by TCP 0x37 or UDP 0xA7. The requester is never answered,
    /// as on Lugdunum; refusals are only counted.
    async fn handle_nat_callback(&self, payload: &[u8], peer: SocketAddr, obf: Option<(u32, u8)>) {
        use crate::server::lugdunum_natt::{handle, Forward};
        let local_port = self.socket.local_addr().map_or(0, |a| a.port());
        let (result, answer) = match handle(&self.state, payload, peer, obf, local_port) {
            Ok((f, a)) => (Ok(f), a),
            Err(r) => (Err(r), None),
        };
        let foreign = payload.len() >= 8 && payload[4..8] == [0; 4];
        let key = match result {
            Ok(Forward::Tcp { target, frame }) => {
                if let Some(t) = self.state.clients.get(&target) {
                    let outcome = t.send_frame(frame);
                    self.state
                        .admission
                        .push
                        .note(crate::admission::PushKind::Holepunch, outcome);
                }
                "natcb_forwarded_tcp"
            }
            Ok(Forward::Udp { addr, obf, local_port, packet }) => {
                // From the port the target sent its own request to: a client
                // takes a server-way datagram only from the server's ports.
                let sock = self
                    .state
                    .udp_sockets
                    .get(&local_port)
                    .map(|s| Arc::clone(&s))
                    .unwrap_or_else(|| Arc::clone(&self.socket));
                let _ = send_reply(&sock, &packet, addr, Some(obf)).await;
                "natcb_forwarded_udp"
            }
            Err(r) => {
                debug!(ip = %peer.ip(), reason = r.stat_key(), "Lugdunum NAT callback not forwarded");
                r.stat_key()
            }
        };
        *self.state.block_stats.entry(key.to_string()).or_insert(0) += 1;
        if payload.len() >= 8 {
            let tid = u32::from_le_bytes(payload[0..4].try_into().unwrap());
            let rid = u32::from_le_bytes(payload[4..8].try_into().unwrap());
            let req = if foreign { None } else { self.state.client_by_assigned_id(rid) };
            let tgt = self.state.client_by_assigned_id(tid);
            crate::server::holepunch::note_event_from(
                &self.state,
                if foreign { "0xA6 foreign" } else { "0xA6" },
                req.as_ref(),
                tgt.as_ref(),
                tid,
                key,
                foreign.then_some(peer),
            );
        }
        if foreign && key.starts_with("natcb_forwarded") {
            *self.state.block_stats.entry("natcb_forwarded_foreign".to_string()).or_insert(0) += 1;
        }
        // Cross-server (issues #40, #70): the requester's answer — after the
        // target's 0x9F (or wait) on IPv4, or immediately on IPv6 where the
        // target's `natt_udp6` is already fresh. Sent from the receiving socket
        // (crucial on IPv6 because `udp_sockets` holds IPv4 sockets only).
        if let Some(a) = answer {
            let state = Arc::clone(&self.state);
            let sock = if a.to.is_ipv6() {
                Arc::clone(&self.socket)
            } else {
                self.state
                    .udp_sockets
                    .get(&a.local_port)
                    .map(|s| Arc::clone(&s))
                    .unwrap_or_else(|| Arc::clone(&self.socket))
            };
            tokio::spawn(async move {
                let crate::server::lugdunum_natt::ForeignAnswer {
                    rx,
                    target,
                    to,
                    obf,
                    requester_crypt,
                    guards,
                    ..
                } = a;
                let _guards = guards;
                let (fresh, maybe_packet) = match rx {
                    Some(rx) => {
                        let wait = crate::server::holepunch::EXT_WAIT;
                        let fresh = matches!(tokio::time::timeout(wait, rx).await, Ok(Ok(())));
                        (
                            fresh,
                            crate::server::lugdunum_natt::answer_packet(
                                &state,
                                &target,
                                requester_crypt,
                            ),
                        )
                    }
                    None => (
                        true,
                        crate::server::lugdunum_natt::answer_packet_v6(
                            &state,
                            &target,
                            requester_crypt,
                        ),
                    ),
                };
                let key = match maybe_packet {
                    Some(packet) => {
                        // The requester's only datagram: resent on 0x61's
                        // schedule, +1.2 s and +3 s (issue #40). The
                        // requester ignores copies after the first.
                        let _ = send_reply(&sock, &packet, to, Some(obf)).await;
                        for wait_ms in [1200u64, 1800] {
                            tokio::time::sleep(std::time::Duration::from_millis(wait_ms)).await;
                            let _ = send_reply(&sock, &packet, to, Some(obf)).await;
                        }
                        if to.is_ipv6() {
                            *state
                                .block_stats
                                .entry("foreign_natcb_answered_v6".to_string())
                                .or_insert(0) += 1;
                        }
                        if fresh {
                            "foreign_natcb_answered_fresh"
                        } else {
                            "foreign_natcb_answered_after_wait"
                        }
                    }
                    None => "foreign_natcb_no_answer",
                };
                *state.block_stats.entry(key.to_string()).or_insert(0) += 1;
            });
        }
    }

    /// `obf`: how the request was obfuscated, or None if it arrived in the clear.
    /// Replies must mirror it — see `reply()`.
    async fn dispatch(
        &self,
        opcode: u8,
        payload: &[u8],
        peer: SocketAddr,
        obf: Option<(u32, u8)>,
        local_ip: Option<std::net::Ipv4Addr>,
    ) -> Result<()> {
        if tracing::enabled!(tracing::Level::DEBUG) {
            debug!(
                ip = %peer.ip(),
                opcode = format!("0x{opcode:02x}"),
                len = payload.len(),
                "UDP frame in"
            );
        }

        // admission (issue #25): what this opcode costs beyond its arrival.
        {
            use crate::admission::udp_cost::*;
            let extra = match opcode {
                OP_GLOB_SEARCHREQ | OP_GLOB_SEARCHREQ2 | OP_GLOB_SEARCHREQ3 => SEARCH,
                OP_GLOB_GETSOURCES => (payload.len() / 16).clamp(1, 64) as u32 * PER_SOURCE_HASH,
                OP_GLOB_GETSOURCES2 => (payload.len() / 20).clamp(1, 64) as u32 * PER_SOURCE_HASH,
                0xA0 | 0xA1 | 0xA4 => SERVER_LIST,
                _ => 0,
            };
            if extra > 0 && !self.state.admission.udp_admit(peer.ip(), extra) {
                return Ok(());
            }
        }

        // Track CLIENT IPs that send UDP-only queries. Opcodes 0x9A, 0x94, 0x98,
        // 0x90 are CLIENT-ONLY operations (search, get_sources) — servers never
        // send these. By recording the source IP we can filter it out of our
        // gossip server_list, preventing mldonkey/eMule UDP-only clients that
        // skip TCP login from appearing as "peer servers".
        match opcode {
            OP_GLOB_GETSOURCES | OP_GLOB_GETSOURCES2 | OP_GLOB_SEARCHREQ | OP_GLOB_SEARCHREQ2
            | OP_GLOB_SEARCHREQ3 => {
                // Bot detector: track query rate and interval patterns, for
                // both families. Keyed by source, so an IPv6 querier counts
                // by its /64 (see ServerState::source_key).
                let search = matches!(
                    opcode,
                    OP_GLOB_SEARCHREQ | OP_GLOB_SEARCHREQ2 | OP_GLOB_SEARCHREQ3
                );
                let hashes = crate::server::bot_detector::query_hashes(opcode, payload);
                self.state.note_activity(
                    peer.ip(),
                    if search {
                        crate::server::activity::Kind::UdpSearch
                    } else {
                        crate::server::activity::Kind::UdpSources
                    },
                    &hashes,
                    false,
                );
                crate::server::bot_detector::record_query(
                    &self.state,
                    peer,
                    crate::server::bot_detector::QueryInfo {
                        search,
                        hashes: hashes.len() as u32,
                        obfuscated: obf.is_some(),
                        our_port: self.socket.local_addr().map_or(0, |a| a.port()),
                    },
                    &hashes,
                );
                crate::server::bot_detector::record_sources(&self.state, peer.ip(), &hashes, false);
                // The other two records stay IPv4-only, and need nothing more:
                // the gossip server list holds IPv4 servers only, so an IPv6
                // client can never leak into it; and hole punching is for
                // clients behind IPv4 NAT.
                if let std::net::IpAddr::V4(v4) = peer.ip() {
                    self.state
                        .recent_client_ips
                        .insert(v4, std::time::Instant::now());
                    // NAT-traversal: remember the EXTERNAL (post-NAT) UDP port this
                    // client just sent from. handle_holepunch_request prefers this
                    // observed port over the client-announced (internal) one when
                    // building OP_LOWID_HOLEPUNCH_INFO, so the peer punches the port
                    // the NAT actually opened. Cone NATs reuse this port toward the
                    // peer; symmetric NATs don't, and there we fall back gracefully.
                    self.state
                        .observed_udp_ports
                        .insert(v4, (peer.port(), std::time::Instant::now()));
                }
            }
            _ => {}
        }

        match opcode {
            OP_GLOB_GETSOURCES => self.handle_getsources_single(payload, peer, obf, local_ip).await,
            OP_GLOB_GETSOURCES2 => self.handle_getsources_multi(payload, peer, obf, local_ip).await,
            OP_SERVER_NATT_KEEPALIVE => {
                // NAT-traversal keepalive: payload is the sender's 16-byte
                // userhash. Record the EXTERNAL UDP port we saw it arrive from
                // (peer.port()) directly on the client's handle, so a later
                // HOLEPUNCH_INFO hands peers the port the NAT actually opened.
                // Binding by userhash (not IP) keeps it correct when several
                // clients sit behind one NAT IP. This is the path that makes a
                // LowID *source* (which never sends source queries) reachable.
                if payload.len() >= 16 {
                    let mut uh = [0u8; 16];
                    uh.copy_from_slice(&payload[..16]);
                    // NAT-T analysis: what became of each 0x9F.
                    let mut kind = "natt_9f_unknown_hash";
                    let matched = if let Some(mut h) = self.state.clients.get_mut(&uh) {
                        let peer_ip = canon_ip(peer.ip());
                        // Unless it proves the session's NAT-T token (issue
                        // #40, server::natt_proof, 36 bytes): the token went to
                        // this session alone, so the datagram is its own from
                        // whatever address, and that address is where its UDP
                        // is. The token itself stays off the wire, and a
                        // counter stops an old datagram being replayed. A
                        // wrong proof is no keepalive at all.
                        let proof = (payload.len() == crate::server::natt_proof::LEN).then(|| {
                            let tok = self.state.natt_token.get(&uh).map(|t| *t);
                            let last = self.state.natt_proof_counter.get(&uh).map_or(0, |c| *c);
                            crate::server::natt_proof::check(payload, tok.as_ref(), last)
                        });
                        //
                        // The 0.9.87 form, <user hash 16><token 16>, is no
                        // credential any more: sent plain it showed the token
                        // to anyone on the path. Both clients that sent it
                        // send the proof now. Such a datagram counts as the
                        // user hash alone, from the session's address only.
                        if proof.is_none() && payload.len() >= 32 {
                            crate::server::holepunch::count(&self.state, "natt_9f_token_form_ignored");
                        }
                        let token_ok = matches!(proof, Some(crate::server::natt_proof::Verdict::Ok(_)));
                        let token_bad = proof.is_some() && !token_ok;
                        match peer_ip {
                            std::net::IpAddr::V6(v6) => {
                                // Issue #69: IPv6 0x9F is accepted only in proof
                                // form, shares the monotonic counter with IPv4,
                                // populates the separate `natt_udp6` slot, and
                                // never touches IPv4 NAT-T slots or IPv4 ext waiters.
                                kind = if let Some(v) = proof.filter(|_| token_bad) {
                                    if v == crate::server::natt_proof::Verdict::Replay {
                                        "natt_9f_proof_replay"
                                    } else {
                                        "natt_9f_proof_bad"
                                    }
                                } else if token_ok {
                                    "natt_9f_proof_v6"
                                } else {
                                    "natt_9f_v6_no_proof"
                                };
                                if let Some(crate::server::natt_proof::Verdict::Ok(n)) = proof {
                                    self.state.natt_proof_counter.insert(uh, n);
                                    crate::server::holepunch::count(&self.state, "natt_9f_proof");
                                    if peer.port() != 0 {
                                        self.state.natt_udp6.insert(
                                            uh,
                                            (v6, peer.port(), std::time::Instant::now()),
                                        );
                                    }
                                    h.touch_activity();
                                }
                                false
                            }
                            std::net::IpAddr::V4(_) => {
                                // The port is believed only from the session's own
                                // address: a user hash is no secret, and a keepalive
                                // from elsewhere would send the client's peers there.
                                let same_ip = canon_ip(h.ip) == peer_ip;
                                // Issue #39: on a server offering the extension, once
                                // a session has sent an obfuscated 0x9F its plain
                                // ones are ignored. Only the server key makes one,
                                // so a forged plain datagram cannot move its port.
                                let sent_obfuscated = self
                                    .state
                                    .natt_keepalive_seen
                                    .get(&uh)
                                    .is_some_and(|o| *o);
                                let plain_refused = obf.is_none()
                                    && sent_obfuscated
                                    && !token_ok
                                    && crate::server::holepunch::extension_enabled(&self.state.live_cfg.load());
                                if plain_refused {
                                    *self
                                        .state
                                        .block_stats
                                        .entry("natt_keepalive_plain_ignored".to_string())
                                        .or_insert(0) += 1;
                                }
                                // Accepted from the session's own address, or with
                                // the token's proof from any.
                                let accepted = !token_bad && (same_ip || token_ok);
                                kind = if let Some(v) = proof.filter(|_| token_bad) {
                                    if v == crate::server::natt_proof::Verdict::Replay {
                                        "natt_9f_proof_replay"
                                    } else {
                                        "natt_9f_proof_bad"
                                    }
                                } else if proof.is_some() && !same_ip {
                                    "natt_9f_proof_other_ip"
                                } else if !same_ip {
                                    "natt_9f_wrong_ip"
                                } else if plain_refused {
                                    "natt_9f_plain_ignored"
                                } else if obf.is_some() {
                                    "natt_9f_obfuscated"
                                } else {
                                    "natt_9f_plain"
                                };
                                if accepted && !plain_refused {
                                    if let Some(crate::server::natt_proof::Verdict::Ok(n)) = proof {
                                        self.state.natt_proof_counter.insert(uh, n);
                                        crate::server::holepunch::count(&self.state, "natt_9f_proof");
                                    }
                                    // Where peers must punch to: the proven address
                                    // when it is not the session's (issue #40).
                                    if same_ip {
                                        self.state.natt_udp_ip.remove(&uh);
                                    } else {
                                        self.state.natt_udp_ip.insert(uh, peer_ip);
                                    }
                                    // Issue #37: kept per client. The login port
                                    // (`udp_port`, 0xF9) stays as announced; it is
                                    // filled from here only if the client sent none,
                                    // which makes it a hole-punch target.
                                    if h.udp_port == 0 {
                                        h.udp_port = peer.port();
                                    }
                                    self.state
                                        .natt_udp_ports
                                        .insert(uh, (peer.port(), std::time::Instant::now()));
                                    self.state
                                        .natt_keepalive_seen
                                        .insert(uh, sent_obfuscated || obf.is_some());
                                    // Count this UDP keepalive as client activity only
                                    // when it is accepted for this session: a forged,
                                    // wrong-IP, replayed or refused keepalive must not
                                    // keep an idle session's timer alive.
                                    h.touch_activity();
                                }
                                accepted && !plain_refused
                            }
                        }
                    } else {
                        false
                    };
                    // An extension coordination waiting for this client's
                    // fresh port can go ahead (issue #39).
                    crate::server::holepunch::count(&self.state, kind);
                    if kind == "natt_9f_wrong_ip" {
                        // Who sends keepalives from another address than its
                        // session's: a CGNAT pool, a second uplink, IPv6 vs
                        // IPv4. Recorded once a minute per client at most.
                        let first = self
                            .state
                            .wrong_ip_9f_seen
                            .insert(uh, std::time::Instant::now())
                            .map_or(true, |t| t.elapsed() > std::time::Duration::from_secs(60));
                        if first {
                            let c = self.state.clients.get(&uh).map(|c| c.clone());
                            crate::server::holepunch::note_event_from(
                                &self.state,
                                "0x9F wrong IP",
                                c.as_ref(),
                                None,
                                0,
                                "natt_9f_wrong_ip",
                                Some(peer),
                            );
                        }
                    }
                    if matched {
                        crate::server::holepunch::keepalive_arrived(&self.state, &uh);
                    }
                    // DIAGNOSTIC: shows in the server log whether NAT-T keepalives
                    // actually arrive and whether the userhash matches a connected
                    // client. "matched=false" also when the keepalive came from
                    // another address than the session. If you see "matched=false", the hash in the packet
                    // differs from the login hash (so the wrong client is kept
                    // warm). If you see no line at all every ~2 min, the keepalive
                    // never reaches the server (wrong UDP port / NAT / firewall).
                    // Debug level: one line per client every ~2 minutes is the
                    // busiest line in the log at 50k clients (RUST_LOG=debug to
                    // see it again).
                    debug!(
                        ip = %peer.ip(),
                        udp_src_port = peer.port(),
                        user_hash = hex::encode(uh),
                        matched,
                        "NAT-T keepalive received"
                    );
                    if let std::net::IpAddr::V4(v4) = peer.ip() {
                        self.state
                            .observed_udp_ports
                            .insert(v4, (peer.port(), std::time::Instant::now()));
                    }
                }
                Ok(())
            }
            // Lugdunum's NAT callback request (issue #39). In eNode-go's
            // dialect 0xA6 is server->client only, so nothing else arrives
            // here with it.
            crate::server::lugdunum_natt::OP_NAT_CALLBACK_REQUEST => {
                self.handle_nat_callback(payload, peer, obf).await;
                Ok(())
            }
            OP_GLOB_SERVSTATREQ => self.handle_servstat(payload, peer, obf, local_ip).await,
            // 0x97 = GLOBSERVSTATRES — seed server responding to our keepalive ping
            0x97 => {
                // Before handle_pingreply, which would otherwise read the
                // registrant's port from a list it is not in yet.
                self.confirm_server_registration(payload, peer).await;
                self.handle_pingreply(payload, peer, obf.is_some()).await
            }
            OP_SERVER_DESC_REQ => self.handle_server_desc(payload, peer, obf, local_ip).await,
            // A peer server's answer to our own 0xA2 (Peers tab).
            OP_SERVER_DESC_RES => self.handle_server_desc_res(payload, peer),
            // 0x92 and 0x98 carry the same payload — a bare expression tree
            // with no option tag set, so both use classic tags and <= 4 GiB
            // results (issue #78).
            OP_GLOB_SEARCHREQ | OP_GLOB_SEARCHREQ2 => {
                self.handle_search(
                    payload,
                    peer,
                    obf,
                    local_ip,
                    SearchReplyCaps {
                        new_tags: false,
                        large_files: false,
                    },
                )
                .await
            }
            // 0x90 carries a leading tag set before the expression tree;
            // option 0x0E bit 0 selects compact tags and >4 GiB results.
            OP_GLOB_SEARCHREQ3 => match parse_searchreq3(payload) {
                Some((tree, caps)) => self.handle_search(tree, peer, obf, local_ip, caps).await,
                None => {
                    debug!(ip = %peer.ip(), "0x90: malformed tag set — dropping");
                    Ok(())
                }
            },
            // 0xA1 SERVER_LIST_RES — response to our gossip SERVER_LIST_REQ.
            // Seed servers send this back after we query them on startup.
            0xA1 => self.handle_server_list_res(payload, peer).await,
            // SERVER_LIST_REQ (0xA0): other server registers with us (includes their ip+port).
            // After registering them, Lugdunum falls through to 0xA4 and sends our list back.
            // We replicate this: register + send list.
            0xA0 => {
                // The payload is: their_ip(4) + their_port(2 LE) [+ challenge(4)].
                // The registrant is probed with a 0x96 and listed only when
                // its 0x97 echoes the challenge (note_server_registration).
                // It used to be ignored, so a server known to us
                // only by its own registration (not through a seed's list)
                // never showed up: JEmuleServer, whose registration Lugdunum
                // does not take, was in nobody's list.
                self.note_server_registration(payload, peer).await;
                let data = crate::server::gossip::build_server_list_res(&self.state).await;
                if data.len() > 3 {
                    // only send if we have servers
                    self.reply(&data, peer, obf, local_ip).await?;
                    debug!(ip = %peer.ip(), "server_list_req(0xA0): registered + sent list");
                }
                Ok(())
            }
            // SERVER_LIST_REQ2 (0xA4): standalone list-only request with an empty
            // payload (issue #73). Returns the same verified server list as 0xA0
            // without calling note_server_registration or probing the requester.
            0xA4 => {
                if !payload.is_empty() {
                    debug!(
                        ip = %peer.ip(),
                        len = payload.len(),
                        "server_list_req2(0xA4): non-empty payload — dropping"
                    );
                    return Ok(());
                }
                let data = crate::server::gossip::build_server_list_res(&self.state).await;
                if data.len() > 3 {
                    self.reply(&data, peer, obf, local_ip).await?;
                    debug!(ip = %peer.ip(), "server_list_req2(0xA4): sent list");
                }
                Ok(())
            }
            other => {
                if tracing::enabled!(tracing::Level::DEBUG) {
                    debug!(ip = %peer.ip(), opcode = format!("0x{other:02x}"), "UDP: unhandled opcode");
                }
                Ok(())
            }
        }
    }

    // ─── GLOBGETSOURCES (0x9A) ──────────────────────────────────────────────

    /// Single-hash source lookup. Payload: hash(16) [+ size_lo(4) [+ size_hi(4)]]
    async fn handle_getsources_single(
        &self,
        payload: &[u8],
        peer: SocketAddr,
        obf: Option<(u32, u8)>,
        local_ip: Option<std::net::Ipv4Addr>,
    ) -> Result<()> {
        // 0x9A is a BATCH: the payload is a plain run of 16-byte hashes, and
        // eMule packs up to 31 of them into one datagram
        // (DownloadQueue.cpp:690-740). Only the first was answered, so every
        // other file in a batched request got silence and the client waited out
        // its timeout before asking again.
        //
        // Rarer in practice than it sounds — a 30-minute production capture had
        // 1201 single-hash requests against 2 batched ones (of 31 and 4 hashes,
        // 33 lookups lost) — because modern clients prefer 0x94. But the loss is
        // total for the clients that do batch, and the fix is a loop.
        if payload.len() < 16 {
            return Ok(());
        }
        // Cap the reply fan-out. Each hash produces its own GLOBFOUNDSOURCES
        // datagram, so an oversized (or forged) request must not turn one inbound
        // packet into an unbounded outbound burst — that is a reflector.
        const MAX_BATCH: usize = 32;
        for chunk in payload.chunks_exact(16).take(MAX_BATCH) {
            let mut hash = [0u8; 16];
            hash.copy_from_slice(chunk);
            self.send_found_sources(&hash, peer, obf, local_ip).await?;
        }
        Ok(())
    }

    // ─── GLOBGETSOURCES2 (0x94) ─────────────────────────────────────────────

    /// Multi-hash source lookup (0x94).
    ///
    /// The payload is a sequence of RECORDS, not a flat array of hashes. Each is
    ///
    /// ```text
    ///   hash(16) + size_lo(4)                 -- normal file
    ///   hash(16) + 0(4) + size(8)             -- large file (>4 GiB)
    /// ```
    ///
    /// which is what eMule emits (DownloadQueue.cpp:1352-1357), and record sizes
    /// therefore MIX inside one datagram.
    ///
    /// This used to branch on `payload.len() % 16 == 0`, treating the whole
    /// payload as bare 16-byte hashes when divisible and as a single record
    /// otherwise. Both readings are wrong for a batch:
    ///
    /// * 100 bytes = five 20-byte records → answered 1 (not divisible by 16);
    /// * 80 bytes = four 20-byte records → answered 5, slicing hashes out of
    ///   alignment so four of the five were fabricated;
    /// * 528 bytes = 26 mixed records → answered 33 fabricated ones.
    ///
    /// Measured on a 30-minute production capture: **3381 of 6357** 0x94
    /// datagrams were sliced wrongly — over half. The failure was silent in both
    /// directions: real hashes went unanswered, and invented hashes produced
    /// empty replies for files nobody asked about.
    ///
    /// Walking the records with the sentinel is the only correct reading, and it
    /// accounted for 6357 of 6374 captured frames exactly (the remaining 17 were
    /// truncated or malformed and are now rejected rather than guessed at).
    async fn handle_getsources_multi(
        &self,
        payload: &[u8],
        peer: SocketAddr,
        obf: Option<(u32, u8)>,
        local_ip: Option<std::net::Ipv4Addr>,
    ) -> Result<()> {
        // Cap the fan-out: each record yields its own reply datagram, so one
        // inbound packet must not become an unbounded outbound burst.
        const MAX_BATCH: usize = 64;

        let mut hashes: Vec<([u8; 16], Option<u64>)> = Vec::new();
        let mut i = 0usize;
        while i + 20 <= payload.len() && hashes.len() < MAX_BATCH {
            let mut hash = [0u8; 16];
            hash.copy_from_slice(&payload[i..i + 16]);
            let size_lo = u32::from_le_bytes([
                payload[i + 16],
                payload[i + 17],
                payload[i + 18],
                payload[i + 19],
            ]);
            i += 20;
            let mut size = u64::from(size_lo);
            if size_lo == 0 {
                // Large-file sentinel: a u64 follows. A truncated tail here means
                // the frame is malformed — stop rather than resynchronise at an
                // arbitrary offset and invent hashes.
                if i + 8 > payload.len() {
                    debug!(ip = %peer.ip(), "0x94: truncated large-file record — stopping");
                    break;
                }
                let mut b = [0u8; 8];
                b.copy_from_slice(&payload[i..i + 8]);
                size = u64::from_le_bytes(b);
                i += 8;
                // Live, a quarter of the size disagreements were records
                // with the 0 sentinel followed by 8 bytes no file has (high
                // dword random, low byte 0), for files that are not large.
                // Not a size: answered by hash alone, as before #45.
                if size > MAX_ED2K_FILE_SIZE {
                    crate::server::holepunch::count(&self.state, "udp_getsources2_bad_size");
                    // Diagnostic only: if the 0 was a plain 32-bit size and
                    // the next record starts right after it, the 16 bytes
                    // there are a hash we know. Parsing is unchanged.
                    if bad_size_realigns(payload, i - 8, |h| {
                        self.state.file_slab.id_of(h).is_some()
                    }) {
                        crate::server::holepunch::count(
                            &self.state,
                            "udp_getsources2_bad_size_realigned",
                        );
                    }
                    hashes.push((hash, None));
                    continue;
                }
            }
            hashes.push((hash, Some(size)));
        }

        // A single bare hash with no size field is still accepted: some clients
        // send exactly 16 bytes.
        if hashes.is_empty() && payload.len() >= 16 {
            let mut hash = [0u8; 16];
            hash.copy_from_slice(&payload[..16]);
            hashes.push((hash, None));
        }

        for (hash, size) in hashes {
            // A sized record for a hash stored with another size: its sources
            // belong to a different file (issue #45). Not answered.
            if self.state.size_mismatch(&hash, size, true, peer.ip()) {
                continue;
            }
            self.send_found_sources(&hash, peer, obf, local_ip).await?;
        }
        Ok(())
    }

    /// Look up sources for a file hash and send GLOBFOUNDSOURCES response.
    async fn send_found_sources(
        &self,
        hash: &[u8; 16],
        peer: SocketAddr,
        obf: Option<(u32, u8)>,
        local_ip: Option<std::net::Ipv4Addr>,
    ) -> Result<()> {
        // The filter applies here too: a UDP source query is another way to start
        // a download, so a withheld file must stop being served on this channel
        // as well. The name comes from the index — see is_withheld_opt for what
        // happens when the file is not there.
        let name = self
            .state
            .file_slab
            .with_record_by_hash(hash, |_id, r| r.name().to_string());
        if self.state.filter.is_withheld_opt(hash, name.as_deref()) {
            let mut out = BytesMut::new();
            out.put_u8(PROTO_EDONKEY);
            out.put_u8(OP_GLOB_FOUNDSOURCES);
            out.put_slice(hash);
            out.put_u8(0);
            self.reply(&out, peer, obf, local_ip).await?;
            return Ok(());
        }

        // Collect (user_hash, ip, port) so the encoder below can resolve a LowID
        // publisher to its assigned id — see the note there.
        let sources: Vec<([u8; 16], std::net::IpAddr, u16)> = self
            .state
            .file_slab
            .with_record_by_hash(hash, |_id, e| {
                e.sources
                    .iter()
                    .take(UDP_SOURCE_SCAN)
                    .map(|s| (s.user_hash, s.ip(), s.port()))
                    .collect()
            })
            .unwrap_or_default();
        // HighID (and departed) sources first, then LowID, each in publish
        // order, before the cap (issue #49): the asker is on another server
        // and can reach a LowID only by a cross-server NAT callback, while
        // the first 30 in publish order were mostly LowID.
        let sources: Vec<_> = {
            let (mut direct, mut low) = (Vec::new(), Vec::new());
            for s in sources {
                if self.state.clients.get(&s.0).is_some_and(|h| !h.is_high_id) {
                    low.push(s);
                } else {
                    direct.push(s);
                }
            }
            direct.extend(low);
            direct.truncate(UDP_MAX_SOURCES);
            direct
        };

        // Build GLOBFOUNDSOURCES: E3 0x9B hash(16) count(1) sources…
        //
        // Entries first, count afterwards: the loop can skip a source, and a
        // count that promises more than the payload holds makes the client read
        // past the end.
        let mut entries = BytesMut::new();
        let mut emitted: u8 = 0;
        let v6_query = self.state.live_cfg.load().network.ipv6_publish_sources && peer.is_ipv6();
        for (user_hash, ip, port) in &sources {
            // Encode the source ID the way eD2k clients expect — identical to
            // the TCP path in server/get_sources.rs:
            //   * HighID source -> its real IPv4 (the peer connects directly)
            //   * LowID source  -> its server-assigned low id (< 0x01000000), so
            //     the downloader recognises it as LowID (::IsLowID) and goes
            //     through callback / NAT-T instead of dialling an address that
            //     cannot accept connections.
            //
            // This path used to write the real IPv4 unconditionally, while the
            // TCP path resolved it. The same client was therefore anonymised on
            // one channel and exposed on the other — and, just as importantly,
            // looked like a HighID peer that nobody could ever reach.
            // ── IPv6 sentinel over UDP ───────────────────────────────────
            //
            // Gated on the QUERY'S OWN ADDRESS FAMILY, not on any capability
            // flag. UDP has no session, so there is nothing else to gate on: a
            // datagram that arrived over IPv6 came from a peer that necessarily
            // speaks it, and a peer on IPv4 might be anything.
            //
            // ⚠ AND ONLY BECAUSE THIS REPLY CARRIES ONE FILE BLOCK. A legacy
            //   client walking a chained datagram steps `count * 6` bytes to
            //   find the next block, so a record 16 bytes longer desynchronises
            //   everything after it — and unlike TCP there is no capability
            //   state to gate on. This path sends exactly one hash per
            //   datagram, which is what makes the sentinel safe here. If
            //   multiple hashes are ever batched into one datagram, the sentinel
            //   must be disabled for that datagram.
            let v6 = if v6_query {
                self.state
                    .client_ipv6
                    .get(user_hash)
                    .map(|e| *e.value())
                    .filter(|a| crate::server::login::is_publishable_ipv6(*a))
                    .filter(|_| {
                        !self
                            .state
                            .clients
                            .get(user_hash)
                            .map(|h| h.is_high_id)
                            .unwrap_or(false)
                    })
            } else {
                None
            };
            if v6.is_some() {
                entries.put_u32_le(crate::server::get_sources::IPV6_SOURCE_SENTINEL);
                entries.put_u16_le(*port);
                entries.put_slice(&v6.unwrap().octets());
                emitted += 1;
                continue;
            }
            let id = match self.state.clients.get(user_hash) {
                Some(handle) if !handle.is_high_id => handle.assigned_id,
                _ => {
                    // STALE SOURCE — the client has gone, so there is no low id
                    // to substitute and the stored address goes out as it is. A
                    // private one means nothing outside a single LAN and only
                    // costs every recipient a connect attempt, so drop it.
                    // Mirrors server/get_sources.rs; the two paths must agree or
                    // the same client is anonymised on one channel and exposed
                    // on the other.
                    if !crate::state::ServerState::is_publishable_source_ip(*ip) {
                        continue;
                    }
                    match ip {
                        std::net::IpAddr::V4(v4) => u32::from_le_bytes(v4.octets()),
                        _ => 0,
                    }
                }
            };
            entries.put_u32_le(id);
            entries.put_u16_le(*port);
            emitted += 1;
        }

        let mut out = BytesMut::new();
        out.put_u8(PROTO_EDONKEY);
        out.put_u8(OP_GLOB_FOUNDSOURCES);
        out.put_slice(hash);
        out.put_u8(emitted);
        out.put_slice(&entries);

        self.reply(&out, peer, obf, local_ip).await?;
        if tracing::enabled!(tracing::Level::DEBUG) {
            debug!(ip = %peer.ip(), hash = hex::encode(hash), sources = emitted, "glob_getsources");
        }
        Ok(())
    }

    // ─── GLOBSERVSTATREQ (0x96) ─────────────────────────────────────────────

    /// Server status probe. Payload: challenge(4).
    ///
    /// Lugdunum sends TWO forms (from eserver.c line 11102-11120):
    ///   SHORT (12 bytes payload): when challenge bytes [2:3] != 0x55AA
    ///     → challenge(4) + users(4) + files(4)
    ///   FULL  (32 bytes payload): when challenge bytes [2:3] == 0x55AA or obfuscated
    ///     → challenge(4)+users(4)+files(4)+maxconn(4)+soft(4)+hard(4)+pingflg(4)+lowid(4)
    ///
    /// The 0x55AA magic identifies server-to-server probes (sendping() in Lugdunum
    /// always puts 0x55AA at challenge bytes [2:3]). eMule clients use random challenge.
    async fn handle_servstat(
        &self,
        payload: &[u8],
        peer: SocketAddr,
        obf: Option<(u32, u8)>,
        local_ip: Option<std::net::Ipv4Addr>,
    ) -> Result<()> {
        let challenge = if payload.len() >= 4 {
            u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]])
        } else {
            0
        };

        let users = self.state.client_count() as u32;
        let files = self.state.file_count() as u32;
        let lowid = self.state.lowid_count() as u32;
        // Read limits from live_cfg (hot-reloadable via /api/config).
        let live = self.state.live_cfg.load();
        let max_conn = live.limits.max_clients;
        let soft = live.limits.soft_limit_files;
        let hard = live.limits.hard_limit_files;
        // Same mask as ST_UDPFLAGS at login — the two must not diverge, or a
        // client sees one set of capabilities on connect and another on ping.
        let mut pingflg: u32 = crate::proto::opcodes::SERVER_UDP_FLAGS;
        if live.network.ipv6_publish_sources {
            // Same bit and same meaning as in OP_IDCHANGE, in the UDP flags word
            // this time. See SRV_TCPFLG_IPV6 for the direction asymmetry.
            pingflg |= crate::server::login::SRV_TCPFLG_IPV6;
        }

        // Check for server-to-server magic: challenge bytes [2:3] == 0x55AA
        // (payload[2] == 0xAA, payload[3] == 0x55 in LE)
        let is_server_probe = payload.len() >= 4 && payload[2] == 0xAA && payload[3] == 0x55;
        // Cross-server NAT callback (issue #40), to clients and servers
        // alike: Lugdunum 17.15 ignores bits it doesn't know.
        if crate::server::lugdunum_natt::foreign_enabled(&live) {
            pingflg |= crate::proto::opcodes::SRVFLG_HOLEPUNCH_EXT;
        }

        let mut out = BytesMut::new();
        out.put_u8(PROTO_EDONKEY);
        out.put_u8(OP_GLOB_SERVSTATRES);
        out.put_u32_le(challenge);
        out.put_u32_le(users);
        out.put_u32_le(files);

        if is_server_probe {
            // EXTENDED form — matches the 44-byte payload real Lugdunum
            // servers send each other (confirmed from pcap captures of
            // Lugdunum ↔ Lugdunum traffic). When a peer probes us with
            // 0x96 + 0x55AA marker, it expects all 11 fields, including
            // OUR ServerKey at offset 36. Without ServerKey, peers see
            // us as a non-obfuscation-capable server and refuse to
            // propagate our IP in their 0xA1 responses to their clients.
            //
            // Layout (44 bytes, matching captured Lugdunum sendping reply):
            //   [0..4]   challenge (echoed)
            //   [4..8]   users
            //   [8..12]  files
            //   [12..16] max_conn
            //   [16..20] soft_limit
            //   [20..24] hard_limit
            //   [24..28] pingflg
            //   [28..32] lowid
            //   [32..34] portUDPobf  (our TCP port + 14 = udpsockobf)
            //   [34..36] portTCPobf  (our TCP port + 12 = obfpingport)
            //   [36..40] ServerKey   ← THE KEY FIELD
            //   [40..44] requester_ip (network byte order, IPv4 peers only;
            //                          omitted for pure IPv6 — issue #85)
            out.put_u32_le(max_conn);
            out.put_u32_le(soft);
            out.put_u32_le(hard);
            out.put_u32_le(pingflg);
            out.put_u32_le(lowid);

            // portUDPobf = TCP_port + 14 (udpsockobf channel — a real UDP listener)
            // portTCPobf = the client-facing obfuscated TCP port. Obfuscation is
            //   auto-detected on our MAIN TCP listener, so this is tcp_port itself
            //   (matching OP_SERVERIDENT's ST_TCPPORTOBFUSCATION). It must NOT be
            //   tcp_port+12: that value is our server-to-server obf-PING UDP port
            //   (obfpingport), which has no TCP listener — advertising it made peers
            //   propagate a phantom "45.87.41.16:6274" obf server that clients
            //   (aMule) then tried to reach over obfuscated TCP and timed out.
            let tcp_port = self.cfg.network.tcp_port;
            out.put_u16_le(tcp_port.wrapping_add(14));
            out.put_u16_le(tcp_port);

            // KEY field: peers use this to encrypt obfuscated UDP traffic
            // back to us on :4675. Lugdunum semantics (from eserver.c
            // disasm): the RECEIVER of an OBF ping computes
            // `IPObfuscate(my_seckey, PEER_ip)` and publishes it. The peer
            // then encrypts with this key when sending back; we decrypt by
            // independently computing the same value from peer_ip (this is
            // why our :4675 decoder already does `IPObfuscate(our_seckey,
            // sender_ip)` for each inbound obf packet — they match).
            //
            // EARLIER MISTAKE (fixed): publishing
            // `IPObfuscate(our_seckey, our_ip)` — that's a CONSTANT
            // independent of the peer, and peers using it to encrypt their
            // replies produced packets we couldn't decrypt because our
            // decoder uses `IPObfuscate(our_seckey, peer_ip)`.
            let our_server_key =
                crate::proto::server_obfuscation::ip_obfuscate_addr(&self.seckey, peer.ip());
            out.put_u32_le(our_server_key);

            // Trailer (issue #85): requester's observed IPv4 (network byte
            // order), matching Lugdunum 17.14/17.15, eNode-go, and eMuleQt.
            // Omitted for pure IPv6 requesters (40-byte payload).
            if let Some(octets) = servstat_requester_ipv4(peer.ip()) {
                out.extend_from_slice(&octets);
            }

            // Save seed's challenge for gossip Phase 3 to echo in its own
            // unsolicited obf 0x97. Lugdunum's 0x97 handler rejects any
            // 0x97 whose challenge doesn't match `entry+0x28` (the chal
            // Lugdunum stored when it sent the 0x96). Without this map,
            // gossip can only use a placeholder (which gets rejected).
            // Keyed by the probing SERVER: its probe comes from its main UDP
            // port, TCP+4, so its TCP port is the source port minus four.
            if let (std::net::IpAddr::V4(v4), Some(tcp)) = (peer.ip(), peer.port().checked_sub(4)) {
                self.state
                    .incoming_seed_challenges
                    .insert(std::net::SocketAddrV4::new(v4, tcp), challenge);
            }
        }
        // Short form: 12 bytes payload (just challenge+users+files)

        self.reply(&out, peer, obf, local_ip).await?;

        // After replying plain to a server probe (0x55AA marker), ALSO send
        // an OBFUSCATED copy of the same 0x97 to seed's portUDPobf if we
        // have seed's ServerKey on hand. This is the only way Lugdunum will
        // extract our ServerKey/portUDPobf/portTCPobf from our reply:
        //
        //   - Lugdunum's 0x97 handler (FUN_0042b840 line 28768) extracts the
        //     extended trailer fields (UDPobf, TCPobf, ServerKey) only when
        //     `*(param_2 + 0x18) != 0` — the "packet arrived obfuscated"
        //     flag. Our PLAIN 0x97 to peer:4665 doesn't qualify.
        //
        //   - Lugdunum's challenge gate (~line 28741) requires the echoed
        //     challenge to match entry.our_outgoing_chal (+0x28), which is
        //     the value Lugdunum picked when it sent us THIS 0x96. We have
        //     that value right here in `challenge`.
        //
        // So we send the same extended 0x97 bytes obfuscated to peer:5701
        // (peer_TCP+14 = src_udp+10 since src_udp = peer_TCP+4 for plain
        // probes from serv_to_serv_sock).
        if is_server_probe {
            let peer_ip_v4 = match peer.ip() {
                std::net::IpAddr::V4(v4) => v4,
                _ => return Ok(()),
            };
            let Some(peer_tcp) = peer.port().checked_sub(4) else {
                return Ok(());
            };
            let peer_server = std::net::SocketAddrV4::new(peer_ip_v4, peer_tcp);
            if let Some(seed_key_ref) = self.state.seed_server_keys.get(&peer_server) {
                let seed_key = *seed_key_ref;
                drop(seed_key_ref);

                // src_udp = peer_TCP+4 (plain probe channel)
                // peer_TCP = src_udp - 4
                // peer_portUDPobf = peer_TCP + 14 = src_udp + 10
                let dst_obf_port = peer.port().wrapping_add(10);
                let dst_obf = std::net::SocketAddr::new(peer.ip(), dst_obf_port);

                let rng_seed = {
                    let nanos = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.subsec_nanos())
                        .unwrap_or(0x1234_ABCD);
                    nanos.wrapping_mul(0x9E37_79B9).wrapping_add(challenge)
                };
                let wire = crate::proto::server_obfuscation::encode_with_obfbyte(
                    &out, seed_key, rng_seed, 0x6b,
                );

                // CRITICAL: send FROM our portUDPobf (TCP+14), NOT from our
                // main :4665 socket. Lugdunum's FUN_0042c480 looks up our
                // ServerKey by (our_ip, sender_port); if sender_port doesn't
                // match our_TCP+12 (4673) or our_TCP+14 (4675), the lookup
                // fails and the packet is dropped as "received a message
                // from unknown server" with no ServerKey extracted. Using
                // self.socket here (which is :4665) was the v0.9.19 bug.
                let our_obf_port = self.cfg.network.tcp_port.wrapping_add(14);
                let send_socket = match self.state.udp_sockets.get(&our_obf_port) {
                    Some(s) => Arc::clone(&s),
                    None => {
                        debug!(
                            port = our_obf_port,
                            "no socket registered for portUDPobf — skipping obf 0x97 follow-up"
                        );
                        return Ok(());
                    }
                };

                if let Err(e) = send_socket.send_to(&wire, dst_obf).await {
                    debug!(ip = %peer.ip(), error = %e,
                           "couldn't send obf 0x97 follow-up");
                } else {
                    info!(
                        ip = %peer.ip(),
                        dst_obf_port,
                        src_port = our_obf_port,
                        challenge = format!("0x{:08x}", challenge),
                        seed_key = format!("0x{:08x}", seed_key),
                        "sent obfuscated 0x97 follow-up (from portUDPobf, echoes seed's challenge)"
                    );
                }
            }
        }

        debug!(ip = %peer.ip(), users, files, is_server_probe, "glob_servstat");
        Ok(())
    }

    /// Reply to an inbound OBF ping with an obfuscated 0x97 GLOBSERVSTATRES.
    ///
    /// Wire layout we send (matching captured Lugdunum reply from
    /// 91.107:4673 → 65.109:56283 = 68 bytes total):
    /// ```text
    ///   random_byte(1) + salt(2) + RC4(magic(4) + padlen(1) + padding +
    ///                                  eD2k_msg(0xE3 0x97 [44-byte payload]))
    /// ```
    /// The RC4 key derivation uses MD5(random_part_LE || 0xa5 || salt).
    /// The 0xa5 byte identifies this as a TCP+12 (obfpingport) channel reply,
    /// which is exactly what Lugdunum logs as `(ServerKey=0xXX,a5)`.
    ///
    /// The payload mirrors what we send in `handle_servstat` for a plain
    /// server probe: 8 stat fields + portUDPobf + portTCPobf + ServerKey
    /// [+ requester_ip for IPv4 peers; omitted for IPv6, issue #85]. That
    /// gives the peer everything it needs to mark us as a verified
    /// obfuscation-capable server.
    /// An obfuscated datagram no key decodes, from an address that has a
    /// session here. For a NAT-T client that is the question in #40: a
    /// keepalive obfuscated with a server key fetched for another address
    /// (the client's IP changed since its last status ping) is unreadable,
    /// and looks exactly like one never sent. Counted each time; who it was
    /// goes to /api/natt "recent", once a minute per address at most.
    /// An obfuscated datagram no key decoded. Counted when it comes from a
    /// logged-in client's address, and for a NAT-T client recorded once a
    /// minute per address.
    ///
    /// Issue #40: a client obfuscates with the key we handed to the address
    /// its crypt ping came from, and we decode with the key for the address
    /// this datagram comes from. Behind a VPN or ISP that hands out a
    /// different exit per flow (Cloudflare WARP, seen live) the two differ.
    /// For a datagram on portUDPobf the keys of nearby addresses are tried:
    /// NAT-T sessions and recent crypt-ping sources in the sender's /16. What
    /// matched is counted, and a decoded 0x9F (whose token the handler
    /// checks) or global query is returned, with its key, to be handled and
    /// answered.
    fn note_undecodable(&self, peer: SocketAddr, data: &[u8], local_port: u16) -> Option<(Vec<u8>, u32)> {
        let len = data.len();
        let ip = canon_ip(peer.ip());
        // A 0x9F is 26 or 42 bytes (up to 15 more padded); global queries
        // run longer. Anything a client sends to portUDPobf qualifies.
        let natt_sized = local_port == self.cfg.network.tcp_port.wrapping_add(14) && (26..=512).contains(&len);
        let from_session = self.state.conn_per_ip.contains_key(&ip);
        if !from_session && !natt_sized {
            return None;
        }
        if from_session {
            crate::server::holepunch::count(&self.state, "natt_udp_undecodable_from_session");
        }
        let first = self
            .state
            .undecodable_from_session_seen
            .insert(ip, std::time::Instant::now())
            .map_or(true, |t| t.elapsed() > std::time::Duration::from_secs(60));
        if !first {
            return None;
        }
        // Rare by construction (once a minute per such address), so a walk
        // of the client map is affordable here.
        let natt = if from_session {
            self.state
                .clients
                .iter()
                .find(|c| {
                    c.ip == ip && c.server_flags & crate::server::lugdunum_natt::SRVCAP_NATTRAVERSAL != 0
                })
                .map(|c| c.clone())
        } else {
            None
        };
        if natt.is_none() && !natt_sized {
            return None;
        }
        if natt.is_some() {
            crate::server::holepunch::count(&self.state, "natt_undecodable_from_natt_client");
        }
        let rescue = if natt_sized { self.try_nearby_keys(peer, data, natt.is_some()) } else { None };
        let outcome = match &rescue {
            Some((src, key_ip, op, _, _)) => format!(
                "{len} bytes to port {local_port}: decoded with the key of {key_ip} ({src}), opcode 0x{op:02x}"
            ),
            None if natt_sized => format!("undecodable, {len} bytes to port {local_port}; no nearby key fits"),
            None => format!("undecodable, {len} bytes to port {local_port}"),
        };
        if natt.is_some() || rescue.is_some() {
            crate::server::holepunch::note_event_from(
                &self.state,
                "UDP undecodable",
                natt.as_ref(),
                None,
                0,
                &outcome,
                Some(peer),
            );
        }
        match rescue {
            Some((_, _, op, inner, key))
                if matches!(
                    op,
                    OP_SERVER_NATT_KEEPALIVE
                        | OP_GLOB_GETSOURCES
                        | OP_GLOB_GETSOURCES2
                        | OP_GLOB_SEARCHREQ
                        | OP_GLOB_SEARCHREQ2
                        | OP_GLOB_SEARCHREQ3
                ) =>
            {
                Some((inner, key))
            }
            _ => None,
        }
    }

    /// The keys of addresses near `peer` (its /16): IPv4 sessions of NAT-T
    /// clients and crypt-ping sources of the last two hours. Returns where the
    /// key that decoded came from, its address, the opcode and the datagram.
    fn try_nearby_keys(
        &self,
        peer: SocketAddr,
        data: &[u8],
        from_natt_client: bool,
    ) -> Option<(&'static str, std::net::Ipv4Addr, u8, Vec<u8>, u32)> {
        use crate::proto::server_obfuscation::{decode_with_obfbyte, ip_obfuscate};
        let std::net::IpAddr::V4(sender) = canon_ip(peer.ip()) else {
            return None;
        };
        let net16 = |a: std::net::Ipv4Addr| u32::from(a) >> 16;
        const MAX_TRIES: usize = 96;
        let mut cands: Vec<(&'static str, std::net::Ipv4Addr)> = Vec::new();
        for c in self.state.clients.iter() {
            if let std::net::IpAddr::V4(v4) = c.ip {
                if v4 != sender
                    && net16(v4) == net16(sender)
                    && c.server_flags & crate::server::lugdunum_natt::SRVCAP_NATTRAVERSAL != 0
                    && !cands.iter().any(|(_, a)| *a == v4)
                {
                    cands.push(("session", v4));
                }
            }
        }
        for a in self.state.crypt_ping_sources_near(sender) {
            if a != sender && !cands.iter().any(|(_, x)| *x == a) {
                cands.push(("crypt ping", a));
            }
        }
        cands.truncate(MAX_TRIES);
        let found = cands.into_iter().find_map(|(src, a)| {
            let key = ip_obfuscate(&self.seckey, u32::from_le_bytes(a.octets()));
            let inner = decode_with_obfbyte(data, key, 0x6b)?;
            (inner.len() >= 2 && inner[0] == PROTO_EDONKEY).then(|| (src, a, inner[1], inner, key))
        });
        // Without a match the datagram may be anything from anyone; only a
        // NAT-T session's miss says something.
        let key = match found {
            Some(("session", ..)) => Some("natt_undecodable_key_of_session_ip"),
            Some(_) => Some("natt_undecodable_key_of_crypt_ping_ip"),
            None if from_natt_client => Some("natt_undecodable_key_none_nearby"),
            None => None,
        };
        if let Some(k) = key {
            crate::server::holepunch::count(&self.state, k);
        }
        found
    }

    async fn reply_to_obf_ping(
        &self,
        peer: SocketAddr,
        random_part: u32,
        local_ip: Option<std::net::Ipv4Addr>,
    ) -> Result<()> {
        // Build the inner eD2k 0x97 GLOBSERVSTATRES message (same fields as
        // handle_servstat's extended form).
        let users = self.state.client_count() as u32;
        let files = self.state.file_count() as u32;
        let lowid = self.state.lowid_count() as u32;
        // Read limits from live_cfg (hot-reloadable via /api/config).
        let live = self.state.live_cfg.load();
        let max_conn = live.limits.max_clients;
        let soft = live.limits.soft_limit_files;
        let hard = live.limits.hard_limit_files;
        // The same flags as the plain 0x97 and ST_UDPFLAGS. This used to be
        // Lugdunum's 0x17FB, left behind when SERVER_UDP_FLAGS dropped bit
        // 0x1000; eMule takes its flags from whichever 0x97 arrives, and for a
        // client with obfuscation on that is usually this one.
        let mut pingflg: u32 = crate::proto::opcodes::SERVER_UDP_FLAGS;
        if live.network.ipv6_publish_sources {
            pingflg |= crate::server::login::SRV_TCPFLG_IPV6;
        }
        if crate::server::lugdunum_natt::foreign_enabled(&live) {
            pingflg |= crate::proto::opcodes::SRVFLG_HOLEPUNCH_EXT;
        }

        // Use the peer's random_part as the implicit challenge — Lugdunum
        // doesn't carry a separate challenge in the OBF ping wire format.
        let challenge = random_part;

        // ServerKey: IPObfuscate(my_seckey, PEER_ip) — peer-specific, see
        // long comment in handle_servstat. Peer will use this key to encrypt
        // obfuscated UDP back to our :4675; we decrypt by recomputing the
        // same value from sender's IP.
        let our_server_key =
            crate::proto::server_obfuscation::ip_obfuscate_addr(&self.seckey, peer.ip());

        let mut inner = BytesMut::new();
        inner.put_u8(PROTO_EDONKEY);
        inner.put_u8(0x97); // OP_GLOBSERVSTATRES
        inner.put_u32_le(challenge);
        inner.put_u32_le(users);
        inner.put_u32_le(files);
        inner.put_u32_le(max_conn);
        inner.put_u32_le(soft);
        inner.put_u32_le(hard);
        inner.put_u32_le(pingflg);
        inner.put_u32_le(lowid);
        // Trailer: portUDPobf, portTCPobf, ServerKey [, requester_ip for IPv4].
        // portUDPobf = TCP+14 (udpsockobf — a real UDP listener).
        // portTCPobf = tcp_port: obfuscation is auto-detected on our MAIN TCP
        //   listener, so that is where obfuscated clients connect. It must NOT be
        //   TCP+12 — that is our server-to-server obf-PING *UDP* port, which has no
        //   TCP listener. Advertising it here made seeds propagate a phantom
        //   "<ip>:6274" obfuscation-capable server, which clients (aMule) then tried
        //   to reach over obfuscated TCP and timed out. Same fix as OP_GLOBSERVSTATRES.
        let tcp_port = self.cfg.network.tcp_port;
        inner.put_u16_le(tcp_port.wrapping_add(14));
        inner.put_u16_le(tcp_port);
        inner.put_u32_le(our_server_key);
        if let Some(octets) = servstat_requester_ipv4(peer.ip()) {
            inner.extend_from_slice(&octets);
        }

        // Wrap with the TCP+12 obfuscation (key = peer's random_part, obfbyte = 0xa5).
        // Random rng_seed for salt/padding — the only thing that matters for
        // decryption is that we use the same key+obfbyte as the peer expects.
        let rng_seed = {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0xABCD_1234);
            nanos.wrapping_mul(0x9E37_79B9).wrapping_add(random_part)
        };
        let wire = crate::proto::server_obfuscation::encode_with_obfbyte(
            &inner,
            random_part,
            rng_seed,
            0xa5,
        );

        crate::server::udp_pktinfo::send_to_with_local_v4(
            &self.socket,
            &wire,
            peer,
            local_ip,
            Some(&self.state),
        )
        .await?;
        Ok(())
    }

    // ─── GLOBSERVSTATRES (0x97) ──────────────────────────────────────────────

    /// Incoming GLOBSERVSTATRES from a known seed server (pingreply in Lugdunum).
    /// The seed is responding to our GLOBSERVSTATREQ keepalive/probe.
    /// We update our knowledge of the seed's stats (users/files) for the server list.
    async fn handle_pingreply(
        &self,
        payload: &[u8],
        from: SocketAddr,
        obfuscated: bool,
    ) -> Result<()> {
        if payload.len() < 12 {
            return Ok(());
        }
        let users = u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]);
        let files = u32::from_le_bytes([payload[8], payload[9], payload[10], payload[11]]);

        // Receiving 0x97 from this IP proves it is a real eD2k server (mldonkey
        // CLIENTS never reply to 0x96 ping). Mark verified so the periodic
        // cleanup won't evict it.
        if let std::net::IpAddr::V4(v4) = from.ip() {
            self.state
                .verified_servers
                .insert(v4, std::time::Instant::now());
            // Also record the exact ip:TCP-port this proves. We probed tcp_port+4 and
            // the reply comes from that UDP port, so tcp = from.port() - 4 (the UDP =
            // TCP+4 convention). Only ip:port pairs verified this way are handed out,
            // so a phantom port on an otherwise-real server's IP can never be
            // advertised to clients.
            if from.port() > 4 {
                let udpobf = (payload.len() >= 34)
                    .then(|| u16::from_le_bytes([payload[32], payload[33]]));
                let tcp = self.reply_server_port(v4, from.port(), obfuscated, udpobf).await;
                self.state.verified_sockets.insert(
                    std::net::SocketAddrV4::new(v4, tcp),
                    std::time::Instant::now(),
                );
                // Counts (and, in the extended form, limits and ports) for
                // the Peers tab and server.met, for a listed peer.
                self.state
                    .note_peer_stats(std::net::SocketAddrV4::new(v4, tcp), payload, None);
            }
        }

        // Obfuscated GLOBSERVSTATRES carries extra fields beyond the 32-byte
        // plain form (eserver.c pingreply, line ~65265):
        //   ...udpflags(4) lowusers(4) portUDPobf(2) portTCPobf(2) ServerKey(4)
        // ServerKey sits at offset 0x24 (36). It is the key WE must use to
        // encrypt outbound obfuscated UDP to this seed. Store it so gossip
        // can switch from plain to obfuscated for this peer.
        if payload.len() >= 40 {
            let server_key =
                u32::from_le_bytes([payload[36], payload[37], payload[38], payload[39]]);
            if let (std::net::IpAddr::V4(v4), true) = (from.ip(), from.port() > 4) {
                let udpobf = Some(u16::from_le_bytes([payload[32], payload[33]]));
                let tcp = self.reply_server_port(v4, from.port(), obfuscated, udpobf).await;
                let server = std::net::SocketAddrV4::new(v4, tcp);
                let previous = self.state.seed_server_keys.insert(server, server_key);
                if previous != Some(server_key) {
                    info!(
                        seed = %server,
                        server_key = format!("0x{server_key:08x}"),
                        "learned seed ServerKey — gossip will use obfuscated UDP"
                    );
                }
            }
        }

        debug!(from = %from, users, files, "pingreply (GLOBSERVSTATRES from peer server)");
        Ok(())
    }

    /// Which server at `ip` a 0x97 came from, as its TCP port.
    ///
    /// A server answers from one of several UDP ports: its main port (TCP+4)
    /// for a plain probe, its obf-ping port (TCP+12) or its portUDPobf
    /// (TCP+14) for the obfuscated handshake. With one server per address the
    /// distinction hardly mattered, because everything was keyed by IP. With
    /// several servers behind one address it decides whose ServerKey this is.
    ///
    /// A plain reply comes from the main port. For an obfuscated one, the
    /// server we sent an OBF ping to wins (we know its TCP port exactly), then
    /// one already in our server list, then the portUDPobf the reply
    /// advertises; failing all of those, TCP+4 as before.
    async fn reply_server_port(
        &self,
        ip: std::net::Ipv4Addr,
        src_port: u16,
        obfuscated: bool,
        udpobf: Option<u16>,
    ) -> u16 {
        let at = |p: u16| std::net::SocketAddrV4::new(ip, p);
        let list = self.state.server_list.read().await;
        pick_reply_server_port(
            src_port,
            obfuscated,
            udpobf,
            |p| self.state.our_sent_random_parts.contains_key(&at(p)),
            |p| list.contains(&at(p)),
        )
    }

    // ─── SERVER_LIST_RES (0xA1) ─────────────────────────────────────────────

    /// Response from a seed server to our SERVER_LIST_REQ gossip packet.
    /// Merges the received server list into state.server_list.
    ///
    /// **Important**: 0xA1 is overloaded. Lugdunum servers use it to send
    /// `count(1) + (ip(4)+port(2))*count`. mldonkey CLIENTS also send 0xA1
    /// (`QueryServersReplyUdp`) with a DIFFERENT wire layout —
    /// `server_ip(4) + server_port(2) + count(1) + (ip(4)+port(2))*count`.
    /// If we parse a mldonkey-client 0xA1 with our Lugdunum format we read
    /// the sender's own IP byte as `count`, then sender's port bytes as the
    /// first server's partial IP, ending up with garbage entries.
    ///
    /// That bug surfaced in production: clients with IPs like 218.85.30.175
    /// appeared as both clients and "peer servers". Defense:
    ///
    ///   1. If sender's IP is currently connected as a client → drop.
    ///   2. If we never initiated gossip with sender → drop (only seeds and
    ///      peers we've learned ServerKeys from are trusted to send 0xA1).
    /// An 0xA0 registration: `<ip 4><tcp port 2>[<challenge 4>]`. The
    /// registrant is NOT listed on its word: it is sent a 0x96 with a fresh
    /// challenge and listed only when a 0x97 echoing that challenge comes
    /// back from its TCP+4 (see `handle_pingreply`). An mldonkey client
    /// sends 0xA0 with its own address to the servers it knows, and never
    /// answers a 0x96: its UDP handler has no case for one (`donkeyUdp.ml`,
    /// `udp_client_handler`), so it cannot get in. Nor can anyone list
    /// itself with a forged 0x97, which must carry the challenge. Refused
    /// outright: an address that is not the sender's, not public, or ours.
    /// One probe per address per 10 minutes, at most 4096 pending.
    ///
    /// An address that is also a client is probed like any other (0.9.91).
    /// Refusing it kept JEmuleServer out for good: it logs in to its peers
    /// as an eMule client to search them, from the same address. The
    /// challenge, not the absence of a login, is what tells a server.
    async fn note_server_registration(&self, payload: &[u8], from: SocketAddr) {
        let std::net::IpAddr::V4(src) = canon_ip(from.ip()) else { return };
        if payload.len() < 6 {
            return;
        }
        let ip = std::net::Ipv4Addr::new(payload[0], payload[1], payload[2], payload[3]);
        let port = u16::from_le_bytes([payload[4], payload[5]]);
        let cfg = self.state.live_cfg.load();
        let self_ip: Option<std::net::Ipv4Addr> = cfg.server.this_ip.trim().parse().ok();
        if ip != src
            || port == 0
            || port > 65531
            || !crate::state::ServerState::is_publishable_source_ip(std::net::IpAddr::V4(ip))
            || self_ip == Some(ip)
        {
            crate::server::holepunch::count(&self.state, "gossip_registration_refused");
            return;
        }
        let addr = std::net::SocketAddrV4::new(ip, port);
        if self.state.server_list.read().await.contains(&addr) {
            return;
        }
        if let Some(p) = self.state.pending_registrations.get(&ip) {
            if p.2.elapsed() < std::time::Duration::from_secs(600) {
                return;
            }
        }
        if self.state.pending_registrations.len() >= 4096 {
            return;
        }
        let challenge: u32 = 0x55AA_0000 | u32::from(u16::from_le_bytes(
            crate::proto::obfuscation::random_bytes(2)[..2].try_into().unwrap_or([0, 0]),
        ));
        self.state
            .pending_registrations
            .insert(ip, (port, challenge, std::time::Instant::now()));
        let mut pkt = vec![PROTO_EDONKEY, 0x96];
        pkt.extend_from_slice(&challenge.to_le_bytes());
        let dst = SocketAddr::new(std::net::IpAddr::V4(ip), port.wrapping_add(4));
        let _ = self.socket.send_to(&pkt, dst).await;
        crate::server::holepunch::count(&self.state, "gossip_registration_probed");
    }

    /// A 0x97 that answers a registration probe: same address, from its
    /// TCP+4, echoing the challenge. The registrant goes into the list.
    async fn confirm_server_registration(&self, payload: &[u8], from: SocketAddr) {
        let std::net::IpAddr::V4(ip) = canon_ip(from.ip()) else { return };
        let Some(p) = self.state.pending_registrations.get(&ip).map(|e| *e) else { return };
        let (port, challenge, _) = p;
        // A server status at least: challenge, users, files.
        let echoed = payload.len() >= 12
            && u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) == challenge;
        if !echoed || from.port() != port.wrapping_add(4) {
            return;
        }
        self.state.pending_registrations.remove(&ip);
        let addr = std::net::SocketAddrV4::new(ip, port);
        let mut list = self.state.server_list.write().await;
        if list.contains(&addr) || list.len() >= 2048 {
            return;
        }
        list.push(addr);
        drop(list);
        self.state
            .server_list_added_at
            .insert(ip, std::time::Instant::now());
        crate::server::holepunch::count(&self.state, "gossip_registration_added");
        info!(server = %addr, "gossip: server registered itself (0xA0) and answered 0x96");
    }

    async fn handle_server_list_res(&self, payload: &[u8], from: SocketAddr) -> Result<()> {
        let sender_v4 = match from.ip() {
            std::net::IpAddr::V4(v4) => v4,
            _ => return Ok(()),
        };

        // Guard 1: only accept from peer servers we've gossiped with. Seeds
        // populate `our_sent_random_parts` (we sent them an OBF ping) and
        // `seed_server_keys` (we received their obf reply). Either marks
        // them as a real peer in our books.
        //
        // Two O(1) lookups, so it runs first: almost every stray 0xA1 comes
        // from an unknown sender and is dropped here without the client check
        // below, whose fallback walks the whole client table.
        let is_known_peer = self.state.is_gossiped_ip(sender_v4);
        if !is_known_peer {
            debug!(ip = %from.ip(),
                   "rejecting 0xA1 from unknown sender (not a gossiped peer)");
            return Ok(());
        }

        // Guard 2: connected client → certainly not a peer server, even when the
        // same IP also runs a server we gossip with.
        //
        // `recent_client_ips` is keyed by IPv4 and is populated for every client
        // that connects, so an O(1) hit there answers the common case. The walk
        // over `clients` stays as a fallback for the window before an entry
        // lands (or after its TTL expires while the client is still connected),
        // but it now runs only for known peers whose cheap check missed.
        // ... unless it has proven to be a server (answered our 0x96), which
        // an mldonkey client never does: JEmuleServer logs in to its peers
        // as a client too.
        let sender_is_client = !self.state.is_proven_server_ip(sender_v4)
            && (self.state.recent_client_ips.contains_key(&sender_v4)
                || self.state.clients.iter().any(|e| match e.ip {
                    std::net::IpAddr::V4(v4) => v4 == sender_v4,
                    _ => false,
                }));
        if sender_is_client {
            debug!(ip = %from.ip(),
                   "rejecting 0xA1 from connected client (mldonkey-style packet)");
            return Ok(());
        }

        if payload.is_empty() {
            return Ok(());
        }
        let count = payload[0] as usize;
        if payload.len() < 1 + count * 6 {
            debug!(ip = %from.ip(), "server_list_res: truncated");
            return Ok(());
        }

        let mut new_servers: Vec<std::net::SocketAddrV4> = Vec::new();
        let mut pos = 1;
        // Snapshot of currently-connected client IPs — we filter these out of
        // gossiped server lists. mldonkey clients sometimes advertise their
        // own IP to seeds, which then propagate them back to us as "servers".
        // Without this filter, a single mldonkey client appears in both our
        // Clients tab and Peer servers tab (the bug reported in v0.9.17).
        //
        // We block both CURRENTLY connected clients AND IPs seen as clients
        // within the last 30 minutes (recent_client_ips). The latter is
        // important because mldonkey clients often disconnect quickly but
        // re-appear in 0xA1 from seeds for many minutes afterwards.
        // NOTE: pruning `recent_client_ips` used to happen right here, on every
        // 0xA1. That is an O(map) pass on a packet an untrusted peer can send at
        // will — with tens of thousands of entries it was real work per packet
        // for a map that only needs sweeping every few minutes. The TTL retain
        // now lives in the periodic cleanup in main.rs.

        let client_ips: std::collections::HashSet<std::net::Ipv4Addr> = {
            let mut set = std::collections::HashSet::new();
            for e in self.state.clients.iter() {
                if let std::net::IpAddr::V4(v4) = e.ip {
                    set.insert(v4);
                }
            }
            for e in self.state.recent_client_ips.iter() {
                set.insert(*e.key());
            }
            set
        };
        for _ in 0..count {
            let ip = std::net::Ipv4Addr::new(
                payload[pos],
                payload[pos + 1],
                payload[pos + 2],
                payload[pos + 3],
            );
            let port = u16::from_le_bytes([payload[pos + 4], payload[pos + 5]]);
            pos += 6;
            // Reject obvious garbage: unspecified, loopback, private RFC1918,
            // and multicast IPs cannot be public eD2k servers.
            if port == 0
                || ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_private()
                || ip.is_multicast()
                || ip.is_broadcast()
            {
                continue;
            }
            // Reject IPs of our currently-connected clients (mldonkey leak),
            // unless the address has answered our 0x96 itself.
            if client_ips.contains(&ip) && !self.state.is_proven_server_ip(ip) {
                continue;
            }
            new_servers.push(std::net::SocketAddrV4::new(ip, port));
        }

        info!(
            from = %from,
            count = new_servers.len(),
            "gossip: received server list"
        );

        let mut list = self.state.server_list.write().await;
        // Purge any existing entries whose IPs are in client_ips (catches
        // mldonkey IPs that leaked into server_list before the TTL filter
        // was added in v0.9.29).
        let before_purge = list.len();
        list.retain(|s| !client_ips.contains(s.ip()));
        let purged = before_purge - list.len();
        if purged > 0 {
            info!(purged, "server_list: removed stale client IPs");
        }
        let before = list.len();
        // Defensive cap. server_list is gossip-driven and unbounded growth
        // would slowly leak memory; 2048 is way more than the real eD2k
        // network has and is plenty for our purposes.
        const SERVER_LIST_CAP: usize = 2048;
        for s in new_servers {
            if list.len() >= SERVER_LIST_CAP {
                break;
            }
            if !list.contains(&s) {
                list.push(s);
                self.state
                    .server_list_added_at
                    .insert(*s.ip(), std::time::Instant::now());
            }
        }
        if list.len() > before {
            info!(
                total = list.len(),
                added = list.len() - before,
                "gossip: server list updated"
            );
        }

        Ok(())
    }

    // ─── SERVER_DESC_REQ (0xA2) ─────────────────────────────────────────────

    /// Server description request (UDP OP_SERVER_DESC_REQ = 0xA2).
    ///
    /// There are THREE distinct packet formats, differentiated by what the
    /// client sends in the 4-byte challenge field of the request:
    ///
    /// A) eMule ≥ 16.45 (new format):
    ///    Request:  E3 A2 [XX XX F0 FF]  — challenge low 2 bytes always 0xF0FF
    ///    Response: E3 A3 [same challenge 4B] [tag_count 4B] [tags...]
    ///    eMule checks PeekUInt16(response) == 0xF0FF to detect this path.
    ///
    /// B) Lugdunum server-to-server format:
    ///    Request:  E3 A2 [7F 7E 7D 7C] [random 4B]  — fixed 0x7c7d7e7f
    ///    Response: E3 A3 [7F 7E 7D 7C] [tag_count 4B] [tags...]
    ///    Same taglist path, but Lugdunum validates challenge == 0x7c7d7e7f.
    ///
    /// C) Legacy eMule / no challenge:
    ///    Request:  E3 A2  (empty or 0 bytes payload)
    ///    Response: E3 A3 [name_len 2B][name...][desc_len 2B][desc...]
    ///
    /// eMule uses stored DescReqChallenge to validate: if PeekUInt16 == 0xF0FF
    /// AND PeekUInt32 == stored challenge → parse tags for name/desc/version.
    /// Otherwise → old format ReadString(name) + ReadString(desc).
    async fn handle_server_desc(
        &self,
        payload: &[u8],
        peer: SocketAddr,
        obf: Option<(u32, u8)>,
        local_ip: Option<std::net::Ipv4Addr>,
    ) -> Result<()> {
        // Read server name/desc/version from live_cfg (hot-reloadable).
        let live = self.state.live_cfg.load();
        let version_str = format!(
            "{}.{}",
            live.server.version_major, live.server.version_minor
        );
        let name = live.server.name.clone();
        let desc = live.server.desc.clone();

        // Helper: old-format string tag (type=0x02, name_len_u16=1, name_byte, str_len_u16, str)
        fn write_old_str_tag(out: &mut BytesMut, name_byte: u8, value: &str) {
            out.put_u8(0x02);
            out.put_u16_le(1);
            out.put_u8(name_byte);
            out.put_u16_le(value.len() as u16);
            out.put_slice(value.as_bytes());
        }
        fn write_old_hash_tag(out: &mut BytesMut, name_byte: u8, value: &[u8; 16]) {
            out.put_u8(0x01);
            out.put_u16_le(1);
            out.put_u8(name_byte);
            out.put_slice(value);
        }
        fn write_old_u8_tag(out: &mut BytesMut, name_byte: u8, value: u8) {
            out.put_u8(0x09);
            out.put_u16_le(1);
            out.put_u8(name_byte);
            out.put_u8(value);
        }

        let challenge = if payload.len() >= 4 {
            u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]])
        } else {
            0
        };

        // Strategy: send TWO responses to maximize compatibility.
        //
        // RESPONSE 1: OLD FORMAT — always sent.
        //   E3 A3 [name_len 2B][name][desc_len 2B][desc]
        //   eMule and pre-16.45 clients parse this unconditionally when
        //   the first 2 bytes are NOT 0xF0FF. Since name_len is normally
        //   small (e.g. 0x000B for "Test_server"), it's NOT 0xF0FF, so
        //   this packet always hits eMule's old-format parser. Even if
        //   eMule's DescReqChallenge state is 0 (e.g. cached server entry,
        //   never sent 0xA2), this populates name + description.
        //
        // RESPONSE 2: NEW FORMAT — sent ONLY when we have a challenge that
        //   matches the new format (low 2 bytes == 0xF0FF) OR Lugdunum's
        //   fixed 0x7c7d7e7f. eMule's challenge-validation gate accepts
        //   our taglist (containing name, desc, AND version). If state
        //   matches, eMule overwrites name/desc from RESPONSE 1 with the
        //   tag values (same content) and ADDITIONALLY parses version.

        // Decide the response format FIRST, then send exactly ONE packet.
        //
        // Sending both an OLD-format and a NEW-format OP_SERVER_DESC_RES (as we did
        // before) races on the wire: UDP has no ordering, so on aMule the two packets
        // can arrive either way round. aMule parses the NEW format by tag NAME (safe),
        // but its OLD-format parser reads the two strings as [description][name] —
        // the OPPOSITE of our [name][description] — so whenever the OLD packet wins the
        // race it swaps the server's name and description (and it shows up inconsistently
        // because it's a race). Lugdunum only ever sends the NEW format, which is why
        // aMule is fine with it. Fix: send NEW *or* OLD, never both.
        //
        // aMule and modern eMule both send the request with the low 16 bits of the
        // challenge set to 0xF0FF (INV_SERV_DESC_LEN), so they take the NEW path and
        // get an order-independent taglist. Only legacy clients that don't send that
        // marker fall back to the OLD format.
        let low2 = u16::from_le_bytes([
            payload.first().copied().unwrap_or(0),
            payload.get(1).copied().unwrap_or(0),
        ]);
        let is_new_format_request =
            payload.len() >= 4 && (low2 == 0xF0FF || challenge == 0x7c7d7e7f);

        if is_new_format_request {
            // ─── NEW FORMAT ONLY (taglist with version; parsed by tag name) ──────
            // When cross-server IPv6 NAT callback is ready (issue #70), also
            // advertise ST_IPV6 (0xAE) and ST_NATT_IPV6 (0xA7) with bits
            // 0x01 | 0x02 | 0x04 so unlogged-in requesters can discover it.
            let foreign_v6_ip = (crate::server::lugdunum_natt::foreign_enabled(&live)
                && live.network.ipv6_enabled
                && self
                    .state
                    .ipv6_udp_obf_bound
                    .load(std::sync::atomic::Ordering::Acquire))
            .then(|| {
                live.network
                    .this_ip6
                    .parse::<std::net::Ipv6Addr>()
                    .ok()
                    .filter(|a| crate::server::login::is_publishable_ipv6(*a))
            })
            .flatten();
            let mut new_pkt = BytesMut::new();
            new_pkt.put_u8(PROTO_EDONKEY);
            new_pkt.put_u8(OP_SERVER_DESC_RES);
            new_pkt.put_u32_le(challenge); // echo the exact challenge
            new_pkt.put_u32_le(if foreign_v6_ip.is_some() { 5u32 } else { 3u32 }); // tag_count
            write_old_str_tag(&mut new_pkt, ST_SERVERNAME, &name);
            write_old_str_tag(&mut new_pkt, ST_DESCRIPTION, &desc);
            write_old_str_tag(&mut new_pkt, ST_VERSION, &version_str);
            if let Some(ip6) = foreign_v6_ip {
                write_old_hash_tag(&mut new_pkt, crate::server::login::ST_IPV6, &ip6.octets());
                write_old_u8_tag(
                    &mut new_pkt,
                    crate::server::login::ST_NATT_IPV6,
                    crate::server::login::NATT_IPV6_KEEPALIVE
                        | crate::server::login::NATT_IPV6_OBFUSCATED
                        | crate::server::login::NATT_IPV6_FOREIGN,
                );
            }
            self.reply(&new_pkt, peer, obf, local_ip).await?;
        } else {
            // ─── OLD FORMAT ONLY (legacy clients: <name_len><name><desc_len><desc>)
            let mut old_pkt = BytesMut::new();
            old_pkt.put_u8(PROTO_EDONKEY);
            old_pkt.put_u8(OP_SERVER_DESC_RES);
            old_pkt.put_u16_le(name.len() as u16);
            old_pkt.put_slice(name.as_bytes());
            old_pkt.put_u16_le(desc.len() as u16);
            old_pkt.put_slice(desc.as_bytes());
            self.reply(&old_pkt, peer, obf, local_ip).await?;
        }

        // Debug level: every client asks for the description, so at info this
        // was a log line (and a getsockname() call) per request. tracing only
        // evaluates the fields when the level is enabled.
        debug!(
            ip = %peer.ip(),
            challenge = format!("0x{challenge:08x}"),
            new_format_sent = is_new_format_request,
            obfuscated = obf.is_some(),
            src_port = self.socket.local_addr().map(|a| a.port()).unwrap_or(0),
            "server_desc_req answered"
        );
        Ok(())
    }

    /// A peer server's OP_SERVER_DESC_RES, the answer to the 0xA2 the peer
    /// probe sends to listed servers. Recorded for the admin Peers tab only.
    ///
    /// Accepted only for a peer we asked: the entry must already exist (the
    /// probe creates it), so an unsolicited datagram can neither add entries
    /// nor grow memory. A new-format reply must echo our challenge.
    fn handle_server_desc_res(&self, payload: &[u8], peer: SocketAddr) -> Result<()> {
        let SocketAddr::V4(from) = peer else { return Ok(()) };
        // We ask on the peer's UDP port, TCP+4, and the reply comes from it.
        let Some(tcp) = from.port().checked_sub(4) else { return Ok(()) };
        let key = std::net::SocketAddrV4::new(*from.ip(), tcp);
        let Some(mut info) = self.state.peer_info.get_mut(&key) else {
            debug!(ip = %peer.ip(), "unsolicited server description — ignored");
            return Ok(());
        };
        let Some(desc) = parse_server_desc_res(payload, info.desc_challenge) else {
            debug!(ip = %peer.ip(), "server description: unparseable or wrong challenge");
            return Ok(());
        };
        info.name = desc.name.as_deref().and_then(crate::state::PeerInfo::clean_text);
        info.desc = desc.desc.as_deref().and_then(crate::state::PeerInfo::clean_text);
        info.version = desc.version.as_deref().and_then(crate::state::PeerInfo::clean_text);
        info.desc_at = Some(std::time::Instant::now());
        Ok(())
    }

    // ─── GLOBSEARCHREQ (0x98) ───────────────────────────────────────────────

    /// UDP global search — one result per datagram (SPEC.md §2.3.4).
    ///
    /// The search runs off the runtime, in the same bounded lane as TCP
    /// search (issue #25). The receive loop never waits for it: a free job is
    /// taken at once, or the query takes a place in the small UDP queue and
    /// waits (at most `udp_search_wait_ms`) from a task, or — both full — it
    /// is dropped, which for UDP is what a lost datagram looks like anyway.
    /// The answer is sent from that task once the job is done.
    async fn handle_search(
        &self,
        payload: &[u8],
        peer: SocketAddr,
        obf: Option<(u32, u8)>,
        local_ip: Option<std::net::Ipv4Addr>,
        caps: SearchReplyCaps,
    ) -> Result<()> {
        let tree = match parse_search(payload) {
            Ok(t) => t,
            Err(e) => {
                if crate::proto::search::is_over_budget(&e) {
                    // Refused before admission (issue #54).
                    *self
                        .state
                        .block_stats
                        .entry("search_tree_over_budget".to_string())
                        .or_insert(0) += 1;
                }
                debug!(ip = %peer.ip(), error = %e, "UDP search parse failed");
                return Ok(());
            }
        };
        let Some(ticket) = self.state.admission.udp_search_admit() else {
            debug!(ip = %peer.ip(), "UDP search dropped — search lane and its queue full");
            return Ok(());
        };
        let state = Arc::clone(&self.state);
        let socket = Arc::clone(&self.socket);
        tokio::spawn(async move {
            let Some(permit) = state.admission.udp_search_wait(ticket).await else {
                return;
            };
            let st = Arc::clone(&state);
            let Some(ranked) =
                crate::admission::run_search(permit, move || udp_search_ranked(&st, tree, caps))
                    .await
            else {
                return;
            };
            let mut sent = 0;
            for entry in ranked {
                let out = udp_search_datagram(&state, &entry, caps.new_tags);
                if send_reply_from(&socket, &out, peer, obf, local_ip, Some(&state))
                    .await
                    .is_err()
                {
                    break;
                }
                sent += 1;
            }
            state.note_activity_results(peer.ip(), sent);
            debug!(ip = %peer.ip(), results = sent, "glob_search");
        });
        Ok(())
    }
}

/// The ranked UDP search result for `tree`. CPU-heavy: runs in the search
/// lane, never on the runtime.
fn udp_search_ranked(
    state: &ServerState,
    tree: crate::proto::search::SearchNode,
    caps: SearchReplyCaps,
) -> Vec<crate::state::file_id::FileRecord> {
    // `ed2k::HASH` and the like: one file by hash, as over TCP.
    if let Some(found) = crate::server::search::search_by_hash_with_caps(state, &tree, caps) {
        return found;
    }
    // Same unknown-word rewrite as the TCP path, applied before anything
    // else reads the tree. If only one channel dropped unknown words, the
    // same query would return results over TCP and nothing over UDP.
    let tree = if state.live_cfg.load().limits.search_drop_unknown_words {
        let (t, dropped) = crate::proto::search::drop_unknown_words(&tree, &|tok: &str| {
            state.keyword_index.contains_token(tok)
        });
        if !dropped.is_empty() {
            state.note_search_words_dropped();
        }
        t
    } else {
        tree
    };

    // Same splitting as the TCP path — see server/search.rs. The two must
    // tokenize identically, or a query answered by one channel and not the
    // other becomes a protocol-dependent result set.
    let tokens: Vec<String> = collect_terms(&tree)
        .iter()
        .flat_map(|t| crate::state::keyword_index::tokenize_search_term(t))
        // Wildcards are not keywords. The TCP path already dropped them;
        // here they used to fall through as a literal "*" key, which
        // matches nothing and turned a wildcard search into an empty
        // result instead of the intended broad one.
        .filter(|t| t != "*" && t != "**")
        .collect();

    if tokens.is_empty() {
        return Vec::new();
    }

    // Grouped exactly as the TCP path does. The two must not disagree, or a
    // query answered by one channel and not the other becomes a
    // protocol-dependent result set.
    // ⚠ A GROUP OF ONE EXPANDS INTO SEVERAL GROUPS, NOT INTO ONE BIGGER GROUP.
    //   Many clients send the whole query as a single Term node — "ubuntu linux
    //   bible" — and `tokenize_search_term` splits it into three tokens that
    //   must ALL match. Letting those three sit in one group turns them into
    //   alternatives, which is the opposite of what #10 established, and the
    //   candidate set becomes the UNION of three common words over the whole
    //   index instead of their intersection.
    //
    //   Results stayed correct, because `evaluate` still applies the real
    //   condition, and that is what made it invisible: the only symptom was the
    //   server going from 3% CPU to 92% on a 1.6M-file index.
    //
    //   A genuine OR group (more than one element) is different: its branches
    //   are alternatives by construction, so its tokens are unioned as before.
    // Shared with the TCP path — see `candidate_groups`.
    let groups: Vec<Vec<String>> = crate::proto::search::candidate_groups(&tree);
    // Capped like the TCP path: only the first rank_scan candidates are
    // examined, plus one to tell that the cap was hit.
    let scan_budget = (state.live_cfg.load().limits.search_rank_scan as usize)
        .max(UDP_MAX_SEARCH_RESULTS);
    let candidate_ids = crate::server::search::candidates(
        state,
        &groups,
        scan_budget.saturating_mul(2).saturating_add(1),
    );

    // Ranked by source count, exactly as the TCP path does.
    //
    // UDP returns far fewer results (UDP_MAX_SEARCH_RESULTS), which makes
    // the ordering matter MORE, not less: taking the first ten candidates
    // in FileId order means the ten oldest matching files, every time. The
    // two channels must also agree — a result set that depends on which
    // protocol asked is worse than either ordering on its own.
    {
        let live = state.live_cfg.load();
        let rank_scan = (live.limits.search_rank_scan as usize).max(UDP_MAX_SEARCH_RESULTS);
        let mut heap: std::collections::BinaryHeap<crate::server::search::UdpRanked> =
            std::collections::BinaryHeap::with_capacity(UDP_MAX_SEARCH_RESULTS + 1);
        let mut examined = 0usize;
        // Terms folded once for the whole search, not once per candidate.
        let prepared = crate::server::search::prepared_tree(state, &tree);
        let want_complete = uses_complete_sources(&prepared);
        let want_media = crate::proto::search::uses_media(&prepared);
        // Same tie-break seed as the TCP path for the same query.
        let seed = crate::server::search::query_seed(&groups);
        for fid in candidate_ids {
            if examined >= rank_scan {
                state.note_search_rank_capped();
                break;
            }
            examined += 1;
            // Tested in place under the shard read lock, as the TCP path does;
            // only a record that enters the heap is cloned.
            let push = state.file_slab.with_record_media(fid, want_media, |entry, media| {
                // Skip orphans (no live source). See src/server/search.rs for
                // the full rationale — orphans are useless to return.
                if entry.sources.is_empty() {
                    return None;
                }
                // Issue #78: exclude >4 GiB files before top-10 ranking when
                // the request did not negotiate large-file UDP support.
                if !caps.large_files && entry.size > u32::MAX as u64 {
                    return None;
                }
                // Folded, exactly as the TCP path does. The two must agree or a
                // query answered by one channel and not the other becomes a
                // protocol-dependent result set.
                let name_lower = crate::state::keyword_index::fold_for_match(entry.name());
                let facts = crate::server::search::file_facts(
                    entry,
                    want_complete,
                    want_media.then(|| media.unwrap_or_default()),
                );
                if !evaluate_prepared(&prepared, &name_lower, &facts) {
                    return None;
                }
                let sources = entry.sources.len() as u32;
                // Cheap rejection before the filter and the clone, as on TCP.
                if heap.len() >= UDP_MAX_SEARCH_RESULTS {
                    if let Some(worst) = heap.peek() {
                        if crate::server::search::rank_key(
                            sources,
                            crate::server::search::tie_key(seed, &entry.hash),
                            fid,
                        ) <= crate::server::search::rank_key(worst.sources, worst.tie, worst.id)
                        {
                            return None;
                        }
                    }
                }
                // Full filter, not just the hash lists — see
                // ContentFilter::is_withheld. The UDP and TCP search paths must
                // withhold the same records, or a file merely moves from one to
                // the other. Last, because it is the costliest test and pure.
                if state.filter.is_withheld(&entry.hash, entry.name()) {
                    return None;
                }
                Some(crate::server::search::UdpRanked {
                    sources,
                    tie: crate::server::search::tie_key(seed, &entry.hash),
                    id: fid,
                    rec: entry.clone(),
                })
            });
            if let Some(Some(r)) = push {
                heap.push(r);
                if heap.len() > UDP_MAX_SEARCH_RESULTS {
                    heap.pop();
                }
            }
        }
        // Ord is inverted (see `Ranked` in server/search.rs), so ascending
        // is already best first.
        heap.into_sorted_vec().into_iter().map(|r| r.rec).collect()
    }
}

/// One OP_GLOB_SEARCHRES datagram for one file.
fn udp_search_datagram(
    state: &ServerState,
    entry: &crate::state::file_id::FileRecord,
    new_tags: bool,
) -> BytesMut {
    let hash = entry.hash;
    // One file per UDP datagram
    let mut out = BytesMut::new();
    out.put_u8(PROTO_EDONKEY);
    out.put_u8(OP_GLOB_SEARCHRES);
    out.put_slice(&hash);

    // The source the result names: chosen and encoded exactly as the TCP
    // result and GETSOURCES do (issue #27).
    let (id, port) = state.search_result_source(&entry.sources);
    out.put_u32_le(id);
    out.put_u16_le(port);

    let size_lo = entry.size as u32;
    let size_hi = (entry.size >> 32) as u32;
    let mut tags = vec![
        Tag::byte(FT_FILENAME, TagValue::String(entry.name().to_string())),
        Tag::byte(FT_FILESIZE, TagValue::uint(size_lo)),
    ];
    if size_hi > 0 {
        tags.push(Tag::byte(FT_FILESIZE_HI, TagValue::uint(size_hi)));
    }
    tags.push(Tag::byte(
        FT_SOURCES,
        TagValue::uint(entry.sources.len() as u32),
    ));
    // FT_COMPLETE_SOURCES (0x30) MUST be sent or eMule's "Complete"
    // column stays at "0% (0)" forever — the UDP search response path
    // was missing this tag before v0.9.40. It counts only sources offered
    // as complete (issue #28; see FileRecord::complete_source_count).
    tags.push(Tag::byte(
        FT_COMPLETE_SOURCES,
        TagValue::uint(entry.complete_source_count()),
    ));
    // FT_FILETYPE as an integer — see the note in server/search.rs. The
    // UDP and TCP result paths must carry the same tags, or a client
    // gets different metadata depending on which one answered it.
    let ftype = crate::proto::search::ed2k_file_type_id(&entry.name().to_lowercase());
    if ftype != crate::proto::search::ed2k_file_type::ANY {
        tags.push(Tag::byte(FT_FILETYPE, TagValue::uint(ftype)));
    }
    crate::server::search::push_media_tags(state, &hash, &mut tags);
    write_tag_list_with_format(&mut out, &tags, new_tags);
    out
}

// ─── Additional opcode constants used only by UDP ──────────────────────────

const OP_GLOB_GETSOURCES: u8 = 0x9A;
const OP_GLOB_GETSOURCES2: u8 = 0x94;
const OP_GLOB_SERVSTATREQ: u8 = 0x96;
const OP_SERVER_DESC_REQ: u8 = 0xA2;
const OP_GLOB_SEARCHREQ: u8 = 0x98;
const OP_GLOB_SEARCHREQ3: u8 = 0x90;
/// Middle rung of the three-way UDP search ladder (stock eMule, aMule, eMuleQt).
///
/// Payload is a bare expression tree with no option tag set, identical to
/// `OP_GLOB_SEARCHREQ` (0x98). Modern clients send `OP_GLOB_SEARCHREQ3` (0x90)
/// with tag `0x0E` bit 0 set whenever the server advertises both
/// `EXT_GETFILES` and `LARGEFILES`, and fall back to `0x92`/`0x98` only when
/// `LARGEFILES` is absent. Both `0x98` and `0x92` therefore use classic tags
/// and skip >4 GiB results, while `NODE_NUMERIC64` expressions still parse
/// cleanly (issue #78).
const OP_GLOB_SEARCHREQ2: u8 = 0x92;
// NAT-traversal: client→server UDP keepalive carrying the sender's userhash.
// Lets us record the client's external (post-NAT) UDP port for hole punching.
const OP_SERVER_NATT_KEEPALIVE: u8 = 0x9F;

/// An IPv4-mapped IPv6 address as the IPv4 one, so a dual-stack socket's view
/// of a client compares equal to the TCP session's.
/// The decode-cache key of a sender (address and port).
fn sender_sock_of(peer: SocketAddr) -> std::net::SocketAddrV4 {
    match canon_ip(peer.ip()) {
        std::net::IpAddr::V4(v4) => std::net::SocketAddrV4::new(v4, peer.port()),
        _ => std::net::SocketAddrV4::new(std::net::Ipv4Addr::UNSPECIFIED, peer.port()),
    }
}

/// Optional 4-byte IPv4 trailer appended at payload offset 40..44 of
/// extended/crypt-ping `OP_GLOBSERVSTATRES` (0x97) replies (issue #85).
///
/// Matches Lugdunum 17.14/17.15, eNode-go, and eMuleQt: echoes the
/// requester's observed IPv4 address (network byte order) for IPv4 peers
/// (including IPv4-mapped IPv6), and omits the trailer (40-byte payload)
/// for pure IPv6 peers. aMule stops reading at byte 40 for both IPv4/IPv6.
fn servstat_requester_ipv4(peer_ip: std::net::IpAddr) -> Option<[u8; 4]> {
    match canon_ip(peer_ip) {
        std::net::IpAddr::V4(v4) => Some(v4.octets()),
        std::net::IpAddr::V6(_) => None,
    }
}

fn canon_ip(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, std::net::IpAddr::V4),
        v4 => v4,
    }
}

const OP_GLOB_FOUNDSOURCES: u8 = 0x9B;
const OP_GLOB_SERVSTATRES: u8 = 0x97;
const OP_SERVER_DESC_RES: u8 = 0xA3;

/// Name, description and version from an OP_SERVER_DESC_RES payload (after
/// the opcode).
#[derive(Debug, Default, PartialEq)]
pub struct ServerDesc {
    pub name: Option<String>,
    pub desc: Option<String>,
    pub version: Option<String>,
}

/// Parse an OP_SERVER_DESC_RES as eMule does.
///
/// New format, the answer to a challenge whose low 16 bits are 0xF0FF:
/// `[challenge u32][tag count u32][tags]`, with ST_SERVERNAME,
/// ST_DESCRIPTION and ST_VERSION (a "major.minor" string, or a u32 with the
/// major in the high 16 bits). It must echo `challenge`.
///
/// Old format: `[u16 len][name][u16 len][description]`. A real name cannot
/// start with the length 0xF0FF, which is how the two are told apart. Text is
/// decoded lossily: servers send whatever code page they were set up with.
pub fn parse_server_desc_res(payload: &[u8], challenge: u32) -> Option<ServerDesc> {
    if payload.len() >= 2 && payload[0..2] == [0xFF, 0xF0] {
        if payload.len() < 8 {
            return None;
        }
        let echoed = u32::from_le_bytes(payload[0..4].try_into().ok()?);
        if echoed != challenge {
            return None;
        }
        let count = u32::from_le_bytes(payload[4..8].try_into().ok()?);
        let mut rest = &payload[8..];
        let mut out = ServerDesc::default();
        for tag in crate::proto::tags::read_tag_list(&mut rest, count) {
            match tag.name.as_byte() {
                Some(ST_SERVERNAME) => out.name = tag.str_value().map(str::to_string),
                Some(ST_DESCRIPTION) => out.desc = tag.str_value().map(str::to_string),
                Some(ST_VERSION) => {
                    out.version = tag.str_value().map(str::to_string).or_else(|| {
                        tag.as_u32().map(|v| format!("{}.{}", v >> 16, v & 0xFFFF))
                    })
                }
                _ => {}
            }
        }
        return Some(out);
    }
    fn read_str(buf: &mut &[u8]) -> Option<String> {
        if buf.len() < 2 {
            return None;
        }
        let n = u16::from_le_bytes([buf[0], buf[1]]) as usize;
        let bytes = buf.get(2..2 + n)?;
        *buf = &buf[2 + n..];
        Some(String::from_utf8_lossy(bytes).into_owned())
    }
    let mut buf = payload;
    let name = read_str(&mut buf)?;
    let desc = read_str(&mut buf);
    Some(ServerDesc {
        name: Some(name),
        desc,
        version: None,
    })
}
const OP_GLOB_SEARCHRES: u8 = 0x99;

/// Is this datagram on TCP+12 a crypt ping? eMule's is a nonzero 4-byte
/// challenge plus 0..=15 bytes of padding (`4 + rand() % 16`), a Lugdunum
/// peer's OBF ping the same shape. eMule never sends a zero challenge.
fn is_crypt_ping(data: &[u8]) -> bool {
    (4..=19).contains(&data.len()) && data[..4] != [0, 0, 0, 0]
}

/// Decode an obfuscated client-to-server datagram from an IPv6 sender (issue
/// #69). Derives one `ServerKey` from `seckey` and the sender's `/64` prefix
/// and tries `Formula::Obf6B` (`0x6B`) once.
fn try_decode_v6_obf(
    seckey: &[u8; 16],
    data: &[u8],
    v6: std::net::Ipv6Addr,
) -> Option<(Vec<u8>, u32)> {
    let key = crate::proto::server_obfuscation::ip_obfuscate_addr(
        seckey,
        std::net::IpAddr::V6(v6),
    );
    let inner = crate::proto::server_obfuscation::decode_with_obfbyte(data, key, 0x6b)?;
    (inner.len() >= 2 && inner[0] == PROTO_EDONKEY).then_some((inner, key))
}

/// Send a UDP reply, obfuscated the way the request was. A free function so
/// tasks spawned off the receive loop can answer too.
pub(crate) async fn send_reply(
    socket: &UdpSocket,
    bytes: &[u8],
    peer: SocketAddr,
    obf: Option<(u32, u8)>,
) -> std::io::Result<usize> {
    send_reply_from(socket, bytes, peer, obf, None, None).await
}

/// Like `send_reply`, pinning the outgoing IPv4 source address to `local_ip`
/// when provided (issue #94).
pub(crate) async fn send_reply_from(
    socket: &UdpSocket,
    bytes: &[u8],
    peer: SocketAddr,
    obf: Option<(u32, u8)>,
    local_ip: Option<std::net::Ipv4Addr>,
    state: Option<&ServerState>,
) -> std::io::Result<usize> {
    match obf {
        None => {
            crate::server::udp_pktinfo::send_to_with_local_v4(socket, bytes, peer, local_ip, state)
                .await
        }
        Some((key, formula)) => {
            use crate::proto::server_obfuscation::{encode, encode_with_obfbyte};
            let rng_seed = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0x1234_ABCD)
                .wrapping_mul(0x9E37_79B9);
            // The obf byte encodes the DIRECTION, so a reply must flip it —
            // re-using the byte that decoded the request produces a packet the
            // peer cannot decrypt at all.
            //
            // From eMule's EncryptedDatagramSocket.cpp:
            //   MAGICVALUE_UDP_CLIENTSERVER = 0x6B  (client -> server)
            //   MAGICVALUE_UDP_SERVERCLIENT = 0xA5  (server -> client)
            // EncryptSendServer() keys with 0x6B; DecryptReceivedServer() keys
            // with 0xA5. The base key is the same in both directions (the
            // server's UDP key), only this byte differs.
            //
            // So: a request that decoded with 0x6B came from a client, and our
            // answer to it must use 0xA5. A packet that decoded with 0xA5 came
            // from a peer acting as the server, so our answer goes out as
            // 0x6B. Formula 0 is the server-to-server gossip scheme, which has
            // no direction byte and is symmetric.
            //
            // Getting this wrong is worse than not encrypting: eMule passes an
            // unencrypted reply straight through (it only logs "Expected
            // encrypted packet, but received unencrypted"), but a reply
            // encrypted with the wrong direction byte fails the magic check,
            // stays ciphertext, and is dropped for not starting with 0xE3.
            let wire = match formula {
                0 => encode(bytes, key, rng_seed),
                1 => encode_with_obfbyte(bytes, key, rng_seed, 0x6b),
                _ => encode_with_obfbyte(bytes, key, rng_seed, 0xa5),
            };
            crate::server::udp_pktinfo::send_to_with_local_v4(socket, &wire, peer, local_ip, state)
                .await
        }
    }
}

#[cfg(test)]
mod server_desc_res_tests {
    use super::*;

    fn str_tag(id: u8, v: &str) -> Vec<u8> {
        let mut t = vec![0x02, 0x01, 0x00, id];
        t.extend_from_slice(&(v.len() as u16).to_le_bytes());
        t.extend_from_slice(v.as_bytes());
        t
    }

    #[test]
    fn new_format_reads_tags_and_checks_the_challenge() {
        let ch: u32 = 0xABCD_F0FF;
        let mut p = ch.to_le_bytes().to_vec();
        p.extend_from_slice(&3u32.to_le_bytes());
        p.extend(str_tag(ST_SERVERNAME, "eMule Security"));
        p.extend(str_tag(ST_DESCRIPTION, "no fakes"));
        p.extend(str_tag(ST_VERSION, "17.15"));
        let d = parse_server_desc_res(&p, ch).unwrap();
        assert_eq!(d.name.as_deref(), Some("eMule Security"));
        assert_eq!(d.desc.as_deref(), Some("no fakes"));
        assert_eq!(d.version.as_deref(), Some("17.15"));
        assert_eq!(parse_server_desc_res(&p, 0x1111_F0FF), None, "wrong challenge");
    }

    #[test]
    fn numeric_version_is_major_dot_minor() {
        let ch: u32 = 0x0001_F0FF;
        let mut p = ch.to_le_bytes().to_vec();
        p.extend_from_slice(&1u32.to_le_bytes());
        p.extend_from_slice(&[0x03, 0x01, 0x00, ST_VERSION]);
        p.extend_from_slice(&((17u32 << 16) | 15).to_le_bytes());
        assert_eq!(parse_server_desc_res(&p, ch).unwrap().version.as_deref(), Some("17.15"));
    }

    #[test]
    fn old_format_is_name_then_description() {
        let mut p = vec![4, 0];
        p.extend_from_slice(b"Name");
        p.extend_from_slice(&[3, 0]);
        p.extend_from_slice(b"Dsc");
        let d = parse_server_desc_res(&p, 0xDEAD_F0FF).unwrap();
        assert_eq!((d.name.as_deref(), d.desc.as_deref()), (Some("Name"), Some("Dsc")));
        // A length running past the datagram is rejected, not over-read.
        assert_eq!(parse_server_desc_res(&[200, 0, b'x'], 0), None);
        assert_eq!(parse_server_desc_res(&[], 0), None);
    }

    #[test]
    fn stored_text_is_bounded_and_clean() {
        use crate::state::PeerInfo;
        assert_eq!(PeerInfo::clean_text(" a\u{0}b\n "), Some("ab".into()));
        assert_eq!(PeerInfo::clean_text("\u{7}\u{7}"), None);
        let long = "x".repeat(1000);
        assert_eq!(PeerInfo::clean_text(&long).unwrap().chars().count(), PeerInfo::MAX_TEXT_CHARS);
    }
}

#[cfg(test)]
mod udp_ranking_tests {
    use super::*;
    use crate::filter::ContentFilter;
    use std::net::{IpAddr, Ipv4Addr};

    /// 15 files matching one word; file i has i sources. The best-sourced
    /// one carries a term added to the filter after it was indexed.
    fn state() -> ServerState {
        let filter = ContentFilter::new().with_extra_terms(["qxzmarker".to_string()]);
        let st = ServerState::new(
            Arc::new(filter),
            Arc::new(crate::config::Config::minimal_test_config()),
        );
        for i in 1..=15u8 {
            let name = if i == 15 {
                format!("holiday clip qxzmarker {i}.avi")
            } else {
                format!("holiday clip {i}.avi")
            };
            for s in 0..i {
                st.add_file_with_source(
                    [i; 16],
                    1000 + i as u64,
                    name.clone(),
                    ([s.wrapping_add(100); 16], IpAddr::V4(Ipv4Addr::new(10, 0, i, s)), 4662, true),
                );
            }
        }
        st
    }

    #[test]
    fn best_sourced_first_and_withheld_never_served() {
        let st = state();
        let out = udp_search_ranked(
            &st,
            crate::proto::search::SearchNode::Term("holiday".into()),
            SearchReplyCaps::MODERN,
        );
        let got: Vec<usize> = out.iter().map(|r| r.sources.len()).collect();
        // 15 is withheld; the ten best of the rest, best first.
        assert_eq!(got, (5..=14).rev().collect::<Vec<_>>());
    }
}

#[cfg(test)]
mod several_servers_per_ip_tests {
    use super::pick_reply_server_port;

    #[test]
    fn a_plain_reply_comes_from_the_main_port() {
        assert_eq!(pick_reply_server_port(4665, false, None, |_| true, |_| true), 4661);
    }

    #[test]
    fn an_obfuscated_reply_belongs_to_the_server_we_pinged() {
        // Two servers on one IP, TCP 4232 and 4661. The OBF ping reply comes
        // from 4661's obf-ping port, 4673.
        let pinged = |p: u16| p == 4232 || p == 4661;
        let listed = |p: u16| p == 4232 || p == 4661;
        assert_eq!(pick_reply_server_port(4673, true, Some(4675), pinged, listed), 4661);
        // The follow-up from its portUDPobf (TCP+14).
        assert_eq!(pick_reply_server_port(4675, true, Some(4675), pinged, listed), 4661);
        // And the first server's from 4244.
        assert_eq!(pick_reply_server_port(4244, true, Some(4246), pinged, listed), 4232);
    }

    #[test]
    fn without_a_ping_the_list_then_the_advertised_port_decide() {
        let none = |_: u16| false;
        assert_eq!(pick_reply_server_port(5567, true, None, none, |p| p == 5555), 5555);
        assert_eq!(pick_reply_server_port(5567, true, Some(5569), none, none), 5555);
        assert_eq!(pick_reply_server_port(5567, true, None, none, none), 5563);
    }
}

#[cfg(test)]
mod crypt_ping_tests {
    use super::is_crypt_ping;

    #[test]
    fn every_length_emule_sends_is_a_crypt_ping() {
        // eMule: nPacketLen = 4 + (uint8)(rand() % 16)
        for pad in 0..16usize {
            let mut d = vec![0x11, 0x22, 0x33, 0x44];
            d.extend(std::iter::repeat(0xAB).take(pad));
            assert!(is_crypt_ping(&d), "{} bytes", d.len());
        }
    }

    #[test]
    fn other_shapes_are_not() {
        assert!(!is_crypt_ping(&[1, 2, 3]));
        assert!(!is_crypt_ping(&[7u8; 20]));
        assert!(!is_crypt_ping(&[0, 0, 0, 0, 9, 9]), "zero challenge");
    }
}

#[cfg(test)]
mod bad_size_tests {
    use super::bad_size_realigns;

    #[test]
    fn a_known_hash_after_the_zero_size_counts_as_realigned() {
        let a = [0x11u8; 16];
        let b = [0x22u8; 16];
        let mut p = Vec::new();
        p.extend_from_slice(&a);
        p.extend_from_slice(&0u32.to_le_bytes());
        p.extend_from_slice(&b);
        p.extend_from_slice(&5u32.to_le_bytes());
        // The parser read the u64 at 20..28; the realign check looks at 20.
        assert!(bad_size_realigns(&p, 20, |h| *h == b));
        assert!(!bad_size_realigns(&p, 20, |h| *h == a));
        assert!(!bad_size_realigns(&p, 30, |_| true));
    }
}

#[cfg(test)]
mod registration_tests {
    use super::*;

    fn server() -> UdpServer {
        let state = Arc::new(ServerState::for_test());
        let cfg = Arc::new((**state.live_cfg.load()).clone());
        let socket = Arc::new(
            tokio::runtime::Handle::current()
                .block_on(async { UdpSocket::bind("127.0.0.1:0").await })
                .unwrap(),
        );
        UdpServer { cfg, state, socket, seckey: [0; 16], pktinfo_enabled: false }
    }

    /// A proof-form 0x9F (#40): accepted from any address with the right
    /// mac and a growing counter; a replay or a wrong mac moves nothing.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_keepalive_proof_is_accepted_once_from_anywhere() {
        use crate::server::natt_proof::mac;
        let srv = tokio::task::spawn_blocking(server).await.unwrap();
        let uh = [0x42u8; 16];
        let token = [9u8; 16];
        srv.state.clients.insert(
            uh,
            crate::state::ClientHandle {
                user_hash: uh,
                assigned_id: 1234,
                ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 0, 0, 10)),
                port: 4662,
                udp_port: 0,
                natt_capable: true,
                nick: "t".into(),
                server_flags: 0x100000,
                ipv6_capable: false,
                ipv6: None,
                is_high_id: false,
                connected_at: std::time::Instant::now(),
                country: "??".into(),
                software: "test".into(),
                software_detail: "test".into(),
                login_fp: String::new(),
                csam_attempts: 0,
                soft_limit_warned: false,
                offer_policy: None,
                slot: Default::default(),
                tx: None,
                last_activity_ms: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            },
        );
        srv.state.natt_token.insert(uh, token);
        let proof = |n: u32, m: [u8; 16]| {
            let mut p = uh.to_vec();
            p.extend_from_slice(&n.to_le_bytes());
            p.extend_from_slice(&m);
            p
        };
        let elsewhere = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::new(5, 6, 7, 8)), 40000);
        let count = |k: &str| srv.state.block_stats.get(k).map_or(0, |v| *v);
        srv.dispatch(OP_SERVER_NATT_KEEPALIVE, &proof(1, mac(&token, &uh, 1)), elsewhere, None, None).await.unwrap();
        assert_eq!(count("natt_9f_proof"), 1);
        assert_eq!(count("natt_9f_proof_other_ip"), 1);
        assert_eq!(srv.state.natt_udp_ip.get(&uh).map(|a| *a), Some(elsewhere.ip()));
        // The same datagram again, from yet another address: a replay.
        let third = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::new(9, 9, 9, 9)), 1);
        srv.dispatch(OP_SERVER_NATT_KEEPALIVE, &proof(1, mac(&token, &uh, 1)), third, None, None).await.unwrap();
        assert_eq!(count("natt_9f_proof_replay"), 1);
        assert_eq!(srv.state.natt_udp_ip.get(&uh).map(|a| *a), Some(elsewhere.ip()));
        // A wrong mac.
        srv.dispatch(OP_SERVER_NATT_KEEPALIVE, &proof(2, [0; 16]), third, None, None).await.unwrap();
        assert_eq!(count("natt_9f_proof_bad"), 1);
        // The next counter is good again; the old token form still works.
        srv.dispatch(OP_SERVER_NATT_KEEPALIVE, &proof(2, mac(&token, &uh, 2)), third, None, None).await.unwrap();
        assert_eq!(count("natt_9f_proof"), 2);
        // The 0.9.87 token form is no credential: from another address it
        // moves nothing.
        let mut old = uh.to_vec();
        old.extend_from_slice(&token);
        srv.dispatch(OP_SERVER_NATT_KEEPALIVE, &old, elsewhere, None, None).await.unwrap();
        assert_eq!(count("natt_9f_token_form_ignored"), 1);
        assert_eq!(count("natt_9f_wrong_ip"), 1);
        assert_eq!(srv.state.natt_udp_ip.get(&uh).map(|a| *a), Some(third.ip()));
        // After an obfuscated 0x9F, with the extension on, a plain one is
        // ignored unless it proves the token (issue #39 rule): a plain proof
        // still gets through.
        let mut cfg = (**srv.state.live_cfg.load()).clone();
        cfg.network.holepunch_extension = true;
        cfg.network.lugdunum_natt = true;
        srv.state.live_cfg.store(Arc::new(cfg));
        srv.state.natt_keepalive_seen.insert(uh, true);
        srv.dispatch(OP_SERVER_NATT_KEEPALIVE, &uh, elsewhere, None, None).await.unwrap();
        srv.dispatch(OP_SERVER_NATT_KEEPALIVE, &proof(3, mac(&token, &uh, 3)), third, None, None).await.unwrap();
        assert_eq!(count("natt_9f_proof"), 3);
        assert_eq!(srv.state.natt_udp_ip.get(&uh).map(|a| *a), Some(third.ip()));
    }

    /// A 0x9F obfuscated with the key of the address the client's crypt
    /// ping came from, arriving from another address in the same /16, is
    /// decoded with that key and handed on; one from elsewhere is not.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_keepalive_with_the_key_of_a_nearby_crypt_ping_is_decoded() {
        let srv = tokio::task::spawn_blocking(server).await.unwrap();
        let ping_ip = std::net::Ipv4Addr::new(172, 94, 19, 35);
        srv.state.note_crypt_ping_source(ping_ip);
        let mut inner = vec![PROTO_EDONKEY, 0x9F];
        inner.extend_from_slice(&[7u8; 32]);
        let key = crate::proto::server_obfuscation::ip_obfuscate(&srv.seckey, u32::from_le_bytes(ping_ip.octets()));
        let wire = crate::proto::server_obfuscation::encode_with_obfbyte(&inner, key, 12345, 0x6b);
        assert!((42..=57).contains(&wire.len()));
        let port = srv.cfg.network.tcp_port.wrapping_add(14);
        let near = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::new(172, 94, 19, 73)), 48041);
        let (got, k) = srv.note_undecodable(near, &wire, port).expect("decoded");
        assert_eq!(&got[..2], &[PROTO_EDONKEY, 0x9F]);
        assert_eq!(k, key);
        let far = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 1, 2, 3)), 48041);
        assert!(srv.note_undecodable(far, &wire, port).is_none());
        // Once a minute per address: the second datagram is not looked at.
        assert!(srv.note_undecodable(near, &wire, port).is_none());

        // A global source request from a client of another server, keyed by
        // the crypt ping of its other exit, is handed on too; anything else
        // decoded that way is not.
        let mut q = vec![PROTO_EDONKEY, OP_GLOB_GETSOURCES2];
        q.extend_from_slice(&[9u8; 20]);
        let wire = crate::proto::server_obfuscation::encode_with_obfbyte(&q, key, 777, 0x6b);
        let other = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::new(172, 94, 19, 99)), 5000);
        let (got, _) = srv.note_undecodable(other, &wire, port).expect("source request");
        assert_eq!(got[1], OP_GLOB_GETSOURCES2);
        let mut odd = vec![PROTO_EDONKEY, 0x01];
        odd.extend_from_slice(&[9u8; 20]);
        let wire = crate::proto::server_obfuscation::encode_with_obfbyte(&odd, key, 778, 0x6b);
        let another = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::new(172, 94, 19, 98)), 5000);
        assert!(srv.note_undecodable(another, &wire, port).is_none());
    }

    /// A server registering with 0xA0 is listed only once its 0x97 echoes
    /// the challenge of our 0x96, from its TCP+4; an mldonkey client, which
    /// sends 0xA0 and never answers, and a forged 0x97 never get in.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_registrant_is_listed_only_after_it_answers() {
        let srv = tokio::task::spawn_blocking(server).await.unwrap();
        let ip = std::net::Ipv4Addr::new(93, 184, 216, 34);
        let mut reg = ip.octets().to_vec();
        reg.extend_from_slice(&4661u16.to_le_bytes());
        let from = SocketAddr::new(std::net::IpAddr::V4(ip), 4665);
        srv.note_server_registration(&reg, from).await;
        let (port, challenge, _) = *srv.state.pending_registrations.get(&ip).unwrap();
        assert_eq!(port, 4661);
        assert!(srv.state.server_list.read().await.is_empty(), "not on its word");
        // A 0x97 with another challenge, or from another port: nothing.
        let mut bad = (challenge ^ 1).to_le_bytes().to_vec();
        bad.extend_from_slice(&[0; 8]);
        srv.confirm_server_registration(&bad, from).await;
        let mut good = challenge.to_le_bytes().to_vec();
        good.extend_from_slice(&[0; 8]);
        srv.confirm_server_registration(&good, SocketAddr::new(from.ip(), 4666)).await;
        assert!(srv.state.server_list.read().await.is_empty());
        // The real answer.
        srv.confirm_server_registration(&good, from).await;
        assert_eq!(
            *srv.state.server_list.read().await,
            vec![std::net::SocketAddrV4::new(ip, 4661)]
        );
        // Someone else's address, a private one, or a client's: refused.
        let other = SocketAddr::new("93.184.216.35".parse().unwrap(), 4665);
        srv.note_server_registration(&reg, other).await;
        assert!(srv.state.pending_registrations.get(&"93.184.216.35".parse().unwrap()).is_none());
        // An address that is also a client (0.9.91): probed like any other.
        // An mldonkey client never answers the 0x96, so it stays out; a
        // server that logs in to us as a client too (JEmuleServer) gets in.
        let cl: std::net::Ipv4Addr = "93.184.216.36".parse().unwrap();
        srv.state.conn_per_ip.insert(std::net::IpAddr::V4(cl), 1);
        srv.state.recent_client_ips.insert(cl, std::time::Instant::now());
        let mut reg2 = cl.octets().to_vec();
        reg2.extend_from_slice(&4662u16.to_le_bytes());
        let cl_from = SocketAddr::new(std::net::IpAddr::V4(cl), 4666);
        srv.note_server_registration(&reg2, cl_from).await;
        let (_, ch2, _) = *srv.state.pending_registrations.get(&cl).expect("probed");
        assert_eq!(srv.state.server_list.read().await.len(), 1, "not on its word");
        // A bare echo without a server status is no answer either.
        srv.confirm_server_registration(&ch2.to_le_bytes(), cl_from).await;
        assert_eq!(srv.state.server_list.read().await.len(), 1);
        let mut status = ch2.to_le_bytes().to_vec();
        status.extend_from_slice(&[0; 8]);
        srv.confirm_server_registration(&status, cl_from).await;
        assert!(srv.state.server_list.read().await.contains(&std::net::SocketAddrV4::new(cl, 4662)));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn rejected_natt_keepalive_does_not_bump_activity() {
        let srv = tokio::task::spawn_blocking(server).await.unwrap();
        let uh = [0x9Fu8; 16];
        let _rx = srv.state.register_test_client_at(
            uh,
            101,
            false,
            4672,
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(5, 6, 7, 8)),
        );
        srv.state
            .clients
            .get(&uh)
            .unwrap()
            .last_activity_ms
            .store(123, std::sync::atomic::Ordering::Relaxed);
        let wrong_peer: SocketAddr = "9.9.9.9:40000".parse().unwrap();
        srv.dispatch(OP_SERVER_NATT_KEEPALIVE, &uh, wrong_peer, None, None)
            .await
            .unwrap();
        assert_eq!(
            srv.state
                .clients
                .get(&uh)
                .unwrap()
                .last_activity_ms
                .load(std::sync::atomic::Ordering::Relaxed),
            123
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn ipv6_keepalive_proof_fills_separate_slot_with_shared_counter() {
        use crate::server::natt_proof::mac;
        let srv = tokio::task::spawn_blocking(server).await.unwrap();
        let uh = [0x69u8; 16];
        let token = [0x55u8; 16];
        let v4_session = std::net::IpAddr::V4(std::net::Ipv4Addr::new(5, 6, 7, 8));
        let _rx = srv.state.register_test_client_at(uh, 201, false, 0, v4_session);
        srv.state.natt_token.insert(uh, token);
        srv.state
            .clients
            .get(&uh)
            .unwrap()
            .last_activity_ms
            .store(0, std::sync::atomic::Ordering::Relaxed);

        let proof = |n: u32, m: [u8; 16]| {
            let mut p = uh.to_vec();
            p.extend_from_slice(&n.to_le_bytes());
            p.extend_from_slice(&m);
            p
        };
        let count = |k: &str| srv.state.block_stats.get(k).map_or(0, |v| *v);

        let v6_ip = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x42);
        let v6_peer = SocketAddr::new(std::net::IpAddr::V6(v6_ip), 51234);

        // Register a waiter simulating a pending IPv4 extension wake-up; an IPv6
        // keepalive must NOT release it.
        let (tx, mut rx_waiter) = tokio::sync::oneshot::channel::<()>();
        srv.state.natt_keepalive_waiters.entry(uh).or_default().push(tx);

        // Non-proof IPv6 0x9F (16-byte hash and 32-byte legacy token form) must be ignored.
        srv.dispatch(OP_SERVER_NATT_KEEPALIVE, &uh, v6_peer, None, None).await.unwrap();
        assert_eq!(count("natt_9f_v6_no_proof"), 1);
        let mut legacy_tok = uh.to_vec();
        legacy_tok.extend_from_slice(&token);
        srv.dispatch(OP_SERVER_NATT_KEEPALIVE, &legacy_tok, v6_peer, None, None).await.unwrap();
        assert_eq!(count("natt_9f_token_form_ignored"), 1);
        assert_eq!(count("natt_9f_v6_no_proof"), 2);
        assert!(srv.state.natt_udp6.get(&uh).is_none());

        // Bad MAC IPv6 proof is rejected.
        srv.dispatch(OP_SERVER_NATT_KEEPALIVE, &proof(1, [0; 16]), v6_peer, None, None).await.unwrap();
        assert_eq!(count("natt_9f_proof_bad"), 1);
        assert!(srv.state.natt_udp6.get(&uh).is_none());

        // Seed IPv4 NAT-T counter = 2 via IPv4 proof from another IP.
        let v4_other: SocketAddr = "9.9.9.9:40001".parse().unwrap();
        srv.dispatch(OP_SERVER_NATT_KEEPALIVE, &proof(2, mac(&token, &uh, 2)), v4_other, None, None)
            .await
            .unwrap();
        assert_eq!(count("natt_9f_proof"), 1);
        assert_eq!(srv.state.natt_udp_ip.get(&uh).map(|a| *a), Some(v4_other.ip()));
        assert_eq!(srv.state.natt_udp_ports.get(&uh).map(|e| e.0), Some(40001));
        // Clear waiter triggered by the IPv4 proof, and re-arm a waiter for the IPv6 proof test.
        let (tx2, mut rx_waiter2) = tokio::sync::oneshot::channel::<()>();
        srv.state.natt_keepalive_waiters.entry(uh).or_default().push(tx2);
        let _ = rx_waiter.try_recv();

        // Replaying IPv4 counter 2 over IPv6 must fail as replay.
        srv.dispatch(OP_SERVER_NATT_KEEPALIVE, &proof(2, mac(&token, &uh, 2)), v6_peer, None, None)
            .await
            .unwrap();
        assert_eq!(count("natt_9f_proof_replay"), 1);
        assert!(srv.state.natt_udp6.get(&uh).is_none());

        // Counter 3 over IPv6 is accepted into `natt_udp6` without mutating any IPv4 field
        // or releasing the IPv4 keepalive waiter.
        srv.state
            .clients
            .get(&uh)
            .unwrap()
            .last_activity_ms
            .store(0, std::sync::atomic::Ordering::Relaxed);
        srv.dispatch(OP_SERVER_NATT_KEEPALIVE, &proof(3, mac(&token, &uh, 3)), v6_peer, None, None)
            .await
            .unwrap();
        assert_eq!(count("natt_9f_proof"), 2);
        assert_eq!(count("natt_9f_proof_v6"), 1);
        assert_eq!(srv.state.natt_proof_counter.get(&uh).map(|c| *c), Some(3));
        assert_eq!(
            srv.state.natt_udp6.get(&uh).map(|e| (e.0, e.1)),
            Some((v6_ip, 51234))
        );
        // IPv4 NAT-T slots, login udp_port, natt_keepalive_seen, and waiter stayed intact.
        assert_eq!(srv.state.natt_udp_ip.get(&uh).map(|a| *a), Some(v4_other.ip()));
        assert_eq!(srv.state.natt_udp_ports.get(&uh).map(|e| e.0), Some(40001));
        assert!(srv.state.natt_keepalive_seen.get(&uh).is_some());
        assert!(srv.state.natt_keepalive_waiters.contains_key(&uh));
        assert!(rx_waiter2.try_recv().is_err());
        assert_ne!(
            srv.state
                .clients
                .get(&uh)
                .unwrap()
                .last_activity_ms
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );

        // Replaying IPv6 counter 3 over IPv4 must be rejected by the shared counter.
        srv.dispatch(OP_SERVER_NATT_KEEPALIVE, &proof(3, mac(&token, &uh, 3)), v4_other, None, None)
            .await
            .unwrap();
        assert_eq!(count("natt_9f_proof_replay"), 2);
    }

    #[test]
    fn ipv6_obf_0x6b_decodes_same_prefix64_and_rejects_other() {
        use crate::proto::server_obfuscation::{encode_with_obfbyte, ip_obfuscate_addr};

        let seckey = [0x3Cu8; 16];
        let a: std::net::Ipv6Addr = "2001:db8:aaaa:bbbb::1".parse().unwrap();
        let b: std::net::Ipv6Addr = "2001:db8:aaaa:bbbb:1111:2222:3333:4444".parse().unwrap();
        let other: std::net::Ipv6Addr = "2001:db8:aaaa:bbbc::1".parse().unwrap();

        let key = ip_obfuscate_addr(&seckey, std::net::IpAddr::V6(a));
        let inner = vec![PROTO_EDONKEY, OP_SERVER_NATT_KEEPALIVE, 1, 2, 3, 4];
        let wire_6b = encode_with_obfbyte(&inner, key, 777, 0x6b);
        let wire_a5 = encode_with_obfbyte(&inner, key, 777, 0xa5);

        let (decoded, got_key) =
            try_decode_v6_obf(&seckey, &wire_6b, b).expect("same /64 must decode 0x6B");
        assert_eq!(decoded, inner);
        assert_eq!(got_key, key);
        assert!(
            try_decode_v6_obf(&seckey, &wire_6b, other).is_none(),
            "different /64 must not decode"
        );
        assert!(
            try_decode_v6_obf(&seckey, &wire_a5, a).is_none(),
            "wrong obf byte 0xA5 must not decode as client 0x6B"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn ipv6_crypt_ping_and_obfuscated_9f_end_to_end() {
        use crate::proto::server_obfuscation::{
            decode_with_obfbyte, encode_with_obfbyte, ip_obfuscate_addr,
        };
        use crate::server::natt_proof::mac;

        let seckey = [0x5Au8; 16];
        let ping_sock = Arc::new(UdpSocket::bind("[::1]:0").await.unwrap());
        let ping_addr = ping_sock.local_addr().unwrap();
        let obf_sock = Arc::new(UdpSocket::bind("[::1]:0").await.unwrap());
        let obf_addr = obf_sock.local_addr().unwrap();
        assert_ne!(ping_addr.port(), obf_addr.port());

        let state = Arc::new(ServerState::for_test());
        let mut cfg = (**state.live_cfg.load()).clone();
        cfg.network.tcp_port = ping_addr.port().wrapping_sub(12);
        let cfg = Arc::new(cfg);
        state.live_cfg.store(Arc::clone(&cfg));

        let uh = [0x7Au8; 16];
        let token = [0x66u8; 16];
        let _rx = state.register_test_client_at(uh, 303, false, 0, ping_addr.ip());
        state.natt_token.insert(uh, token);

        let ping_srv = UdpServer {
            cfg: Arc::clone(&cfg),
            state: Arc::clone(&state),
            socket: ping_sock,
            seckey,
            pktinfo_enabled: false,
        };
        let obf_srv = UdpServer {
            cfg: Arc::clone(&cfg),
            state: Arc::clone(&state),
            socket: obf_sock,
            seckey,
            pktinfo_enabled: false,
        };
        let h_ping = tokio::spawn(async move { ping_srv.run().await });
        let h_obf = tokio::spawn(async move { obf_srv.run().await });

        let client = UdpSocket::bind("[::1]:0").await.unwrap();
        let client_port = client.local_addr().unwrap().port();

        // 1. Raw crypt ping to IPv6 TCP+12 must yield an 0xA5-encrypted 0x97
        // carrying portUDPobf and the /64 ServerKey.
        let random_part: u32 = 0x1234_5678; // LE byte[0] = 0x78 != 0xE3
        let mut ping_pkt = Vec::from(random_part.to_le_bytes());
        ping_pkt.extend_from_slice(&[0xAA; 7]);
        client.send_to(&ping_pkt, ping_addr).await.unwrap();

        let mut buf = [0u8; 256];
        let (n, from) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.recv_from(&mut buf),
        )
        .await
        .expect("crypt ping reply timeout")
        .unwrap();
        assert_eq!(from, ping_addr);
        let inner = decode_with_obfbyte(&buf[..n], random_part, 0xa5)
            .expect("reply must decrypt with random_part + 0xA5");
        assert_eq!(inner[0], PROTO_EDONKEY);
        assert_eq!(inner[1], OP_GLOB_SERVSTATRES);
        // Payload: 8 * u32 (32B) + portUDPobf(2) + portTCPobf(2) + ServerKey(4)
        // (40B total; requester IPv4 trailer omitted for pure IPv6, issue #85)
        let pl = &inner[2..];
        assert_eq!(pl.len(), 40);
        assert_eq!(u32::from_le_bytes(pl[0..4].try_into().unwrap()), random_part);
        let announced_udp_obf = u16::from_le_bytes(pl[32..34].try_into().unwrap());
        assert_eq!(announced_udp_obf, cfg.network.tcp_port.wrapping_add(14));
        let server_key = u32::from_le_bytes(pl[36..40].try_into().unwrap());
        let expected_key = ip_obfuscate_addr(&seckey, std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST));
        assert_eq!(server_key, expected_key);

        // 2. Extended plain 0x96 (0x55AA marker) over IPv6 returns the same /64 ServerKey
        //    and omits the 4-byte IPv4 trailer (42 bytes total on the wire).
        let stat_req = [PROTO_EDONKEY, 0x96, 0x01, 0x00, 0xAA, 0x55];
        client.send_to(&stat_req, obf_addr).await.unwrap();
        let (n2, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.recv_from(&mut buf),
        )
        .await
        .expect("servstat reply timeout")
        .unwrap();
        assert_eq!(&buf[..2], &[PROTO_EDONKEY, OP_GLOB_SERVSTATRES]);
        assert_eq!(n2, 42);
        assert_eq!(
            u32::from_le_bytes(buf[38..42].try_into().unwrap()),
            expected_key
        );

        // 3. Obfuscated (0x6B) 36-byte proof 0x9F to IPv6 TCP+14 records natt_udp6.
        let mut inner_9f = vec![PROTO_EDONKEY, OP_SERVER_NATT_KEEPALIVE];
        inner_9f.extend_from_slice(&uh);
        inner_9f.extend_from_slice(&1u32.to_le_bytes());
        inner_9f.extend_from_slice(&mac(&token, &uh, 1));
        let wire_9f = encode_with_obfbyte(&inner_9f, server_key, 99, 0x6b);
        client.send_to(&wire_9f, obf_addr).await.unwrap();

        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                if state.natt_udp6.contains_key(&uh) {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("natt_udp6 should be populated from obfuscated IPv6 0x9F");

        assert_eq!(
            state.natt_udp6.get(&uh).map(|e| (e.0, e.1)),
            Some((std::net::Ipv6Addr::LOCALHOST, client_port))
        );
        assert_eq!(
            state.block_stats.get("natt_9f_proof_v6").map_or(0, |v| *v),
            1
        );
        assert!(state.obf_crypt_pings.load(std::sync::atomic::Ordering::Relaxed) >= 1);
        assert!(state.obf_decode_hits.load(std::sync::atomic::Ordering::Relaxed) >= 1);

        h_ping.abort();
        h_obf.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn server_desc_res_announces_ipv6_foreign_tags_when_ready() {
        use crate::proto::tags::{read_tag_list, TagValue};
        use crate::server::login::{
            NATT_IPV6_FOREIGN, NATT_IPV6_KEEPALIVE, NATT_IPV6_OBFUSCATED, ST_IPV6, ST_NATT_IPV6,
        };

        let srv_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let srv_addr = srv_sock.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();

        let state = Arc::new(ServerState::for_test());
        let pub_ip6: std::net::Ipv6Addr = "2001:db8:42::1".parse().unwrap();
        let mut cfg = (**state.live_cfg.load()).clone();
        cfg.network.ipv6_enabled = true;
        cfg.network.this_ip6 = pub_ip6.to_string();
        cfg.network.lugdunum_natt = true;
        cfg.network.holepunch_extension = true;
        cfg.network.holepunch_foreign = true;
        state.live_cfg.store(Arc::new(cfg.clone()));
        state
            .ipv6_udp_obf_bound
            .store(true, std::sync::atomic::Ordering::Release);

        let srv = UdpServer {
            cfg: Arc::new(cfg.clone()),
            state: Arc::clone(&state),
            socket: srv_sock,
            seckey: [0; 16],
            pktinfo_enabled: false,
        };

        let challenge: u32 = 0x1234_F0FF; // new-format request marker
        async fn ask(
            srv: &UdpServer,
            client: &UdpSocket,
            challenge: u32,
            client_addr: SocketAddr,
        ) -> (u32, Vec<crate::proto::Tag>) {
            let mut buf = [0u8; 512];
            srv.handle_server_desc(&challenge.to_le_bytes(), client_addr, None, None)
                .await
                .unwrap();
            let (n, _) = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                client.recv_from(&mut buf),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(&buf[..2], &[PROTO_EDONKEY, OP_SERVER_DESC_RES]);
            assert_eq!(u32::from_le_bytes(buf[2..6].try_into().unwrap()), challenge);
            let count = u32::from_le_bytes(buf[6..10].try_into().unwrap());
            let mut cur = &buf[10..n];
            (count, read_tag_list(&mut cur, count))
        }

        // Ready: 5 tags including ST_IPV6 and ST_NATT_IPV6 == 0x07.
        let (count, tags) = ask(&srv, &client, challenge, client_addr).await;
        assert_eq!(count, 5);
        assert!(tags.iter().any(|t| {
            t.name.as_byte() == Some(ST_IPV6)
                && matches!(&t.value, TagValue::Blob(b) if b.as_slice() == pub_ip6.octets())
        }));
        assert!(tags.iter().any(|t| {
            t.name.as_byte() == Some(ST_NATT_IPV6)
                && matches!(
                    t.value,
                    TagValue::U8(b)
                        if b == (NATT_IPV6_KEEPALIVE | NATT_IPV6_OBFUSCATED | NATT_IPV6_FOREIGN)
                )
        }));

        // Not ready when ipv6_udp_obf_bound is false -> 3 tags only.
        state
            .ipv6_udp_obf_bound
            .store(false, std::sync::atomic::Ordering::Release);
        let (count, tags) = ask(&srv, &client, challenge, client_addr).await;
        assert_eq!(count, 3);
        assert!(tags.iter().all(|t| t.name.as_byte() != Some(ST_NATT_IPV6)));

        // Not ready when holepunch_foreign is false -> 3 tags only.
        state
            .ipv6_udp_obf_bound
            .store(true, std::sync::atomic::Ordering::Release);
        let mut cfg_off = cfg.clone();
        cfg_off.network.holepunch_foreign = false;
        state.live_cfg.store(Arc::new(cfg_off));
        let (count, _) = ask(&srv, &client, challenge, client_addr).await;
        assert_eq!(count, 3);

        // Not ready when this_ip6 is unpublishable -> 3 tags only.
        let mut cfg_bad = cfg;
        cfg_bad.network.this_ip6 = "::1".to_string();
        state.live_cfg.store(Arc::new(cfg_bad));
        let (count, _) = ask(&srv, &client, challenge, client_addr).await;
        assert_eq!(count, 3);
        let _ = srv_addr;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn foreign_natcb_v6_end_to_end_over_ipv6_udp() {
        use crate::proto::server_obfuscation::{
            decode_with_obfbyte, encode_with_obfbyte, ip_obfuscate_addr,
        };
        use crate::server::lugdunum_natt::{
            FOREIGN_V6_PEER_ID, OP_NAT_CALLBACK_REQUEST, OP_NAT_CALLBACK_UDP, SRVCAP_NATTRAVERSAL,
        };

        let seckey = [0x99u8; 16];
        let obf_sock = Arc::new(UdpSocket::bind("[::1]:0").await.unwrap());
        let obf_addr = obf_sock.local_addr().unwrap();

        let state = Arc::new(ServerState::for_test());
        let mut cfg = (**state.live_cfg.load()).clone();
        cfg.network.tcp_port = obf_addr.port().wrapping_sub(14);
        cfg.network.lugdunum_natt = true;
        cfg.network.holepunch_extension = true;
        cfg.network.holepunch_foreign = true;
        cfg.network.ipv6_enabled = true;
        let cfg = Arc::new(cfg);
        state.live_cfg.store(Arc::clone(&cfg));

        let target_hash = [0xBBu8; 16];
        let req_hash = [0xAAu8; 16];
        let target_id = 13u32;
        let target_ip6: std::net::Ipv6Addr = "2001:db8:cafe::7".parse().unwrap();
        let mut target_rx = state.register_test_client_at(
            target_hash,
            target_id,
            false,
            4672,
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(9, 9, 9, 9)),
        );
        state.clients.get_mut(&target_hash).unwrap().server_flags =
            SRVCAP_NATTRAVERSAL | crate::proto::opcodes::SRVFLG_HOLEPUNCH_EXT | 0xE00;
        state
            .natt_udp6
            .insert(target_hash, (target_ip6, 51234, std::time::Instant::now()));

        let srv = UdpServer {
            cfg: Arc::clone(&cfg),
            state: Arc::clone(&state),
            socket: obf_sock,
            seckey,
            pktinfo_enabled: false,
        };
        let handle = tokio::spawn(async move { srv.run().await });

        let req_sock = UdpSocket::bind("[::1]:0").await.unwrap();
        let req_port = req_sock.local_addr().unwrap().port();
        let key = ip_obfuscate_addr(&seckey, std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST));

        // 25-byte foreign 0xA6 request: <target_id 4><0 4><crypt 1><hash 16>
        let mut inner = vec![PROTO_EDONKEY, OP_NAT_CALLBACK_REQUEST];
        inner.extend_from_slice(&target_id.to_le_bytes());
        inner.extend_from_slice(&0u32.to_le_bytes());
        inner.push(0x07);
        inner.extend_from_slice(&req_hash);
        let wire = encode_with_obfbyte(&inner, key, 1234, 0x6b);
        req_sock.send_to(&wire, obf_addr).await.unwrap();

        // Target gets 54-byte 0x61 wake on TCP with role=1 and peer_id=0xFFFFFFFF.
        let wake = tokio::time::timeout(std::time::Duration::from_secs(2), target_rx.recv())
            .await
            .expect("target wake timeout")
            .expect("target channel open");
        assert_eq!(wake.opcode, crate::proto::opcodes::OP_LOWID_HOLEPUNCH_INFO);
        assert_eq!(wake.payload.len(), crate::server::holepunch::INFO_V6_LEN);
        assert_eq!(&wake.payload[8..24], &req_hash);
        assert_eq!(wake.payload[24], 1);
        assert_eq!(
            u32::from_le_bytes(wake.payload[25..29].try_into().unwrap()),
            FOREIGN_V6_PEER_ID
        );
        assert_eq!(wake.payload[29], 0x07);
        assert_eq!(&wake.payload[36..52], &std::net::Ipv6Addr::LOCALHOST.octets());
        assert_eq!(
            u16::from_le_bytes(wake.payload[52..54].try_into().unwrap()),
            req_port
        );

        // Requester immediately gets 0xA5-obfuscated 47-byte 0xA7 from the same IPv6 socket.
        let mut buf = [0u8; 256];
        let (n, from) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            req_sock.recv_from(&mut buf),
        )
        .await
        .expect("foreign IPv6 0xA7 reply timeout")
        .unwrap();
        assert_eq!(from, obf_addr);
        let ans = decode_with_obfbyte(&buf[..n], key, 0xa5)
            .expect("reply must decrypt with requester /64 key + 0xA5");
        assert_eq!(ans.len(), 2 + 45);
        assert_eq!(&ans[0..2], &[PROTO_EDONKEY, OP_NAT_CALLBACK_UDP]);
        assert_eq!(&ans[2..8], &[0; 6]);
        assert_eq!(u32::from_le_bytes(ans[8..12].try_into().unwrap()), target_id);
        assert_eq!(ans[12], 0x07 | 0x80);
        assert_eq!(&ans[13..29], &target_hash);
        assert_eq!(&ans[29..45], &target_ip6.octets());
        assert_eq!(u16::from_le_bytes(ans[45..47].try_into().unwrap()), 51234);

        handle.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn server_list_req2_0x_a4_returns_verified_list_without_registering() {
        use crate::proto::server_obfuscation::{
            decode_with_obfbyte, encode_with_obfbyte, ip_obfuscate_addr,
        };
        use std::net::SocketAddrV4;

        let seckey = [0x42u8; 16];
        let srv_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let srv_addr = srv_sock.local_addr().unwrap();

        let state = Arc::new(ServerState::for_test());
        let cfg = Arc::clone(&state.live_cfg.load());

        let verified: SocketAddrV4 = "198.51.100.10:4661".parse().unwrap();
        let unverified: SocketAddrV4 = "198.51.100.20:4661".parse().unwrap();
        {
            let mut list = state.server_list.write().await;
            list.push(verified);
            list.push(unverified);
        }
        state
            .verified_sockets
            .insert(verified, std::time::Instant::now());

        let srv = UdpServer {
            cfg,
            state: Arc::clone(&state),
            socket: srv_sock,
            seckey,
            pktinfo_enabled: false,
        };
        let handle = tokio::spawn(async move { srv.run().await });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut expected = vec![PROTO_EDONKEY, 0xA1, 1];
        expected.extend_from_slice(&verified.ip().octets());
        expected.extend_from_slice(&verified.port().to_le_bytes());

        // 1. Plain empty 0xA4 (no prior 0xA0) returns only verified entries and does not register.
        client.send_to(&[PROTO_EDONKEY, 0xA4], srv_addr).await.unwrap();
        let mut buf = [0u8; 256];
        let (n, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.recv_from(&mut buf),
        )
        .await
        .expect("plain 0xA4 reply timeout")
        .unwrap();
        assert_eq!(&buf[..n], expected.as_slice());
        assert!(state.pending_registrations.is_empty());
        assert!(state.block_stats.get("gossip_registration_probed").is_none());
        assert!(state.block_stats.get("gossip_registration_refused").is_none());

        // 2. Non-empty 0xA4 is dropped with no reply and no registration state change.
        client
            .send_to(&[PROTO_EDONKEY, 0xA4, 0x00], srv_addr)
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(150),
                client.recv_from(&mut buf),
            )
            .await
            .is_err(),
            "non-empty 0xA4 must not be answered"
        );
        assert!(state.pending_registrations.is_empty());
        assert!(state.block_stats.get("gossip_registration_probed").is_none());
        assert!(state.block_stats.get("gossip_registration_refused").is_none());

        // 3. Obfuscated empty 0xA4 mirrors obfuscation and does not register.
        let key = ip_obfuscate_addr(&seckey, std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        let wire = encode_with_obfbyte(&[PROTO_EDONKEY, 0xA4], key, 42, 0x6b);
        client.send_to(&wire, srv_addr).await.unwrap();
        let (n, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.recv_from(&mut buf),
        )
        .await
        .expect("obfuscated 0xA4 reply timeout")
        .unwrap();
        let decoded = decode_with_obfbyte(&buf[..n], key, 0xa5)
            .expect("0xA4 reply must decrypt with requester key + 0xA5");
        assert_eq!(decoded, expected);
        assert!(state.pending_registrations.is_empty());
        assert!(state.block_stats.get("gossip_registration_probed").is_none());
        assert!(state.block_stats.get("gossip_registration_refused").is_none());

        // 4. Empty verified list sends no reply.
        state.verified_sockets.clear();
        client.send_to(&[PROTO_EDONKEY, 0xA4], srv_addr).await.unwrap();
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(150),
                client.recv_from(&mut buf),
            )
            .await
            .is_err(),
            "0xA4 with no verified servers must not reply"
        );

        // 5. Control: 0xA0 still returns the verified list AND runs note_server_registration.
        state
            .verified_sockets
            .insert(verified, std::time::Instant::now());
        let mut req_a0 = vec![PROTO_EDONKEY, 0xA0];
        req_a0.extend_from_slice(&[127, 0, 0, 1]);
        req_a0.extend_from_slice(&4661u16.to_le_bytes());
        client.send_to(&req_a0, srv_addr).await.unwrap();
        let (n, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.recv_from(&mut buf),
        )
        .await
        .expect("control 0xA0 reply timeout")
        .unwrap();
        assert_eq!(&buf[..n], expected.as_slice());
        assert_eq!(
            state
                .block_stats
                .get("gossip_registration_refused")
                .map(|v| *v),
            Some(1)
        );

        handle.abort();
    }

    #[test]
    fn parse_searchreq3_decodes_option_0e_bit0_issue_78() {
        let tree: &[u8] = &[0x01, 0x04, 0x00, b'h', b'u', b'g', b'e'];
        let mk = |tags: &[u8], count: u32| {
            let mut v = Vec::from(count.to_le_bytes());
            v.extend_from_slice(tags);
            v.extend_from_slice(tree);
            v
        };
        let legacy = SearchReplyCaps { new_tags: false, large_files: false };
        let modern = SearchReplyCaps { new_tags: true, large_files: true };

        // Absent 0x0E (0 tags, or only unknown tag).
        assert_eq!(parse_searchreq3(&mk(&[], 0)), Some((tree, legacy)));
        assert_eq!(parse_searchreq3(&mk(&[0x89, 0x0F, 0x01], 1)), Some((tree, legacy)));
        // Bit 0 clear: 0x00 and 0x02 (another bit set).
        assert_eq!(parse_searchreq3(&mk(&[0x89, 0x0E, 0x00], 1)), Some((tree, legacy)));
        assert_eq!(parse_searchreq3(&mk(&[0x89, 0x0E, 0x02], 1)), Some((tree, legacy)));
        // Bit 0 set: 0x01 and 0x03 (eMuleQt ORs meta bits alongside bit 0).
        assert_eq!(parse_searchreq3(&mk(&[0x89, 0x0E, 0x01], 1)), Some((tree, modern)));
        assert_eq!(parse_searchreq3(&mk(&[0x89, 0x0E, 0x03], 1)), Some((tree, modern)));
        // Compact u16, compact u32, and classic full-width u32 forms.
        assert_eq!(parse_searchreq3(&mk(&[0x88, 0x0E, 0x01, 0x00], 1)), Some((tree, modern)));
        assert_eq!(parse_searchreq3(&mk(&[0x83, 0x0E, 0x01, 0x00, 0x00, 0x00], 1)), Some((tree, modern)));
        assert_eq!(
            parse_searchreq3(&mk(&[0x03, 0x01, 0x00, 0x0E, 0x01, 0x00, 0x00, 0x00], 1)),
            Some((tree, modern))
        );
        // Unknown option tag alongside 0x0E.
        assert_eq!(
            parse_searchreq3(&mk(&[0x89, 0x0F, 0xAA, 0x89, 0x0E, 0x03], 2)),
            Some((tree, modern))
        );
        // Reject count > 16.
        assert_eq!(parse_searchreq3(&mk(&[], 17)), None);
    }

    #[test]
    fn udp_search_respects_largefiles_and_tag_format_issue_78() {
        use crate::proto::search::{BoolOp, CmpOp, SearchNode, SearchTag};
        use std::net::{IpAddr, Ipv4Addr};

        let state = ServerState::for_test();
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        state.add_file_with_source(
            [1u8; 16],
            5u64 * 1024 * 1024 * 1024,
            "Huge Sample.txt".into(),
            ([1u8; 16], ip, 4662, true),
        );
        state.add_file_with_source(
            [2u8; 16],
            12_345,
            "Huge Small.txt".into(),
            ([1u8; 16], ip, 4662, true),
        );
        let q = SearchNode::Term("huge".into());
        let legacy = SearchReplyCaps { new_tags: false, large_files: false };
        let modern = SearchReplyCaps { new_tags: true, large_files: true };

        // Legacy (0x98, 0x92, 0x90 with 0x0E bit 0 = 0): skips 5 GiB file and uses classic tags.
        let hits_leg = udp_search_ranked(&state, q.clone(), legacy);
        assert_eq!(hits_leg.iter().map(|r| r.hash).collect::<Vec<_>>(), vec![[2u8; 16]]);
        let dgram_leg = udp_search_datagram(&state, &hits_leg[0], legacy.new_tags);
        assert_eq!(&dgram_leg[28..32], &[0x02, 0x01, 0x00, 0x01]);

        // Modern (0x90 with 0x0E bit 0 = 1): keeps both files and uses compact tags.
        let mut hits_mod = udp_search_ranked(&state, q, modern);
        hits_mod.sort_by_key(|r| r.hash);
        assert_eq!(hits_mod.len(), 2);
        let dgram_mod = udp_search_datagram(&state, &hits_mod[0], modern.new_tags);
        assert_ne!(dgram_mod[28] & 0x80, 0, "compact newtag bit must be set");

        // 64-bit upper bound (<= 8 GiB) still parses and matches small file under legacy policy.
        let q64 = SearchNode::Bool(
            BoolOp::And,
            Box::new(SearchNode::Term("huge".into())),
            Box::new(SearchNode::Numeric {
                tag_name: SearchTag::Id(0x02),
                op: CmpOp::Le,
                value: 8u64 * 1024 * 1024 * 1024,
            }),
        );
        let hits_64_leg = udp_search_ranked(&state, q64, legacy);
        assert_eq!(hits_64_leg.iter().map(|r| r.hash).collect::<Vec<_>>(), vec![[2u8; 16]]);
    }

    #[tokio::test]
    async fn servstat_0x97_echoes_requester_ipv4_and_omits_for_ipv6_issue_85() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        // Unit check for canonical IPv4 / IPv4-mapped IPv6 / pure IPv6.
        assert_eq!(
            servstat_requester_ipv4(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20))),
            Some([198, 51, 100, 20])
        );
        assert_eq!(
            servstat_requester_ipv4(IpAddr::V6("::ffff:198.51.100.20".parse().unwrap())),
            Some([198, 51, 100, 20])
        );
        assert_eq!(
            servstat_requester_ipv4(IpAddr::V6("2001:db8::20".parse::<Ipv6Addr>().unwrap())),
            None
        );

        // Wire check over IPv4 loopback: configured this_ip != requester IP (127.0.0.1).
        let mut cfg = Config::minimal_test_config();
        cfg.server.this_ip = "192.0.2.10".into();
        cfg.network.tcp_port = 5600;
        let cfg = Arc::new(cfg);
        let state = Arc::new(ServerState::new(
            Arc::new(crate::filter::ContentFilter::new()),
            Arc::clone(&cfg),
        ));
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let srv_addr = sock.local_addr().unwrap();
        let seckey = [0x42u8; 16];
        let srv = UdpServer {
            cfg: Arc::clone(&cfg),
            state,
            socket: sock,
            seckey,
            pktinfo_enabled: false,
        };
        let handle = tokio::spawn(async move { srv.run().await });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stat_req = [PROTO_EDONKEY, OP_GLOB_SERVSTATREQ, 0x01, 0x00, 0xAA, 0x55];
        client.send_to(&stat_req, srv_addr).await.unwrap();
        let mut buf = [0u8; 128];
        let (n, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.recv_from(&mut buf),
        )
        .await
        .expect("extended 0x97 reply timeout")
        .unwrap();
        assert_eq!(n, 46); // 2-byte header + 44-byte payload
        let pl = &buf[2..n];
        assert_eq!(&pl[32..34], &5614u16.to_le_bytes());
        assert_eq!(&pl[34..36], &5600u16.to_le_bytes());
        assert_eq!(&pl[40..44], &[127, 0, 0, 1], "must echo requester IPv4, not this_ip");

        // Crypt-ping reply over IPv4 loopback also echoes requester IPv4.
        let random_part: u32 = 0x1122_3344;
        let mut ping_pkt = Vec::from(random_part.to_le_bytes());
        ping_pkt.extend_from_slice(&[0x55; 7]);
        let client2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ping_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let ping_addr = ping_sock.local_addr().unwrap();
        let mut ping_cfg = (*cfg).clone();
        ping_cfg.network.tcp_port = ping_addr.port().wrapping_sub(12);
        let ping_srv = UdpServer {
            cfg: Arc::new(ping_cfg),
            state: Arc::new(ServerState::for_test()),
            socket: ping_sock,
            seckey,
            pktinfo_enabled: false,
        };
        let ping_handle = tokio::spawn(async move { ping_srv.run().await });
        client2.send_to(&ping_pkt, ping_addr).await.unwrap();
        let (np, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client2.recv_from(&mut buf),
        )
        .await
        .expect("crypt-ping 0x97 reply timeout")
        .unwrap();
        let inner = crate::proto::server_obfuscation::decode_with_obfbyte(&buf[..np], random_part, 0xa5)
            .expect("decrypt crypt-ping reply");
        assert_eq!(inner.len(), 46);
        assert_eq!(&inner[42..46], &[127, 0, 0, 1], "crypt-ping must echo requester IPv4");

        handle.abort();
        ping_handle.abort();
    }

    #[test]
    fn tcp_and_udp_filetype_ids_parity_issue_84() {
        use crate::proto::search::{BoolOp, SearchNode, SearchTag};
        use std::net::{IpAddr, Ipv4Addr};

        let read_filetype = |mut buf: &[u8]| -> Option<u32> {
            let count = u32::from_le_bytes(buf[..4].try_into().unwrap());
            buf = &buf[4..];
            crate::proto::tags::read_tag_list(&mut buf, count)
                .into_iter()
                .find(|t| t.name == TagName::Byte(FT_FILETYPE))
                .and_then(|t| t.as_u32())
        };

        let state = ServerState::for_test();
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        for (i, (name, expected)) in [
            ("Sample.zip", Some(6)),
            ("Sample.iso", Some(7)),
            ("Sample.emulecollection", Some(8)),
            ("Sample", None),
        ]
        .into_iter()
        .enumerate()
        {
            let h = [(i + 1) as u8; 16];
            state.add_file_with_source(h, 1234, name.into(), (h, ip, 4662, true));
            let rec = state.file_slab.get_by_hash(&h).unwrap();
            let tcp_frame = crate::server::search::build_search_result_page(&state, &[rec.clone()], false);
            let udp_dgram = udp_search_datagram(&state, &rec, true);
            let tcp_ft = read_filetype(&tcp_frame.payload[26..tcp_frame.payload.len() - 1]);
            let udp_ft = read_filetype(&udp_dgram[24..]);
            assert_eq!(tcp_ft, expected, "TCP FT_FILETYPE mismatch for {name}");
            assert_eq!(udp_ft, expected, "UDP FT_FILETYPE mismatch for {name}");
        }

        // Pro predicate finds both .zip (6) and .iso (7) on TCP and UDP.
        let pro_q = SearchNode::Bool(
            BoolOp::And,
            Box::new(SearchNode::Term("sample".into())),
            Box::new(SearchNode::Meta {
                tag_name: SearchTag::Id(0x03),
                value: "Pro".into(),
            }),
        );
        let mut tcp_hashes: Vec<_> =
            crate::server::search::handle_search(&state, crate::server::search::SearchRequest { tree: pro_q.clone() })
                .into_iter()
                .map(|r| r.hash)
                .collect();
        let mut udp_hashes: Vec<_> = udp_search_ranked(&state, pro_q, SearchReplyCaps::MODERN)
            .into_iter()
            .map(|r| r.hash)
            .collect();
        tcp_hashes.sort();
        udp_hashes.sort();
        assert_eq!(tcp_hashes, vec![[1u8; 16], [2u8; 16]]);
        assert_eq!(udp_hashes, tcp_hashes);
    }

    #[test]
    fn offer_to_search_file_rating_0xf7_tcp_and_udp_issue_81() {
        use crate::server::offerfiles::{handle_offerfiles, parse_offerfiles};
        use std::net::{IpAddr, Ipv4Addr};

        let build_offer = |hash: [u8; 16], size: u64, rating: Option<u8>| -> Vec<u8> {
            let mut p = Vec::new();
            p.extend_from_slice(&1u32.to_le_bytes());
            p.extend_from_slice(&hash);
            p.extend_from_slice(&SELF_COMPLETE_ID.to_le_bytes());
            p.extend_from_slice(&SELF_COMPLETE_PORT.to_le_bytes());
            let tag_count: u32 = if rating.is_some() { 3 } else { 2 };
            p.extend_from_slice(&tag_count.to_le_bytes());
            p.extend_from_slice(&[0x95, FT_FILENAME]);
            p.extend_from_slice(b"r.bin");
            p.extend_from_slice(&[0x83, FT_FILESIZE]);
            p.extend_from_slice(&(size as u32).to_le_bytes());
            if let Some(r) = rating {
                p.extend_from_slice(&[0x89, FT_FILERATING, r]);
            }
            p
        };
        let read_rating = |mut buf: &[u8]| -> Option<u32> {
            let count = u32::from_le_bytes(buf[..4].try_into().unwrap());
            buf = &buf[4..];
            crate::proto::tags::read_tag_list(&mut buf, count)
                .into_iter()
                .find(|t| t.name == TagName::Byte(FT_FILERATING))
                .and_then(|t| t.as_u32())
        };
        let read_both = |state: &ServerState, hash: [u8; 16]| -> (Option<u32>, Option<u32>) {
            let rec = state.file_slab.get_by_hash(&hash).unwrap();
            let tcp = crate::server::search::build_search_result_page(state, &[rec.clone()], false);
            let udp = udp_search_datagram(state, &rec, true);
            (
                read_rating(&tcp.payload[26..tcp.payload.len() - 1]),
                read_rating(&udp[24..]),
            )
        };

        let state = ServerState::for_test();
        let fh = [0xF7u8; 16];
        let mk_pub = |id: u8| {
            let uh = [id; 16];
            state.register_synthetic_client(
                uh,
                u32::from_le_bytes([198, 51, 100, id]),
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, id)),
                "p".into(),
                "??".into(),
                "test".into(),
                0,
            );
            state.clients.get(&uh).unwrap().clone()
        };
        let mut p1 = mk_pub(1);
        let mut p2 = mk_pub(2);
        let mut p3 = mk_pub(3);
        let mut p4 = mk_pub(4);
        let mut p5 = mk_pub(5);

        // 3 sources: votes 4 and 5 + one unrated -> 0x42E5 on both TCP and UDP.
        assert_eq!(handle_offerfiles(&state, &mut p1, parse_offerfiles(&build_offer(fh, 1000, Some(4))).unwrap()), (1, 0));
        assert_eq!(handle_offerfiles(&state, &mut p2, parse_offerfiles(&build_offer(fh, 1000, Some(5))).unwrap()), (1, 0));
        assert_eq!(handle_offerfiles(&state, &mut p3, parse_offerfiles(&build_offer(fh, 1000, None)).unwrap()), (1, 0));
        assert_eq!(read_both(&state, fh), (Some(0x42E5), Some(0x42E5)));

        // Repeat identical offer is idempotent.
        assert_eq!(handle_offerfiles(&state, &mut p1, parse_offerfiles(&build_offer(fh, 1000, Some(4))).unwrap()), (1, 0));
        assert_eq!(read_both(&state, fh), (Some(0x42E5), Some(0x42E5)));

        // Issue #89: invalid votes (6 and 0) from existing voter p1 must be
        // ignored and preserve its prior valid vote (0x42E5).
        assert_eq!(handle_offerfiles(&state, &mut p1, parse_offerfiles(&build_offer(fh, 1000, Some(6))).unwrap()), (1, 0));
        assert_eq!(handle_offerfiles(&state, &mut p1, parse_offerfiles(&build_offer(fh, 1000, Some(0))).unwrap()), (1, 0));
        assert_eq!(read_both(&state, fh), (Some(0x42E5), Some(0x42E5)));

        // Invalid votes (0 and 6) add no rating; size-mismatch offer is rejected.
        assert_eq!(handle_offerfiles(&state, &mut p4, parse_offerfiles(&build_offer(fh, 1000, Some(0))).unwrap()), (1, 0));
        assert_eq!(handle_offerfiles(&state, &mut p4, parse_offerfiles(&build_offer(fh, 1000, Some(6))).unwrap()), (1, 0));
        assert_eq!(handle_offerfiles(&state, &mut p5, parse_offerfiles(&build_offer(fh, 9999, Some(5))).unwrap()), (0, 0));
        assert_eq!(state.file_slab.rating_of_hash(&fh), Some(0x32E5)); // 2 votes / 4 live sources = 50%

        // Changed vote replaces old contribution: p1 4 -> 1 across 4 sources.
        assert_eq!(handle_offerfiles(&state, &mut p1, parse_offerfiles(&build_offer(fh, 1000, Some(1))).unwrap()), (1, 0));
        assert_eq!(read_both(&state, fh), (Some(0x3299), Some(0x3299)));

        // Republish without 0xF7 removes p1's vote; removing p2 clears the last vote.
        assert_eq!(handle_offerfiles(&state, &mut p1, parse_offerfiles(&build_offer(fh, 1000, None)).unwrap()), (1, 0));
        assert_eq!(read_both(&state, fh), (Some(0x19FF), Some(0x19FF)));
        state.remove_sources_of(&p2.user_hash);
        assert_eq!(read_both(&state, fh), (None, None));
        assert_eq!(state.file_slab.rating_report().0, 0);

        // Classic (non-NEWTAGS) TCP encoding also carries FT_FILERATING as UINT32.
        assert_eq!(handle_offerfiles(&state, &mut p1, parse_offerfiles(&build_offer(fh, 1000, Some(5))).unwrap()), (1, 0));
        let rec = state.file_slab.get_by_hash(&fh).unwrap();
        let mut pending = vec![rec.clone()];
        let legacy_frame = crate::server::search::take_search_result_page_with_caps(
            &state,
            &mut pending,
            SearchReplyCaps { new_tags: false, large_files: false },
        );
        let mut slice = &legacy_frame.payload[26..legacy_frame.payload.len() - 1];
        let tc = u32::from_le_bytes(slice[..4].try_into().unwrap());
        slice = &slice[4..];
        let ft_tag = crate::proto::tags::read_tag_list(&mut slice, tc)
            .into_iter()
            .find(|t| t.name == TagName::Byte(FT_FILERATING))
            .expect("classic TCP result must carry FT_FILERATING");
        assert!(matches!(ft_tag.value, TagValue::U32(0x21FF))); // 1/3 = 33%, 5*51 = 255
    }

    #[test]
    fn invalid_file_rating_on_reoffer_preserves_prior_vote_issue_89() {
        use crate::server::offerfiles::{handle_offerfiles, parse_offerfiles};
        use std::net::{IpAddr, Ipv4Addr};

        let build_offer = |hash: [u8; 16], rating: Option<u8>| -> Vec<u8> {
            let mut p = Vec::new();
            p.extend_from_slice(&1u32.to_le_bytes());
            p.extend_from_slice(&hash);
            p.extend_from_slice(&SELF_COMPLETE_ID.to_le_bytes());
            p.extend_from_slice(&SELF_COMPLETE_PORT.to_le_bytes());
            let tag_count: u32 = if rating.is_some() { 3 } else { 2 };
            p.extend_from_slice(&tag_count.to_le_bytes());
            p.extend_from_slice(&[0x95, FT_FILENAME]);
            p.extend_from_slice(b"r.bin");
            p.extend_from_slice(&[0x83, FT_FILESIZE]);
            p.extend_from_slice(&1000u32.to_le_bytes());
            if let Some(r) = rating {
                p.extend_from_slice(&[0x89, FT_FILERATING, r]);
            }
            p
        };
        let state = ServerState::for_test();
        let fh = [0x89u8; 16];
        let uh = [0x89u8; 16];
        state.register_synthetic_client(
            uh,
            u32::from_le_bytes([198, 51, 100, 89]),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 89)),
            "p".into(),
            "??".into(),
            "test".into(),
            0,
        );
        let mut p1 = state.clients.get(&uh).unwrap().clone();

        for (val, expected) in [
            (Some(4), Some(0x64CC)),
            (Some(4), Some(0x64CC)),
            (Some(6), Some(0x64CC)), // invalid -> ignored, keeps 4
            (Some(5), Some(0x64FF)),
            (Some(0), Some(0x64FF)), // invalid -> ignored, keeps 5
            (Some(3), Some(0x6499)),
            (None, None),            // omitted -> clears vote
        ] {
            assert_eq!(
                handle_offerfiles(&state, &mut p1, parse_offerfiles(&build_offer(fh, val)).unwrap()),
                (1, 0)
            );
            assert_eq!(state.file_slab.rating_of_hash(&fh), expected, "after val={val:?}");
        }
    }

    #[test]
    fn udp_search_handles_stop_words_and_short_terms_issue_88() {
        use crate::proto::search::{BoolOp, SearchNode};
        use std::net::{IpAddr, Ipv4Addr};

        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        for drop_unknown in [true, false] {
            let state = ServerState::for_test();
            let mut cfg = (**state.live_cfg.load()).clone();
            cfg.limits.search_drop_unknown_words = drop_unknown;
            state.live_cfg.store(Arc::new(cfg));

            for (i, name) in [
                "Sample.2.mkv",
                "Sample.3.mkv",
                "Sample.Delta.mkv",
                "Map of the Valley.mkv",
                "Map of a Valley.mkv",
                "Vitamin C guide.pdf",
                "Vitamin D guide.pdf",
            ]
            .into_iter()
            .enumerate()
            {
                let h = [(i + 1) as u8; 16];
                state.add_file_with_source(h, 1000, name.into(), (h, ip, 4662, true));
            }
            let run = |q: SearchNode| -> Vec<String> {
                let mut v: Vec<String> = udp_search_ranked(&state, q, SearchReplyCaps::MODERN)
                    .into_iter()
                    .map(|r| r.name().to_string())
                    .collect();
                v.sort();
                v
            };
            let t = |s: &str| SearchNode::Term(s.into());
            let and = |a, b| SearchNode::Bool(BoolOp::And, Box::new(a), Box::new(b));
            let or = |a, b| SearchNode::Bool(BoolOp::Or, Box::new(a), Box::new(b));

            assert_eq!(run(t("sample")), vec!["Sample.2.mkv", "Sample.3.mkv", "Sample.Delta.mkv"]);
            assert_eq!(run(t("sample 2")), vec!["Sample.2.mkv"]);
            assert_eq!(run(t(r#"sample "2""#)), vec!["Sample.2.mkv"]);
            assert_eq!(run(and(t("sample"), or(t("delta"), t("2")))), vec!["Sample.2.mkv", "Sample.Delta.mkv"]);
            assert_eq!(run(t("map of the valley")), vec!["Map of the Valley.mkv"]);
            assert_eq!(run(t("vitamin c")), vec!["Vitamin C guide.pdf"]);
            assert!(run(t("2")).is_empty());
            assert!(run(t("the")).is_empty());
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn wildcard_udp_server_preserves_queried_ipv4_on_all_direct_replies() {
        let cfg = Arc::new(crate::config::Config::minimal_test_config());
        let state = Arc::new(ServerState::for_test());
        let fh = [0x94u8; 16];
        state.add_file_with_source(
            fh,
            4096,
            "multihome_sample_file.bin".into(),
            ([0x12; 16], std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 1)), 4662, true),
        );

        let sock = Arc::new(UdpSocket::bind("0.0.0.0:0").await.unwrap());
        let pktinfo_enabled = crate::server::udp_pktinfo::enable_ipv4_pktinfo(&sock);
        assert!(pktinfo_enabled);
        let port = sock.local_addr().unwrap().port();
        let srv = UdpServer {
            cfg,
            state,
            socket: sock,
            seckey: [0x94u8; 16],
            pktinfo_enabled,
        };
        let handle = tokio::spawn(async move { srv.run().await });

        let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 2048];
        let a = std::net::Ipv4Addr::new(127, 0, 0, 1);
        let b = std::net::Ipv4Addr::new(127, 0, 0, 2);

        // Alternating status (0x96), description (0xA2), sources (0x9A), and deferred search (0x98).
        let stat_req = [PROTO_EDONKEY, OP_GLOB_SERVSTATREQ, 0x01, 0x02, 0x03, 0x04];
        let desc_req = [PROTO_EDONKEY, OP_SERVER_DESC_REQ, 0xFF, 0xF0, 0x11, 0x22];
        let mut src_req = vec![PROTO_EDONKEY, OP_GLOB_GETSOURCES];
        src_req.extend_from_slice(&fh);
        let term = b"multihome";
        let mut search_req = vec![PROTO_EDONKEY, OP_GLOB_SEARCHREQ, 0x01];
        search_req.extend_from_slice(&(term.len() as u16).to_le_bytes());
        search_req.extend_from_slice(term);

        for (name, pkt, expected_op) in [
            ("servstat", stat_req.as_slice(), OP_GLOB_SERVSTATRES),
            ("desc", desc_req.as_slice(), OP_SERVER_DESC_RES),
            ("sources", src_req.as_slice(), OP_GLOB_FOUNDSOURCES),
            ("search", search_req.as_slice(), OP_GLOB_SEARCHRES),
        ] {
            for dst in [b, a, b] {
                cli.send_to(pkt, SocketAddr::from((dst, port))).await.unwrap();
                let (n, from) = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    cli.recv_from(&mut buf),
                )
                .await
                .unwrap_or_else(|_| panic!("{name} reply timeout for {dst}"))
                .unwrap();
                assert!(n >= 2 && buf[0] == PROTO_EDONKEY && buf[1] == expected_op, "{name} bad opcode");
                assert_eq!(from.ip(), std::net::IpAddr::V4(dst), "{name} reply source mismatch");
                assert_eq!(from.port(), port, "{name} reply port mismatch");
            }
        }
        handle.abort();
    }
}

