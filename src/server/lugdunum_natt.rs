//! Lugdunum's NAT callback, as the original eserver 17.x runs it (issue #39).
//!
//! Two server-coordinated NAT-T schemes exist. This server's own (0x60-0x62,
//! `server::holepunch`) and Lugdunum's, below. aMule and emule-qt speak both;
//! with this module a client written for Lugdunum works here unchanged. The
//! two share nothing on the wire and run side by side.
//!
//! Read from Lugdunum's `nat_callback()` and its login code:
//!
//! - **Capability.** The client sets 0x1000 (SRVCAP_NATTRAVERSAL) in
//!   `CT_SERVER_FLAGS`. It gets an odd LowID, and `OP_IDCHANGE` with four
//!   more bytes: the client's TCP port as the server sees it (the source port
//!   of its connection for a LowID, its own port for a HighID). The server
//!   sets 0x1000 in its `OP_IDCHANGE` TCP flags.
//! - **Request**, UDP `0xA6`, server-key obfuscated only:
//!   `<target_id 4><requester_id 4>`. Both must be logged-in LowIDs, and the
//!   requester must send from the address of its TCP session. The source port
//!   of this datagram is the requester's UDP endpoint as the server sees it.
//! - **Forward to the target**:
//!   `<requester_ip 4><requester_udp_port 2><requester_id 4><crypt 1>`, plus
//!   the requester's user hash (16) with bit 0x80 in `crypt` when both sides
//!   support the crypt layer and one of them asks for it. `crypt` is the
//!   requester's `(CT_SERVER_FLAGS >> 9) & 7` (support, request, require). If
//!   one side requires the crypt layer and they cannot both use it, nothing
//!   is sent. It goes out as UDP `0xA7` to the target's own endpoint when the
//!   target itself sent `0xA6` less than 20 s ago (its NAT mapping to us is
//!   fresh), else as TCP `0x37` on its server connection.
//! - **The requester gets nothing back.** The target punches towards the
//!   requester's endpoint; aMule also sends the reverse `0xA6` a few seconds
//!   later, which brings the target's endpoint to the requester the same way.
//!
//! Two things here are stricter than Lugdunum, and neither costs a client
//! that speaks the protocol anything:
//! - The target must have set 0x1000 at login. Lugdunum forwards to any
//!   LowID, so a stock client got an opcode it does not know.
//! - Requests are rate limited per requester (a burst of 10, then one a
//!   second); aMule itself sends at most 20 a minute per server.
//!
//! **Cross-server (issues #40, #68).** A client logged in to another server can
//! reach a target logged in here: it learns the target's server and LowID
//! from source exchange, takes this server's UDP key from the status ping
//! and sends `0xA6` `<target_id><0>[<crypt 1>[<hash 16>]]`, obfuscated. Requester
//! id 0 marks it foreign. The key is `IPObfuscate(secret, sender IP)`, so a
//! datagram that decodes proves the sender's IP; its source port is the
//! requester's endpoint. When the target has the extension (`0x100000`) and the
//! request carries the optional requester user hash (25+ bytes total), the wake
//! (`0x37` or `0xA7`) includes that hash with bit `0x80` set in `crypt` under
//! the same rule as a same-server forward (both sides support the crypt layer
//! and one asks for it); otherwise the wake stays 11 bytes with no hash. For a
//! target with the extension a required crypt layer on either side only needs
//! support on the other, since the requester dials with the target's hash
//! from the `0xA7` (0.9.87) and the target gets the requester's hash when
//! provided (issue #68). A target with
//! the extension (0x100000) answers with `0x9F`; the requester then gets
//! `0xA7` `<target_ip><target_udp_port><target_id><crypt><hash>` by UDP,
//! obfuscated, from the port it wrote to; without that `0x9F` within 3 s,
//! the same with the port the server has. Nothing else is ever answered, so
//! an unknown or unsuitable target is indistinguishable from a lost
//! datagram. Without a session to kick, the limits sit on the source IP: a
//! burst of 10 then one a second, at most 60 different targets in 10
//! minutes, and at most 6 foreign wake-ups a minute per target.

use crate::proto::Frame;
use crate::state::{ClientHandle, ServerState};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

/// Client capability in `CT_SERVER_FLAGS`, and this server's flag in the
/// `OP_IDCHANGE` TCP flags: Lugdunum's NAT callback. (Not IPv6: some clients
/// once sent this bit for that; this server keys IPv6 on `CT_MOD_IP_V6`.)
pub const SRVCAP_NATTRAVERSAL: u32 = 0x1000;
/// Client to server, UDP: the request.
pub const OP_NAT_CALLBACK_REQUEST: u8 = 0xA6;
/// Server to target, UDP: the forward, when the target's endpoint is fresh.
pub const OP_NAT_CALLBACK_UDP: u8 = 0xA7;
/// Server to target, TCP: the forward otherwise.
pub const OP_NAT_CALLBACK_TCP: u8 = 0x37;

/// Lugdunum answers by UDP only when the target sent `0xA6` within this long
/// (its test is "more than 19 s ago: use TCP").
const UDP_FRESH: Duration = Duration::from_secs(20);
/// How long a requester's endpoint is kept, for the sweep.
pub const SEEN_TTL: Duration = Duration::from_secs(120);

/// Cross-server requests (issue #40): how many different targets one source
/// IP may name in `FOREIGN_TARGET_WINDOW`. A downloader has a handful of LowID
/// sources on one server; a sweep over LowIDs hits this within a minute.
pub const FOREIGN_MAX_TARGETS: usize = 60;
pub const FOREIGN_TARGET_WINDOW: Duration = Duration::from_secs(600);
/// Foreign wake-ups one target may get a minute.
pub const FOREIGN_WAKES_PER_MIN: usize = 6;
/// `peer_id` placed in the 54-byte `0x61` wake sent to a target on a
/// cross-server IPv6 NAT callback (issue #70). Chosen so clients never match
/// it to an in-flight `0x60` request of their own (eMuleQt may match ID `0`).
pub const FOREIGN_V6_PEER_ID: u32 = u32::MAX;

/// One foreign requester (by source IP, or masked `/64` for IPv6): its
/// allowance and the targets it named recently.
pub struct ForeignSource {
    bucket: crate::admission::TokenBucket,
    targets: HashMap<u32, Instant>,
    last: Instant,
}

impl ForeignSource {
    /// Nothing left to remember: the sweep may drop it.
    pub fn idle(&self) -> bool {
        self.last.elapsed() >= FOREIGN_TARGET_WINDOW
    }
}

/// Distinct targets named by an IPv6 `/48` prefix in `FOREIGN_TARGET_WINDOW`
/// (issue #70), so a LowID sweep cannot reset its budget by rotating `/64`s.
pub struct ForeignTargetWindow {
    targets: HashMap<u32, Instant>,
    last: Instant,
}

impl ForeignTargetWindow {
    /// Nothing left to remember: the sweep may drop it.
    pub fn idle(&self) -> bool {
        self.last.elapsed() >= FOREIGN_TARGET_WINDOW
    }
}

/// The answer a foreign requester is owed once the target has sent its
/// `0x9F` (or the wait is over, or immediately on IPv6 where `natt_udp6` is
/// already fresh). The caller waits on `rx` when `Some`, then sends
/// `answer_packet` / `answer_packet_v6` to `to`.
pub struct ForeignAnswer {
    pub rx: Option<tokio::sync::oneshot::Receiver<()>>,
    pub target: [u8; 16],
    pub to: SocketAddr,
    pub obf: (u32, u8),
    pub local_port: u16,
    pub requester_crypt: u8,
    /// One wait per (requester address, target), within the shared retry
    /// pool; released when the answer is sent.
    pub guards: (crate::admission::RetryKey, tokio::sync::OwnedSemaphorePermit),
}

impl std::fmt::Debug for ForeignAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForeignAnswer")
            .field("to", &self.to)
            .field("local_port", &self.local_port)
            .field("requester_crypt", &self.requester_crypt)
            .finish()
    }
}

/// A client's last `0xA6`: where it came from, how to answer it, and its
/// request allowance.
pub struct Seen {
    pub at: Instant,
    pub addr: SocketAddr,
    /// Key and formula the request was decoded with, to encode a `0xA7`.
    pub obf: (u32, u8),
    /// Our UDP port it arrived on: a reply must leave from it.
    pub local_port: u16,
    /// False once the session ends or is replaced, so an earlier session's
    /// UDP endpoint is never reused for a replacement while preserving the
    /// rate-limit bucket.
    pub udp_fresh: bool,
    bucket: crate::admission::TokenBucket,
}

/// Drop the cached UDP delivery endpoint for `user_hash` when its session
/// ends or is replaced, while preserving the rate-limit bucket.
pub fn clear_endpoint(state: &ServerState, user_hash: &[u8; 16]) {
    if let Some(mut s) = state.lugdunum_natt_seen.get_mut(user_hash) {
        s.udp_fresh = false;
    }
}

/// Why a request was not forwarded. Counted, never answered: Lugdunum sends
/// the requester nothing either way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    Disabled,
    NotObfuscated,
    Short,
    UnknownRequester,
    RequesterHighId,
    WrongAddress,
    RateLimited,
    SameClient,
    UnknownTarget,
    TargetHighId,
    TargetNotCapable,
    TargetGone,
    CryptMismatch,
    ForeignDisabled,
    ForeignRateLimited,
    ForeignTooManyTargets,
    ForeignTargetLimited,
    TargetNoIpv6,
}

impl Refused {
    pub fn stat_key(self) -> &'static str {
        match self {
            Refused::Disabled => "natcb_disabled",
            Refused::NotObfuscated => "natcb_not_obfuscated",
            Refused::Short => "natcb_short",
            Refused::UnknownRequester => "natcb_unknown_requester",
            Refused::RequesterHighId => "natcb_requester_highid",
            Refused::WrongAddress => "natcb_wrong_address",
            Refused::RateLimited => "natcb_rate_limited",
            Refused::SameClient => "natcb_same_client",
            Refused::UnknownTarget => "natcb_unknown_target",
            Refused::TargetHighId => "natcb_target_highid",
            Refused::TargetNotCapable => "natcb_target_not_capable",
            Refused::TargetGone => "natcb_target_gone",
            Refused::CryptMismatch => "natcb_crypt_mismatch",
            Refused::ForeignDisabled => "natcb_foreign_disabled",
            Refused::ForeignRateLimited => "natcb_foreign_rate_limited",
            Refused::ForeignTooManyTargets => "natcb_foreign_too_many_targets",
            Refused::ForeignTargetLimited => "natcb_foreign_target_limited",
            Refused::TargetNoIpv6 => "natcb_target_no_ipv6",
        }
    }
}

/// What to send.
#[derive(Debug)]
pub enum Forward {
    /// `0x37` to the client with this user hash.
    Tcp { target: [u8; 16], frame: Frame },
    /// `[0xE3][0xA7]…` to `addr`, obfuscated with `obf`, from our `local_port`.
    Udp {
        addr: SocketAddr,
        obf: (u32, u8),
        local_port: u16,
        packet: Vec<u8>,
    },
}

fn v4(ip: IpAddr) -> Option<std::net::Ipv4Addr> {
    match ip {
        IpAddr::V4(a) => Some(a),
        IpAddr::V6(a) => a.to_ipv4_mapped(),
    }
}

fn mask_v6_64(ip: std::net::Ipv6Addr) -> std::net::Ipv6Addr {
    let o = ip.octets();
    std::net::Ipv6Addr::from([
        o[0], o[1], o[2], o[3], o[4], o[5], o[6], o[7], 0, 0, 0, 0, 0, 0, 0, 0,
    ])
}

fn prefix_v6_48(ip: std::net::Ipv6Addr) -> [u8; 6] {
    let o = ip.octets();
    [o[0], o[1], o[2], o[3], o[4], o[5]]
}

/// `(CT_SERVER_FLAGS >> 9) & 7`: bit 0 supports the crypt layer, bit 1
/// requests it, bit 2 requires it. Lugdunum's `c_osetting`.
pub fn crypt_setting(server_flags: u32) -> u8 {
    ((server_flags >> 9) & 7) as u8
}

/// The forward body for `req`, or None when one side requires the crypt
/// layer and the two cannot use it.
pub fn forward_body(
    req: &ClientHandle,
    req_addr: SocketAddr,
    target_flags: u32,
) -> Option<Vec<u8>> {
    // ID 0 marks a foreign request (issue #40); a same-server forward never
    // carries it. LowIDs start at 1, so this is a guard, not a case.
    if req.assigned_id == 0 {
        return None;
    }
    let ip = v4(req.ip)?;
    body(
        ip,
        req_addr.port(),
        req.assigned_id,
        crypt_setting(req.server_flags),
        Some(&req.user_hash),
        crypt_setting(target_flags),
    )
}

/// `<ip><port><id><crypt>[<hash>]` describing the peer `ip`, whose crypt
/// setting is `own`, for a reader whose setting is `other`. The hash rides
/// along (and 0x80 in `crypt`) when both support the crypt layer and one
/// asks for it, if it is known; None when one side requires the layer and
/// the pair cannot use it.
fn body(ip: Ipv4Addr, port: u16, id: u32, own: u8, hash: Option<&[u8; 16]>, other: u8) -> Option<Vec<u8>> {
    let both = own & other & 1 != 0;
    let asked = (own | other) & 2 != 0;
    let with_hash = both && asked && hash.is_some();
    if !with_hash && (own | other) & 4 != 0 {
        return None;
    }
    let mut b = Vec::with_capacity(27);
    b.extend_from_slice(&ip.octets());
    b.extend_from_slice(&port.to_le_bytes());
    b.extend_from_slice(&id.to_le_bytes());
    match hash.filter(|_| with_hash) {
        Some(h) => {
            b.push(own | 0x80);
            b.extend_from_slice(h);
        }
        None => b.push(own),
    }
    Some(b)
}

/// Can two crypt settings meet? A side that requires the layer needs the
/// other to support it.
pub fn crypt_compatible(a: u8, b: u8) -> bool {
    !((a & 4 != 0 && b & 1 == 0) || (b & 4 != 0 && a & 1 == 0))
}

/// The wake-up body for a foreign request to a target with the extension when
/// the requester sent no user hash: `<ip><port><id 0><crypt>`, no hash, the
/// requester's setting as it sent it.
fn wake_body(ip: Ipv4Addr, port: u16, id: u32, crypt: u8) -> Vec<u8> {
    let mut b = Vec::with_capacity(11);
    b.extend_from_slice(&ip.octets());
    b.extend_from_slice(&port.to_le_bytes());
    b.extend_from_slice(&id.to_le_bytes());
    b.push(crypt);
    b
}

/// The cross-server path is offered: it builds on the extension.
pub fn foreign_enabled(cfg: &crate::config::Config) -> bool {
    cfg.network.holepunch_foreign && crate::server::holepunch::extension_enabled(cfg)
}

/// A `0xA6` of either kind: requester id 0 is a client logged in elsewhere
/// (issue #40), anything else one logged in here.
pub fn handle(
    state: &ServerState,
    payload: &[u8],
    peer: SocketAddr,
    obf: Option<(u32, u8)>,
    local_port: u16,
) -> Result<(Forward, Option<ForeignAnswer>), Refused> {
    if payload.len() >= 8 && payload[4..8] == [0; 4] {
        crate::server::holepunch::count(state, "foreign_natcb_requests");
        handle_foreign(state, payload, peer, obf, local_port)
    } else {
        crate::server::holepunch::count(state, "natcbx_requests");
        handle_request(state, payload, peer, obf, local_port).map(|f| (f, None))
    }
}

/// The forward of `body` to `target`: by UDP when the target asked for a
/// callback itself just now, else by TCP.
fn deliver(state: &ServerState, target: &ClientHandle, body: Vec<u8>) -> Forward {
    let fresh = state
        .lugdunum_natt_seen
        .get(&target.user_hash)
        .filter(|s| s.udp_fresh && s.at.elapsed() < UDP_FRESH && v4(s.addr.ip()) == v4(target.ip))
        .map(|s| (s.addr, s.obf, s.local_port));
    match fresh {
        Some((addr, obf, local_port)) => {
            let mut packet = Vec::with_capacity(2 + body.len());
            packet.push(0xE3);
            packet.push(OP_NAT_CALLBACK_UDP);
            packet.extend_from_slice(&body);
            Forward::Udp {
                addr,
                obf,
                local_port,
                packet,
            }
        }
        None => Forward::Tcp {
            target: target.user_hash,
            frame: Frame::new(OP_NAT_CALLBACK_TCP, body),
        },
    }
}

/// A `0xA6` from a client not logged in here (requester id 0, issue #40).
pub fn handle_foreign(
    state: &ServerState,
    payload: &[u8],
    peer: SocketAddr,
    obf: Option<(u32, u8)>,
    local_port: u16,
) -> Result<(Forward, Option<ForeignAnswer>), Refused> {
    let cfg = state.live_cfg.load();
    if !cfg.network.lugdunum_natt {
        return Err(Refused::Disabled);
    }
    if !foreign_enabled(&cfg) {
        return Err(Refused::ForeignDisabled);
    }
    let Some(obf) = obf else {
        return Err(Refused::NotObfuscated);
    };
    if payload.len() < 8 {
        return Err(Refused::Short);
    }
    let target_id = u32::from_le_bytes(payload[0..4].try_into().unwrap());
    let requester_crypt = payload.get(8).map_or(0, |b| b & 7);
    let requester_hash: Option<[u8; 16]> =
        (payload.len() >= 25).then(|| payload[9..25].try_into().unwrap());
    let Some(ip) = v4(peer.ip()) else {
        return handle_foreign_v6(state, payload, peer, obf, local_port);
    };
    let now = Instant::now();
    {
        let mut src = state
            .natcb_foreign_sources
            .entry(IpAddr::V4(ip))
            .or_insert_with(|| ForeignSource {
                bucket: crate::admission::TokenBucket::new(1, 10, now),
                targets: HashMap::new(),
                last: now,
            });
        src.last = now;
        if !src.bucket.take(1, now) {
            return Err(Refused::ForeignRateLimited);
        }
        // Every target id named counts, known or not: a sweep finds out
        // nothing either way, and is stopped all the same.
        src.targets.retain(|_, t| t.elapsed() < FOREIGN_TARGET_WINDOW);
        if !src.targets.contains_key(&target_id) && src.targets.len() >= FOREIGN_MAX_TARGETS {
            return Err(Refused::ForeignTooManyTargets);
        }
        src.targets.insert(target_id, now);
    }
    let target = state
        .client_by_assigned_id(target_id)
        .ok_or(Refused::UnknownTarget)?;
    if target.is_high_id {
        return Err(Refused::TargetHighId);
    }
    if target.server_flags & SRVCAP_NATTRAVERSAL == 0 {
        return Err(Refused::TargetNotCapable);
    }
    if !target.is_alive() {
        return Err(Refused::TargetGone);
    }
    let target_crypt = crypt_setting(target.server_flags);
    let extension = crate::server::holepunch::has_extension(state, target.server_flags);
    let body = if extension {
        // The requester dials (issue #40), and the 0xA7 always gives it the
        // target's hash: it can obfuscate its first datagram with it, and an
        // obfuscated uTP dial opens with a key frame the target answers
        // without knowing the requester. So "requires" on either side is
        // fine as long as the other side supports the layer (got3nks).
        if !crypt_compatible(requester_crypt, target_crypt) {
            return Err(Refused::CryptMismatch);
        }
        // When the requester includes its user hash (issue #68), forward it
        // under the same rule as a same-server callback; without it, keep
        // wake_body() so a pair where one side requires the layer is not
        // refused.
        match requester_hash {
            Some(hash) => body(ip, peer.port(), 0, requester_crypt, Some(&hash), target_crypt)
                .ok_or(Refused::CryptMismatch)?,
            None => wake_body(ip, peer.port(), 0, requester_crypt),
        }
    } else {
        // A Lugdunum-only target dials the requester itself, with no hash
        // to obfuscate with: a required layer stops it, as before.
        body(ip, peer.port(), 0, requester_crypt, None, target_crypt)
            .ok_or(Refused::CryptMismatch)?
    };
    {
        let mut w = state.natcb_foreign_wakes.entry(target.user_hash).or_default();
        while w.front().is_some_and(|t| t.elapsed() >= Duration::from_secs(60)) {
            w.pop_front();
        }
        if w.len() >= FOREIGN_WAKES_PER_MIN {
            return Err(Refused::ForeignTargetLimited);
        }
        w.push_back(now);
    }
    // The requester's answer, when the target can give one: a target with
    // the extension sends 0x9F on the 0x37. Listen before it is woken.
    crate::server::holepunch::count(
        state,
        if extension {
            "natcbx_foreign_target_extension"
        } else {
            "natcbx_foreign_target_lugdunum_only"
        },
    );
    let answer = if extension {
        let mut pseudo = [0xFFu8; 16];
        pseudo[..4].copy_from_slice(&ip.octets());
        pseudo[4..6].copy_from_slice(&peer.port().to_le_bytes());
        match state.admission.try_retry(pseudo, target_id) {
            Ok(guards) => {
                let (tx, rx) = tokio::sync::oneshot::channel();
                state
                    .natt_keepalive_waiters
                    .entry(target.user_hash)
                    .or_default()
                    .push(tx);
                Some(ForeignAnswer {
                    rx: Some(rx),
                    target: target.user_hash,
                    to: peer,
                    obf,
                    local_port,
                    requester_crypt,
                    guards,
                })
            }
            // One already waits for this pair, or the pool is full: the
            // target is still woken; the answer comes from the one waiting.
            Err(_) => None,
        }
    } else {
        None
    };
    Ok((deliver(state, &target, body), answer))
}

/// Cross-server NAT callback over IPv6 (issue #70).
///
/// Requester hash is mandatory (`len >= 25`). Rate-limits per `/64` prefix in
/// `natcb_foreign_sources` and caps distinct targets per `/48` prefix in
/// `natcb_foreign_targets_v6` (while sharing the per-target wake cap with IPv4).
/// Wakes the target with the existing 54-byte `OP_LOWID_HOLEPUNCH_INFO` (`0x61`)
/// using `role = 1`, `peer_id = FOREIGN_V6_PEER_ID` (`0xFFFFFFFF`), zeroed IPv4
/// fields, and the requester's IPv6 endpoint — no new login bit or `0x37` form
/// is required, and because the target already has a fresh `natt_udp6`, the
/// caller sends the 45-byte `0xA7` answer immediately (`rx: None`).
fn handle_foreign_v6(
    state: &ServerState,
    payload: &[u8],
    peer: SocketAddr,
    obf: (u32, u8),
    local_port: u16,
) -> Result<(Forward, Option<ForeignAnswer>), Refused> {
    let IpAddr::V6(req_v6) = peer.ip() else {
        return Err(Refused::WrongAddress);
    };
    if peer.port() == 0 {
        return Err(Refused::WrongAddress);
    }
    crate::server::holepunch::count(state, "foreign_natcb_v6_requests");
    if payload.len() < 25 {
        return Err(Refused::Short);
    }
    let target_id = u32::from_le_bytes(payload[0..4].try_into().unwrap());
    let requester_crypt = payload[8] & 7;
    let requester_hash: [u8; 16] = payload[9..25].try_into().unwrap();
    let now = Instant::now();
    {
        let rate_key = IpAddr::V6(mask_v6_64(req_v6));
        let mut src = state
            .natcb_foreign_sources
            .entry(rate_key)
            .or_insert_with(|| ForeignSource {
                bucket: crate::admission::TokenBucket::new(1, 10, now),
                targets: HashMap::new(),
                last: now,
            });
        src.last = now;
        if !src.bucket.take(1, now) {
            return Err(Refused::ForeignRateLimited);
        }
    }
    {
        let sweep_key = prefix_v6_48(req_v6);
        let mut win = state
            .natcb_foreign_targets_v6
            .entry(sweep_key)
            .or_insert_with(|| ForeignTargetWindow {
                targets: HashMap::new(),
                last: now,
            });
        win.last = now;
        win.targets
            .retain(|_, t| t.elapsed() < FOREIGN_TARGET_WINDOW);
        if !win.targets.contains_key(&target_id) && win.targets.len() >= FOREIGN_MAX_TARGETS {
            return Err(Refused::ForeignTooManyTargets);
        }
        win.targets.insert(target_id, now);
    }
    let target = state
        .client_by_assigned_id(target_id)
        .ok_or(Refused::UnknownTarget)?;
    if target.is_high_id {
        return Err(Refused::TargetHighId);
    }
    if !target.is_alive() {
        return Err(Refused::TargetGone);
    }
    // A target with a fresh `natt_udp6` already speaks IPv6 proof `0x9F` and
    // accepts the 54-byte `0x61` hole-punch info frame (issue #69).
    if crate::server::holepunch::observed_udp6(state, &target.user_hash).is_none() {
        return Err(Refused::TargetNoIpv6);
    }
    if !crypt_compatible(requester_crypt, crypt_setting(target.server_flags)) {
        return Err(Refused::CryptMismatch);
    }
    {
        let mut w = state.natcb_foreign_wakes.entry(target.user_hash).or_default();
        while w.front().is_some_and(|t| t.elapsed() >= Duration::from_secs(60)) {
            w.pop_front();
        }
        if w.len() >= FOREIGN_WAKES_PER_MIN {
            return Err(Refused::ForeignTargetLimited);
        }
        w.push_back(now);
    }
    let target_natt_ip =
        crate::server::holepunch::natt_ip(state, &target.user_hash, target.ip);
    let target_own =
        crate::server::holepunch::own_udp_endpoint(state, &target.user_hash, target_natt_ip);
    let wake_frame = crate::server::holepunch::build_info(
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        0,
        0,
        &requester_hash,
        1,
        FOREIGN_V6_PEER_ID,
        Some(requester_crypt),
        target_own,
        Some((req_v6, peer.port())),
    );
    let mut pseudo = req_v6.octets();
    pseudo[14] ^= peer.port() as u8;
    pseudo[15] ^= (peer.port() >> 8) as u8;
    let answer = state
        .admission
        .try_retry(pseudo, target_id)
        .ok()
        .map(|guards| ForeignAnswer {
            rx: None,
            target: target.user_hash,
            to: peer,
            obf,
            local_port,
            requester_crypt,
            guards,
        });
    Ok((
        Forward::Tcp {
            target: target.user_hash,
            frame: wake_frame,
        },
        answer,
    ))
}

/// `[0xE3][0xA7]<0 4><0 2><target_id 4><crypt 1><hash 16><target_ip6 16><target_udp6 2 LE>`
/// (47 bytes total: 2-byte header + 45-byte body) for a foreign IPv6 requester
/// (issue #70). `None` when the target is gone, HighID, lacks a fresh
/// `natt_udp6`, or has incompatible crypt settings.
pub fn answer_packet_v6(
    state: &ServerState,
    target: &[u8; 16],
    requester_crypt: u8,
) -> Option<Vec<u8>> {
    let t = state.clients.get(target).map(|c| c.clone())?;
    if !t.is_alive() || t.is_high_id {
        return None;
    }
    let (t_ip6, t_udp6) = crate::server::holepunch::observed_udp6(state, &t.user_hash)?;
    let target_crypt = crypt_setting(t.server_flags);
    if !crypt_compatible(requester_crypt, target_crypt) {
        return None;
    }
    let both = (target_crypt & requester_crypt & 1) != 0;
    let asked = ((target_crypt | requester_crypt) & 2) != 0;
    let crypt_byte = if both && asked {
        target_crypt | 0x80
    } else {
        target_crypt
    };
    let mut packet = Vec::with_capacity(2 + 45);
    packet.push(0xE3);
    packet.push(OP_NAT_CALLBACK_UDP);
    packet.extend_from_slice(&0u32.to_le_bytes());
    packet.extend_from_slice(&0u16.to_le_bytes());
    packet.extend_from_slice(&t.assigned_id.to_le_bytes());
    packet.push(crypt_byte);
    packet.extend_from_slice(&t.user_hash);
    packet.extend_from_slice(&t_ip6.octets());
    packet.extend_from_slice(&t_udp6.to_le_bytes());
    Some(packet)
}

/// `[0xE3][0xA7]<target_ip><target_udp_port><target_id><crypt><hash>` for a
/// foreign requester, with the best port the server has for the target now.
/// Always 27 bytes of body: the requester dials and needs the hash. None
/// when the target has gone or has no UDP port.
pub fn answer_packet(state: &ServerState, target: &[u8; 16], requester_crypt: u8) -> Option<Vec<u8>> {
    let t = state.clients.get(target).map(|c| c.clone())?;
    if !t.is_alive() || t.is_high_id {
        return None;
    }
    let t_ip = crate::server::holepunch::natt_ip(state, &t.user_hash, t.ip);
    let ip = v4(t_ip)?;
    let port = crate::server::holepunch::observed_udp_port(state, &t.user_hash, t_ip, t.udp_port);
    if port == 0 {
        return None;
    }
    let mut b = body(
        ip,
        port,
        t.assigned_id,
        crypt_setting(t.server_flags),
        Some(&t.user_hash),
        requester_crypt,
    )?;
    // The requester dials (issue #40), and its first QUIC Initial is
    // obfuscated with the target's hash: it always gets the hash here. 0x80
    // in `crypt` keeps Lugdunum's meaning, "use the crypt layer".
    if b.len() == 11 {
        b.extend_from_slice(&t.user_hash);
    }
    let mut packet = Vec::with_capacity(2 + b.len());
    packet.push(0xE3);
    packet.push(OP_NAT_CALLBACK_UDP);
    packet.extend_from_slice(&b);
    Some(packet)
}

/// Handle a `0xA6` from `peer`. `obf` is the key the datagram was decoded
/// with (None: it came in the clear), `local_port` our port it arrived on.
pub fn handle_request(
    state: &ServerState,
    payload: &[u8],
    peer: SocketAddr,
    obf: Option<(u32, u8)>,
    local_port: u16,
) -> Result<Forward, Refused> {
    if !state.live_cfg.load().network.lugdunum_natt {
        return Err(Refused::Disabled);
    }
    let Some(obf) = obf else {
        return Err(Refused::NotObfuscated);
    };
    if payload.len() < 8 {
        return Err(Refused::Short);
    }
    let target_id = u32::from_le_bytes(payload[0..4].try_into().unwrap());
    let requester_id = u32::from_le_bytes(payload[4..8].try_into().unwrap());

    let req = state
        .client_by_assigned_id(requester_id)
        .ok_or(Refused::UnknownRequester)?;
    if req.is_high_id {
        return Err(Refused::RequesterHighId);
    }
    if v4(req.ip).is_none() || v4(req.ip) != v4(peer.ip()) {
        return Err(Refused::WrongAddress);
    }
    // Record the requester's endpoint (for a reverse request towards it)
    // and charge its allowance.
    {
        let now = Instant::now();
        let mut e = state
            .lugdunum_natt_seen
            .entry(req.user_hash)
            .or_insert_with(|| Seen {
                at: now,
                addr: peer,
                obf,
                local_port,
                udp_fresh: true,
                bucket: crate::admission::TokenBucket::new(1, 10, now),
            });
        e.at = now;
        e.addr = peer;
        e.obf = obf;
        e.local_port = local_port;
        e.udp_fresh = true;
        if !e.bucket.take(1, now) {
            return Err(Refused::RateLimited);
        }
    }
    if target_id == requester_id {
        return Err(Refused::SameClient);
    }
    let target = state
        .client_by_assigned_id(target_id)
        .ok_or(Refused::UnknownTarget)?;
    if target.is_high_id {
        return Err(Refused::TargetHighId);
    }
    if target.server_flags & SRVCAP_NATTRAVERSAL == 0 {
        // NAT-T analysis: requesters that ignore the parity rule ask for even
        // LowIDs, which never set 0x1000 here.
        crate::server::holepunch::count(
            state,
            if target_id & 1 == 0 {
                "natcbx_not_capable_even_target"
            } else {
                "natcbx_not_capable_odd_target"
            },
        );
        crate::server::holepunch::count(
            state,
            &format!("natcbx_not_capable_from_sw:{}", crate::server::holepunch::sw_family(state, &req.user_hash)),
        );
        return Err(Refused::TargetNotCapable);
    }
    if !target.is_alive() {
        return Err(Refused::TargetGone);
    }
    let body = forward_body(&req, peer, target.server_flags).ok_or(Refused::CryptMismatch)?;
    crate::server::holepunch::count(
        state,
        &format!("natcbx_forward_from_sw:{}", crate::server::holepunch::sw_family(state, &req.user_hash)),
    );
    Ok(deliver(state, &target, body))
}

/// LowID parity, as Lugdunum hands them out: odd for a client that set
/// 0x1000, so a peer can tell from a source's id alone that the callback is
/// worth asking for. Lugdunum gives the others whatever comes next; here they
/// get even ids, so an odd id always means a capable client.
pub fn wants_odd_low_id(state: &ServerState, server_flags: u32) -> bool {
    state.live_cfg.load().network.lugdunum_natt && server_flags & SRVCAP_NATTRAVERSAL != 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn st() -> ServerState {
        ServerState::for_test()
    }

    /// Register a LowID client at `ip` with `flags`, returning its receiver.
    fn client(
        s: &ServerState,
        hash: u8,
        id: u32,
        ip: [u8; 4],
        flags: u32,
    ) -> tokio::sync::mpsc::Receiver<Frame> {
        let rx =
            s.register_test_client_at([hash; 16], id, false, 0, IpAddr::V4(Ipv4Addr::from(ip)));
        s.clients.get_mut(&[hash; 16]).unwrap().server_flags = flags;
        rx
    }

    const NATT: u32 = SRVCAP_NATTRAVERSAL;
    const KEY: Option<(u32, u8)> = Some((0x1234_5678, 1));

    fn req(target: u32, requester: u32) -> Vec<u8> {
        let mut p = target.to_le_bytes().to_vec();
        p.extend_from_slice(&requester.to_le_bytes());
        p
    }

    #[test]
    fn a_request_is_forwarded_to_the_target_by_tcp() {
        let s = st();
        let _a = client(&s, 0xA, 11, [5, 6, 7, 8], NATT);
        let _b = client(&s, 0xB, 13, [9, 9, 9, 9], NATT);
        let peer: SocketAddr = "5.6.7.8:40000".parse().unwrap();
        let f = handle_request(&s, &req(13, 11), peer, KEY, 6086).unwrap();
        let Forward::Tcp { target, frame } = f else {
            panic!("{f:?}")
        };
        assert_eq!(target, [0xB; 16]);
        assert_eq!(frame.opcode, 0x37);
        // ip, port 40000 LE, requester id 11, crypt 0: Lugdunum's 11 bytes.
        assert_eq!(frame.payload, vec![5, 6, 7, 8, 0x40, 0x9C, 11, 0, 0, 0, 0]);
    }

    #[test]
    fn the_hash_rides_along_when_both_use_the_crypt_layer() {
        let s = st();
        // 0x200 supports, 0x400 requests.
        let _a = client(&s, 0xA, 11, [5, 6, 7, 8], NATT | 0x600);
        let _b = client(&s, 0xB, 13, [9, 9, 9, 9], NATT | 0x200);
        let peer: SocketAddr = "5.6.7.8:40000".parse().unwrap();
        let Forward::Tcp { frame, .. } = handle_request(&s, &req(13, 11), peer, KEY, 6086).unwrap()
        else {
            panic!()
        };
        assert_eq!(frame.payload.len(), 27);
        assert_eq!(frame.payload[10], 0x03 | 0x80);
        assert_eq!(&frame.payload[11..27], &[0xA; 16]);
    }

    #[test]
    fn a_required_crypt_layer_the_other_side_lacks_stops_it() {
        let s = st();
        let _a = client(&s, 0xA, 11, [5, 6, 7, 8], NATT | 0xE00); // requires
        let _b = client(&s, 0xB, 13, [9, 9, 9, 9], NATT); // no crypt
        let peer: SocketAddr = "5.6.7.8:40000".parse().unwrap();
        assert_eq!(
            handle_request(&s, &req(13, 11), peer, KEY, 6086).unwrap_err(),
            Refused::CryptMismatch
        );
    }

    #[test]
    fn the_rules_lugdunum_applies_and_ours() {
        let s = st();
        let _a = client(&s, 0xA, 11, [5, 6, 7, 8], NATT);
        let _b = client(&s, 0xB, 13, [9, 9, 9, 9], NATT);
        let _c = client(&s, 0xC, 14, [8, 8, 8, 8], 0); // stock client
        let peer: SocketAddr = "5.6.7.8:40000".parse().unwrap();
        assert_eq!(
            handle_request(&s, &req(13, 11), peer, None, 6086).unwrap_err(),
            Refused::NotObfuscated
        );
        assert_eq!(
            handle_request(&s, &[1, 2, 3], peer, KEY, 6086).unwrap_err(),
            Refused::Short
        );
        let elsewhere: SocketAddr = "1.1.1.1:40000".parse().unwrap();
        assert_eq!(
            handle_request(&s, &req(13, 11), elsewhere, KEY, 6086).unwrap_err(),
            Refused::WrongAddress
        );
        assert_eq!(
            handle_request(&s, &req(14, 11), peer, KEY, 6086).unwrap_err(),
            Refused::TargetNotCapable
        );
        assert_eq!(
            handle_request(&s, &req(99, 11), peer, KEY, 6086).unwrap_err(),
            Refused::UnknownTarget
        );
        assert_eq!(
            handle_request(&s, &req(11, 11), peer, KEY, 6086).unwrap_err(),
            Refused::SameClient
        );
        let mut cfg = (**s.live_cfg.load()).clone();
        cfg.network.lugdunum_natt = false;
        s.live_cfg.store(std::sync::Arc::new(cfg));
        assert_eq!(
            handle_request(&s, &req(13, 11), peer, KEY, 6086).unwrap_err(),
            Refused::Disabled
        );
    }

    #[test]
    fn a_target_that_asked_just_now_is_answered_by_udp() {
        let s = st();
        let _a = client(&s, 0xA, 11, [5, 6, 7, 8], NATT);
        let _b = client(&s, 0xB, 13, [9, 9, 9, 9], NATT);
        // B asks for A first (B's endpoint becomes fresh)…
        let b_peer: SocketAddr = "9.9.9.9:50000".parse().unwrap();
        handle_request(&s, &req(11, 13), b_peer, Some((7, 1)), 6090).unwrap();
        // …then A's reverse request reaches B over UDP, from the port B used.
        let a_peer: SocketAddr = "5.6.7.8:40000".parse().unwrap();
        let f = handle_request(&s, &req(13, 11), a_peer, KEY, 6086).unwrap();
        let Forward::Udp {
            addr,
            obf,
            local_port,
            packet,
        } = f
        else {
            panic!("{f:?}")
        };
        assert_eq!((addr, obf, local_port), (b_peer, (7, 1), 6090));
        assert_eq!(&packet[..2], &[0xE3, 0xA7]);
        assert_eq!(&packet[2..], &[5, 6, 7, 8, 0x40, 0x9C, 11, 0, 0, 0, 0]);
    }

    fn foreign(target: u32) -> Vec<u8> {
        req(target, 0)
    }

    const EXT: u32 = crate::proto::opcodes::SRVFLG_HOLEPUNCH_EXT | NATT;

    /// Issue #40: a client logged in elsewhere wakes a target here; the
    /// target gets Lugdunum's 0x37 with requester id 0 and no hash.
    #[test]
    fn a_foreign_request_wakes_the_target() {
        let s = st();
        let _b = client(&s, 0xB, 13, [9, 9, 9, 9], NATT | 0x600);
        let peer: SocketAddr = "5.6.7.8:40000".parse().unwrap();
        let mut p = foreign(13);
        p.push(0x03); // the requester supports and requests the crypt layer
        let (f, answer) = handle(&s, &p, peer, KEY, 6086).unwrap();
        let Forward::Tcp { target, frame } = f else { panic!("{f:?}") };
        assert_eq!(target, [0xB; 16]);
        assert_eq!(frame.opcode, 0x37);
        assert_eq!(frame.payload, vec![5, 6, 7, 8, 0x40, 0x9C, 0, 0, 0, 0, 0x03]);
        assert!(answer.is_none(), "a Lugdunum-only target gives no answer");
        // Plain, or with the feature off: nothing.
        assert_eq!(handle(&s, &foreign(13), peer, None, 6086).unwrap_err(), Refused::NotObfuscated);
        let mut cfg = (**s.live_cfg.load()).clone();
        cfg.network.holepunch_foreign = false;
        s.live_cfg.store(std::sync::Arc::new(cfg));
        assert_eq!(handle(&s, &foreign(13), peer, KEY, 6086).unwrap_err(), Refused::ForeignDisabled);
    }

    /// With the extension the requester dials with the target's hash, so a
    /// side that requires the crypt layer is fine when the other supports it
    /// (got3nks, #40); without support on the other side it is refused.
    #[test]
    fn a_required_crypt_layer_on_the_foreign_path() {
        let s = st();
        let _r = client(&s, 0xB, 13, [9, 9, 9, 9], EXT | 0xE00); // requires
        let _p = client(&s, 0xC, 15, [9, 9, 9, 8], EXT); // no crypt layer
        let peer = |i: u8| -> SocketAddr { format!("5.6.7.{i}:40000").parse().unwrap() };
        let with = |id: u32, c: u8| {
            let mut p = foreign(id);
            p.push(c);
            p
        };
        let (f, _) = handle(&s, &with(13, 0x01), peer(1), KEY, 6086).unwrap();
        let Forward::Tcp { frame, .. } = f else { panic!("{f:?}") };
        assert_eq!(frame.payload, vec![5, 6, 7, 1, 0x40, 0x9C, 0, 0, 0, 0, 0x01]);
        assert_eq!(handle(&s, &with(13, 0x00), peer(2), KEY, 6086).unwrap_err(), Refused::CryptMismatch);
        assert_eq!(handle(&s, &foreign(13), peer(3), KEY, 6086).unwrap_err(), Refused::CryptMismatch);
        // The requester requires it, the target lacks it: refused.
        assert_eq!(handle(&s, &with(15, 0x07), peer(4), KEY, 6086).unwrap_err(), Refused::CryptMismatch);
    }

    /// A target with the extension owes the requester an answer: its
    /// endpoint, id, crypt setting and hash (both use the crypt layer).
    #[tokio::test]
    async fn a_foreign_request_to_an_extension_target_is_answered() {
        let s = st();
        let _b = client(&s, 0xB, 13, [9, 9, 9, 9], EXT | 0x200);
        s.natt_udp_ports.insert([0xB; 16], (50000, Instant::now()));
        let peer: SocketAddr = "5.6.7.8:40000".parse().unwrap();
        let mut p = foreign(13);
        p.push(0x03);
        let (_, answer) = handle(&s, &p, peer, KEY, 6086).unwrap();
        let a = answer.expect("an answer is owed");
        assert_eq!((a.to, a.obf, a.local_port), (peer, KEY.unwrap(), 6086));
        // The target's 0x9F releases it.
        crate::server::holepunch::keepalive_arrived(&s, &[0xB; 16]);
        assert!(matches!(a.rx.unwrap().await, Ok(())));
        let packet = answer_packet(&s, &[0xB; 16], 0x03).unwrap();
        assert_eq!(&packet[..2], &[0xE3, 0xA7]);
        assert_eq!(&packet[2..12], &[9, 9, 9, 9, 0x50, 0xC3, 13, 0, 0, 0]);
        assert_eq!(packet[12], 0x01 | 0x80);
        assert_eq!(&packet[13..29], &[0xB; 16]);
        // Without the crypt layer on both sides: no 0x80, the hash all the same.
        let packet = answer_packet(&s, &[0xB; 16], 0).unwrap();
        assert_eq!(packet.len(), 2 + 27);
        assert_eq!(packet[12], 0x01);
        assert_eq!(&packet[13..29], &[0xB; 16]);
        // A second request for the same pair while one waits: woken, no
        // second answer.
        let (_, again) = handle(&s, &p, peer, KEY, 6086).unwrap();
        assert!(again.is_none());
    }

    #[test]
    fn the_rules_for_foreign_targets() {
        let s = st();
        let _h = s.register_test_client_at([0xC; 16], 0x0A00_0001, true, 0, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        let _c = client(&s, 0xD, 14, [8, 8, 8, 8], 0); // stock
        let _e = client(&s, 0xE, 15, [7, 7, 7, 7], NATT); // no crypt layer
        let peer: SocketAddr = "5.6.7.8:40000".parse().unwrap();
        assert_eq!(handle(&s, &foreign(99), peer, KEY, 6086).unwrap_err(), Refused::UnknownTarget);
        assert_eq!(handle(&s, &foreign(0x0A00_0001), peer, KEY, 6086).unwrap_err(), Refused::TargetHighId);
        assert_eq!(handle(&s, &foreign(14), peer, KEY, 6086).unwrap_err(), Refused::TargetNotCapable);
        // The requester requires the crypt layer; the target can't, and the
        // server has no hash to give it anyway.
        let mut p = foreign(15);
        p.push(0x07);
        assert_eq!(handle(&s, &p, peer, KEY, 6086).unwrap_err(), Refused::CryptMismatch);
        // With the extension the requester dials with the target's hash: a
        // side that requires the layer only needs the other to support it.
        assert!(crypt_compatible(0x07, 0x01) && crypt_compatible(0x01, 0x07));
        assert!(crypt_compatible(0x07, 0x07) && crypt_compatible(0x00, 0x00));
        assert!(!crypt_compatible(0x07, 0x00) && !crypt_compatible(0x00, 0x07));
        // Issue #70: IPv6 foreign requests are accepted now, and require the
        // 16-byte requester hash (so an 8-byte request is Refused::Short).
        let v6: SocketAddr = "[2001:db8::1]:40000".parse().unwrap();
        assert_eq!(handle(&s, &foreign(15), v6, KEY, 6086).unwrap_err(), Refused::Short);
    }

    /// The limits: a burst then 1/s per source, 60 different targets in 10
    /// minutes per source, 6 foreign wake-ups a minute per target.
    #[test]
    fn foreign_requests_are_limited() {
        let s = st();
        let _b = client(&s, 0xB, 13, [9, 9, 9, 9], NATT);
        let from = |i: u8| -> SocketAddr { format!("5.6.7.{i}:40000").parse().unwrap() };
        // Per target: six wake-ups from six sources, then no more.
        let woke = (1..=10u8)
            .filter(|&i| handle(&s, &foreign(13), from(i), KEY, 6086).is_ok())
            .count();
        assert_eq!(woke, FOREIGN_WAKES_PER_MIN);
        assert_eq!(
            handle(&s, &foreign(13), from(20), KEY, 6086).unwrap_err(),
            Refused::ForeignTargetLimited
        );
        // Per source: a burst of 10.
        let sweeper = from(50);
        let allowed = (0..30u32)
            .filter(|&t| handle(&s, &foreign(1000 + t), sweeper, KEY, 6086).err() != Some(Refused::ForeignRateLimited))
            .count();
        assert!((10..=11).contains(&allowed), "{allowed}");
        // Distinct targets: with the allowance refilled, the 61st is refused.
        let mut e = s.natcb_foreign_sources.get_mut(&sweeper.ip()).unwrap();
        e.bucket = crate::admission::TokenBucket::new(1, 1000, Instant::now());
        for t in 0..60u32 {
            e.targets.insert(2000 + t, Instant::now());
        }
        drop(e);
        assert_eq!(
            handle(&s, &foreign(5000), sweeper, KEY, 6086).unwrap_err(),
            Refused::ForeignTooManyTargets
        );
        // A target it already named still goes through the checks.
        assert_eq!(handle(&s, &foreign(2000), sweeper, KEY, 6086).unwrap_err(), Refused::UnknownTarget);
    }

    #[test]
    fn requests_are_rate_limited_per_requester() {
        let s = st();
        let _a = client(&s, 0xA, 11, [5, 6, 7, 8], NATT);
        let _b = client(&s, 0xB, 13, [9, 9, 9, 9], NATT);
        let peer: SocketAddr = "5.6.7.8:40000".parse().unwrap();
        let ok = (0..30)
            .filter(|_| handle_request(&s, &req(13, 11), peer, KEY, 6086).is_ok())
            .count();
        assert!((10..=11).contains(&ok), "{ok}");
    }

    #[test]
    fn clear_endpoint_stops_udp_delivery_while_keeping_rate_limit() {
        let s = st();
        let _a = client(&s, 0xA, 11, [5, 6, 7, 8], NATT);
        let _b = client(&s, 0xB, 13, [9, 9, 9, 9], NATT);
        let b_peer: SocketAddr = "9.9.9.9:50000".parse().unwrap();
        handle_request(&s, &req(11, 13), b_peer, Some((7, 1)), 6090).unwrap();
        clear_endpoint(&s, &[0xB; 16]);
        let a_peer: SocketAddr = "5.6.7.8:40000".parse().unwrap();
        let f = handle_request(&s, &req(13, 11), a_peer, KEY, 6086).unwrap();
        assert!(matches!(f, Forward::Tcp { .. }), "stale UDP endpoint must not be used");
    }

    fn foreign_with_hash(target: u32, crypt: u8, hash: &[u8; 16]) -> Vec<u8> {
        let mut p = foreign(target);
        p.push(crypt);
        p.extend_from_slice(hash);
        p
    }

    #[test]
    fn foreign_request_forwards_requester_hash_to_extension_target() {
        let s = st();
        let req_hash = [0xA; 16];
        let _req_both = client(&s, 0xB, 13, [9, 9, 9, 1], EXT | 0xE00); // requires
        let _sup_only = client(&s, 0xC, 15, [9, 9, 9, 2], EXT | 0x200); // supports
        let _none = client(&s, 0xD, 17, [9, 9, 9, 3], EXT); // no crypt
        let peer = |i: u8| -> SocketAddr { format!("5.6.7.{i}:40000").parse().unwrap() };

        // Both require: 27-byte TCP 0x37 with 0x80 set and requester hash.
        let (f, answer) =
            handle(&s, &foreign_with_hash(13, 0x07, &req_hash), peer(1), KEY, 6086).unwrap();
        assert!(answer.is_some());
        let Forward::Tcp { target, frame } = f else {
            panic!("{f:?}");
        };
        assert_eq!(target, [0xB; 16]);
        assert_eq!(frame.opcode, OP_NAT_CALLBACK_TCP);
        assert_eq!(frame.payload.len(), 27);
        assert_eq!(&frame.payload[..10], &[5, 6, 7, 1, 0x40, 0x9C, 0, 0, 0, 0]);
        assert_eq!(frame.payload[10], 0x07 | 0x80);
        assert_eq!(&frame.payload[11..27], &req_hash);

        // One asks/requires and the other supports: hash forwarded in both directions.
        let (f, _) =
            handle(&s, &foreign_with_hash(15, 0x03, &req_hash), peer(2), KEY, 6086).unwrap();
        let Forward::Tcp { frame, .. } = f else { panic!("{f:?}") };
        assert_eq!(frame.payload.len(), 27);
        assert_eq!(frame.payload[10], 0x03 | 0x80);
        assert_eq!(&frame.payload[11..27], &req_hash);

        let (f, _) =
            handle(&s, &foreign_with_hash(13, 0x01, &req_hash), peer(3), KEY, 6086).unwrap();
        let Forward::Tcp { frame, .. } = f else { panic!("{f:?}") };
        assert_eq!(frame.payload.len(), 27);
        assert_eq!(frame.payload[10], 0x01 | 0x80);
        assert_eq!(&frame.payload[11..27], &req_hash);

        // Neither asks (support+support or none+none): 11 bytes, no hash and no 0x80.
        let (f, _) =
            handle(&s, &foreign_with_hash(15, 0x01, &req_hash), peer(4), KEY, 6086).unwrap();
        let Forward::Tcp { frame, .. } = f else { panic!("{f:?}") };
        assert_eq!(frame.payload, vec![5, 6, 7, 4, 0x40, 0x9C, 0, 0, 0, 0, 0x01]);

        let (f, _) =
            handle(&s, &foreign_with_hash(17, 0x00, &req_hash), peer(5), KEY, 6086).unwrap();
        let Forward::Tcp { frame, .. } = f else { panic!("{f:?}") };
        assert_eq!(frame.payload, vec![5, 6, 7, 5, 0x40, 0x9C, 0, 0, 0, 0, 0x00]);

        // Incompatible crypt (one requires, other does not support): refused.
        assert_eq!(
            handle(&s, &foreign_with_hash(17, 0x07, &req_hash), peer(6), KEY, 6086).unwrap_err(),
            Refused::CryptMismatch
        );
        assert_eq!(
            handle(&s, &foreign_with_hash(13, 0x00, &req_hash), peer(7), KEY, 6086).unwrap_err(),
            Refused::CryptMismatch
        );

        // Partial trailing hash (< 25 bytes) is treated as absent -> 11-byte wake_body.
        let mut short_hash = foreign(13);
        short_hash.push(0x07);
        short_hash.extend_from_slice(&req_hash[..15]); // 24 bytes total
        let (f, answer) = handle(&s, &short_hash, peer(8), KEY, 6086).unwrap();
        assert!(answer.is_some());
        let Forward::Tcp { frame, .. } = f else { panic!("{f:?}") };
        assert_eq!(frame.payload, vec![5, 6, 7, 8, 0x40, 0x9C, 0, 0, 0, 0, 0x07]);
    }

    #[test]
    fn foreign_request_forwards_requester_hash_by_udp_when_fresh() {
        let s = st();
        let req_hash = [0xA; 16];
        let _b = client(&s, 0xB, 13, [9, 9, 9, 9], EXT | 0xE00);
        // Seed fresh UDP endpoint for B.
        s.lugdunum_natt_seen.insert(
            [0xB; 16],
            Seen {
                at: Instant::now(),
                addr: "9.9.9.9:50000".parse().unwrap(),
                obf: (7, 1),
                local_port: 6090,
                udp_fresh: true,
                bucket: crate::admission::TokenBucket::new(1, 10, Instant::now()),
            },
        );
        let peer: SocketAddr = "5.6.7.8:40000".parse().unwrap();
        let (f, answer) =
            handle(&s, &foreign_with_hash(13, 0x07, &req_hash), peer, KEY, 6086).unwrap();
        assert!(answer.is_some());
        let Forward::Udp {
            addr,
            obf,
            local_port,
            packet,
        } = f
        else {
            panic!("{f:?}");
        };
        assert_eq!((addr, obf, local_port), ("9.9.9.9:50000".parse().unwrap(), (7, 1), 6090));
        assert_eq!(packet.len(), 2 + 27);
        assert_eq!(&packet[..2], &[0xE3, OP_NAT_CALLBACK_UDP]);
        assert_eq!(&packet[2..12], &[5, 6, 7, 8, 0x40, 0x9C, 0, 0, 0, 0]);
        assert_eq!(packet[12], 0x07 | 0x80);
        assert_eq!(&packet[13..29], &req_hash);
    }

    #[test]
    fn foreign_request_with_hash_keeps_lugdunum_only_target_unchanged() {
        let s = st();
        let req_hash = [0xA; 16];
        let _asks = client(&s, 0xB, 13, [9, 9, 9, 1], NATT | 0x600); // no EXT
        let _reqs = client(&s, 0xC, 15, [9, 9, 9, 2], NATT | 0xE00); // no EXT, requires
        let peer: SocketAddr = "5.6.7.8:40000".parse().unwrap();

        // Lugdunum-only target never receives the requester's hash.
        let (f, answer) =
            handle(&s, &foreign_with_hash(13, 0x03, &req_hash), peer, KEY, 6086).unwrap();
        assert!(answer.is_none());
        let Forward::Tcp { frame, .. } = f else { panic!("{f:?}") };
        assert_eq!(frame.payload, vec![5, 6, 7, 8, 0x40, 0x9C, 0, 0, 0, 0, 0x03]);

        // Lugdunum-only target requiring crypt is still refused even if requester sent a hash.
        assert_eq!(
            handle(&s, &foreign_with_hash(15, 0x07, &req_hash), peer, KEY, 6086).unwrap_err(),
            Refused::CryptMismatch
        );
    }

    #[test]
    fn foreign_ipv6_wakes_target_with_54b_0x61_and_builds_45b_0x_a7_answer() {
        let s = st();
        let req_hash = [0xA; 16];
        let tgt_ip6: std::net::Ipv6Addr = "2001:db8:cafe::42".parse().unwrap();
        let req_ip6: std::net::Ipv6Addr = "2001:db8:beef::99".parse().unwrap();
        let req_peer = SocketAddr::new(IpAddr::V6(req_ip6), 41234);
        let _tgt = client(&s, 0xB, 13, [9, 9, 9, 9], EXT | 0xE00); // requires crypt
        s.natt_udp6.insert([0xB; 16], (tgt_ip6, 51234, Instant::now()));

        let (f, answer) =
            handle(&s, &foreign_with_hash(13, 0x07, &req_hash), req_peer, KEY, 6096).unwrap();
        let answer = answer.expect("immediate foreign IPv6 answer expected");
        assert!(answer.rx.is_none(), "IPv6 foreign answer must not wait for 0x9F");
        assert_eq!(answer.to, req_peer);
        assert_eq!(answer.local_port, 6096);

        let Forward::Tcp { target, frame } = f else {
            panic!("{f:?}");
        };
        assert_eq!(target, [0xB; 16]);
        assert_eq!(frame.opcode, crate::proto::opcodes::OP_LOWID_HOLEPUNCH_INFO);
        assert_eq!(frame.payload.len(), crate::server::holepunch::INFO_V6_LEN);
        assert_eq!(&frame.payload[0..4], &[0, 0, 0, 0]);
        assert_eq!(&frame.payload[4..8], &[0, 0, 0, 0]);
        assert_eq!(&frame.payload[8..24], &req_hash);
        assert_eq!(frame.payload[24], 1);
        assert_eq!(
            u32::from_le_bytes(frame.payload[25..29].try_into().unwrap()),
            FOREIGN_V6_PEER_ID
        );
        assert_eq!(frame.payload[29], 0x07);
        assert_eq!(&frame.payload[30..36], &[0; 6]);
        assert_eq!(&frame.payload[36..52], &req_ip6.octets());
        assert_eq!(
            u16::from_le_bytes(frame.payload[52..54].try_into().unwrap()),
            41234
        );

        let pkt = answer_packet_v6(&s, &[0xB; 16], 0x07).expect("45B 0xA7 packet");
        assert_eq!(pkt.len(), 2 + 45);
        assert_eq!(&pkt[0..2], &[0xE3, OP_NAT_CALLBACK_UDP]);
        assert_eq!(&pkt[2..6], &[0, 0, 0, 0]);
        assert_eq!(&pkt[6..8], &[0, 0]);
        assert_eq!(u32::from_le_bytes(pkt[8..12].try_into().unwrap()), 13);
        assert_eq!(pkt[12], 0x07 | 0x80);
        assert_eq!(&pkt[13..29], &[0xB; 16]);
        assert_eq!(&pkt[29..45], &tgt_ip6.octets());
        assert_eq!(u16::from_le_bytes(pkt[45..47].try_into().unwrap()), 51234);
    }

    #[test]
    fn foreign_ipv6_wake_fills_own_udp_endpoint_when_fresh() {
        let s = st();
        let req_hash = [0xA; 16];
        let tgt_ip6: std::net::Ipv6Addr = "2001:db8:cafe::42".parse().unwrap();
        let req_ip6: std::net::Ipv6Addr = "2001:db8:beef::99".parse().unwrap();
        let req_peer = SocketAddr::new(IpAddr::V6(req_ip6), 41234);
        let _tgt = client(&s, 0xB, 13, [9, 9, 9, 9], EXT | 0xE00);
        s.natt_udp6.insert([0xB; 16], (tgt_ip6, 51234, Instant::now()));
        s.natt_udp_ip
            .insert([0xB; 16], IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)));
        s.natt_udp_ports.insert([0xB; 16], (45678, Instant::now()));

        let (f, _) =
            handle(&s, &foreign_with_hash(13, 0x07, &req_hash), req_peer, KEY, 6096).unwrap();
        let Forward::Tcp { frame, .. } = f else {
            panic!("{f:?}");
        };
        assert_eq!(frame.payload.len(), crate::server::holepunch::INFO_V6_LEN);
        assert_eq!(&frame.payload[30..34], &[203, 0, 113, 7]);
        assert_eq!(
            u16::from_le_bytes(frame.payload[34..36].try_into().unwrap()),
            45678
        );
        assert_eq!(&frame.payload[36..52], &req_ip6.octets());
        assert_eq!(
            u16::from_le_bytes(frame.payload[52..54].try_into().unwrap()),
            41234
        );
    }

    #[test]
    fn foreign_ipv6_rejects_short_plain_no_v6_and_crypt_mismatch() {
        let s = st();
        let req_hash = [0xA; 16];
        let req_peer: SocketAddr = "[2001:db8:beef::1]:40000".parse().unwrap();
        let _no_v6 = client(&s, 0xB, 13, [9, 9, 9, 1], EXT | 0x200);
        let _req_crypt = client(&s, 0xC, 15, [9, 9, 9, 2], EXT | 0xE00);
        s.natt_udp6.insert(
            [0xC; 16],
            ("2001:db8:cafe::2".parse().unwrap(), 50002, Instant::now()),
        );

        // Plain (unobfuscated) rejected.
        assert_eq!(
            handle(&s, &foreign_with_hash(15, 0x01, &req_hash), req_peer, None, 6096).unwrap_err(),
            Refused::NotObfuscated
        );
        // Hash is mandatory on IPv6 (< 25 bytes rejected).
        assert_eq!(
            handle(&s, &foreign(15), req_peer, KEY, 6096).unwrap_err(),
            Refused::Short
        );
        let mut short_hash = foreign(15);
        short_hash.push(0x01);
        short_hash.extend_from_slice(&req_hash[..15]); // 24 bytes
        assert_eq!(
            handle(&s, &short_hash, req_peer, KEY, 6096).unwrap_err(),
            Refused::Short
        );
        // Target without fresh natt_udp6 rejected.
        assert_eq!(
            handle(&s, &foreign_with_hash(13, 0x01, &req_hash), req_peer, KEY, 6096).unwrap_err(),
            Refused::TargetNoIpv6
        );
        // Incompatible crypt rejected.
        assert_eq!(
            handle(&s, &foreign_with_hash(15, 0x00, &req_hash), req_peer, KEY, 6096).unwrap_err(),
            Refused::CryptMismatch
        );
        // Port 0 rejected.
        let zero_port: SocketAddr = "[2001:db8:beef::1]:0".parse().unwrap();
        assert_eq!(
            handle(&s, &foreign_with_hash(15, 0x01, &req_hash), zero_port, KEY, 6096).unwrap_err(),
            Refused::WrongAddress
        );
    }

    #[test]
    fn foreign_ipv6_rate_limits_by_64_and_sweeps_by_48() {
        let s = st();
        let req_hash = [0xA; 16];
        let _tgt = client(&s, 0xB, 13, [9, 9, 9, 9], EXT | 0x200);
        s.natt_udp6.insert(
            [0xB; 16],
            ("2001:db8:cafe::13".parse().unwrap(), 50013, Instant::now()),
        );

        // Two hosts in the same /64 share the 10-burst rate bucket.
        let mut allowed_same_64 = 0usize;
        for i in 0..20u32 {
            let host = if i % 2 == 0 { "1" } else { "2" };
            let peer: SocketAddr = format!("[2001:db8:1111:1::{host}]:40000").parse().unwrap();
            if handle(&s, &foreign_with_hash(1000 + i, 0x01, &req_hash), peer, KEY, 6096).err()
                != Some(Refused::ForeignRateLimited)
            {
                allowed_same_64 += 1;
            }
        }
        assert!((10..=11).contains(&allowed_same_64), "{allowed_same_64}");

        // Distinct targets are capped at 60 per /48 even when rotating /64 subnets.
        let prefix48 = prefix_v6_48("2001:db8:2222::1".parse().unwrap());
        let mut win = ForeignTargetWindow {
            targets: HashMap::new(),
            last: Instant::now(),
        };
        for t in 0..FOREIGN_MAX_TARGETS as u32 {
            win.targets.insert(2000 + t, Instant::now());
        }
        s.natcb_foreign_targets_v6.insert(prefix48, win);

        let same_48_other_64: SocketAddr = "[2001:db8:2222:99::1]:40000".parse().unwrap();
        assert_eq!(
            handle(&s, &foreign_with_hash(5000, 0x01, &req_hash), same_48_other_64, KEY, 6096)
                .unwrap_err(),
            Refused::ForeignTooManyTargets
        );
        // A different /48 is unaffected.
        let other_48: SocketAddr = "[2001:db8:3333:1::1]:40000".parse().unwrap();
        assert_eq!(
            handle(&s, &foreign_with_hash(5000, 0x01, &req_hash), other_48, KEY, 6096)
                .unwrap_err(),
            Refused::UnknownTarget
        );

        // Per-target wake limit (6/min) is shared across IPv4 and IPv6.
        let v4_peer = |i: u8| -> SocketAddr { format!("5.6.7.{i}:40000").parse().unwrap() };
        for i in 1..=3u8 {
            assert!(handle(&s, &foreign(13), v4_peer(i), KEY, 6086).is_ok());
        }
        for i in 1..=3u8 {
            let v6_peer: SocketAddr = format!("[2001:db8:444{i}::1]:40000").parse().unwrap();
            assert!(handle(&s, &foreign_with_hash(13, 0x01, &req_hash), v6_peer, KEY, 6096).is_ok());
        }
        let seventh_v6: SocketAddr = "[2001:db8:4449::1]:40000".parse().unwrap();
        assert_eq!(
            handle(&s, &foreign_with_hash(13, 0x01, &req_hash), seventh_v6, KEY, 6096).unwrap_err(),
            Refused::ForeignTargetLimited
        );
    }
}
