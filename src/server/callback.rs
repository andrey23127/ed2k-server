//! Callback flow handler (SPEC.md §3.6).
//!
//! When a HighID client wants to download from a LowID client, it sends
//! OP_CALLBACKREQUEST(low_id) to the server. The server:
//!   1. Validates that the requester is HighID (LowID→LowID is impossible).
//!   2. Looks up the LowID client by assigned_id.
//!   3. Sends OP_CALLBACKREQUESTED(requester_ip, requester_port) to the LowID,
//!      plus the requester's crypt options and user hash when both sides
//!      support obfuscation (issue #32).
//!   4. On failure sends OP_CALLBACK_FAIL (`0x36`, `<target LowID 4><reason 1>`,
//!      issue #63) to the requester.
//!
//! The LowID client then opens a direct outbound TCP connection to the HighID.
//!
//! Note: LowID↔LowID connections use the separate NAT traversal mechanism (§3.12).
//!
//! IPv6 callback (issue #62): the twin of the above for a LowID requester whose
//! IPv6 was dialled back successfully and a LowID target whose IPv6 takes no
//! inbound connections. The requester sends `OP_IPV6_CALLBACK_REQUEST` (0x64,
//! `<target LowID 4>`), only to a server that announced `ST_IPV6_CALLBACK`; the
//! target sends `OP_IPV6_CALLBACK_OPTIN` (0x65) to say it can take
//! `OP_IPV6_CALLBACKREQUESTED` (0x26, `<ipv6 16><port 2>` plus crypt options and
//! user hash, as 0x35). Whenever the server does not forward, the requester
//! gets `OP_CALLBACK_FAIL` (`0x36`, `<target LowID 4><reason 1>`) at once and
//! can try the hole punch (0x60) without waiting for a timeout. `0x1C` from a
//! LowID stays ignored: right for old clients, and no client sends it.

use crate::proto::{opcodes::*, CryptStream, Ed2kCodec, Frame};
use crate::state::{ClientHandle, ServerState};
use anyhow::Result;
use bytes::{BufMut, BytesMut};
use futures::SinkExt;
use std::net::{IpAddr, Ipv6Addr};

use tokio_util::codec::Framed;

use tracing::debug;

/// Handle OP_CALLBACKREQUEST from a client.
/// `target_id` is the LowID of the client the requester wants to reach.
pub async fn handle_callback_request(
    state: &ServerState,
    requester: &ClientHandle,
    target_id: u32,
    framed: &mut Framed<CryptStream, Ed2kCodec>,
) -> Result<()> {
    // Only HighID clients can initiate callbacks — LowID has no routable address.
    if !requester.is_high_id {
        debug!(
            ip = %requester.ip,
            "CALLBACKREQUEST from LowID — ignoring"
        );
        return Ok(());
    }

    // Find the target client by assigned_id. O(1) via the id index — this used
    // to walk every connected client, on the packet that is the whole point of
    // LowID-to-LowID connectivity.
    let target = state.client_by_assigned_id(target_id);

    let Some(target) = target else {
        // Debug, not warn: a target that left between the source list and the
        // callback is routine, and clients retry, so at warn level this was a
        // steady stream of lines on a busy server.
        debug!(
            requester = %requester.ip,
            target_id,
            "CALLBACKREQUEST: target not connected"
        );
        framed
            .send(build_callback_fail(
                target_id,
                Ipv6CallbackRefusal::TargetGone,
            ))
            .await?;
        return Ok(());
    };

    // CALLBACKREQUESTED: requester_ip(4) + requester_port(2), and the crypt
    // options and user hash when both can obfuscate (see `callback_crypt`).
    let callback_frame = build_callbackrequested(
        requester.ip,
        requester.port,
        callback_crypt(requester, &target),
    );

    // Push to target's send channel (never blocks; drops are counted)
    let outcome = target.send_frame(callback_frame);
    state
        .admission
        .push
        .note(crate::admission::PushKind::Callback, outcome);
    if outcome != crate::admission::PushOutcome::Queued {
        debug!(
            requester = %requester.ip,
            target_id,
            ?outcome,
            "CALLBACKREQUEST: target unreachable"
        );
        framed
            .send(build_callback_fail(
                target_id,
                Ipv6CallbackRefusal::TargetUnreachable,
            ))
            .await?;
        return Ok(());
    }

    debug!(
        requester_ip = %requester.ip,
        target_id,
        target_ip = %target.ip,
        "callback forwarded"
    );

    Ok(())
}

/// The crypt options and user hash to add to OP_CALLBACKREQUESTED, or `None`
/// for the 6-byte form (issue #32).
///
/// Without the requester's user hash the LowID side cannot derive the
/// obfuscation key, so it connects in plain TCP: the hello, and the whole
/// upload if the slot is granted on that socket, go unobfuscated, and a
/// requester that REQUIRES obfuscation refuses the connection outright.
///
/// Sent only when both clients announced CAPABLE_SUPPORTCRYPT at login, as
/// Lugdunum does (it sends 0x0C or 0x1D bytes on exactly that condition): a
/// target that cannot obfuscate has no use for the hash. The options byte is
/// CT_SERVER_FLAGS bits 9-11 (support 0x01, request 0x02, require 0x04), the
/// layout eMule and aMule read at `packet[6]`; they treat 23 bytes or more as
/// the long form and ignore the extra bytes otherwise.
fn callback_crypt(requester: &ClientHandle, target: &ClientHandle) -> Option<(u8, [u8; 16])> {
    let both = requester.server_flags & target.server_flags & CAPABLE_SUPPORTCRYPT != 0;
    both.then_some((((requester.server_flags >> 9) & 0x07) as u8, requester.user_hash))
}

fn build_callbackrequested(ip: IpAddr, port: u16, crypt: Option<(u8, [u8; 16])>) -> Frame {
    let mut payload = BytesMut::with_capacity(23);
    // In eD2k protocol, client IDs in TCP payloads are stored as the IPv4
    // address interpreted as a uint32 in host (little-endian) byte order,
    // which means the octets appear as [octet3, octet2, octet1, octet0].
    // Example: 1.2.3.4 → u32 = 0x04030201 → LE bytes = [0x01, 0x02, 0x03, 0x04]
    // Equivalently: just write the octets in order (same result via from_le_bytes).
    match ip {
        IpAddr::V4(v4) => {
            // Store as u32 little-endian = octets in natural order
            let octets = v4.octets();
            let as_u32 = u32::from_le_bytes(octets);
            payload.put_u32_le(as_u32);
        }
        // Unreachable for an IPv6 requester, and deliberately so: the payload
        // has four bytes for an address and no way to carry a v6 one, so a
        // target told 0.0.0.0 would burn a connection attempt on nothing.
        //
        // What protects this is the LowID check at the top of
        // `handle_callback_request` combined with the rule that an IPv6 session
        // is never given a HighID — an eD2k client id IS an IPv4 address. If
        // that rule is ever relaxed, this branch becomes reachable and has to be
        // replaced by a refusal (OP_CALLBACK_FAIL), not by a zero.
        _ => payload.put_u32_le(0),
    }
    payload.put_u16_le(port);
    if let Some((options, hash)) = crypt {
        payload.put_u8(options);
        payload.put_slice(&hash);
    }
    Frame::new(OP_CALLBACKREQUESTED, payload.to_vec())
}

/// Why a callback request was not forwarded (issues #62, #63). Answered with
/// `OP_CALLBACK_FAIL` carrying `<target LowID 4><reason 1>` (`0x64` uses
/// `1..=8`; classic `0x1C` uses `TargetGone = 5`, `TargetUnreachable = 7`, and
/// `RateLimited = 8`).
///
/// The numeric `u8` discriminants are wire reason codes (stable once clients
/// depend on them), matching the `ipv6_callback_refused_*` counters for `0x64`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ipv6CallbackRefusal {
    /// Off, or the server cannot keep its promise (no active dial-back), or
    /// the requester never announced IPv6.
    NotOffered = 1,
    /// A HighID requester has the classic callback.
    RequesterHighId = 2,
    /// The requester's IPv6 did not pass the server's dial-back, so the
    /// target would be aimed at an address nobody checked.
    RequesterNotVerified = 3,
    /// The request names the requester itself.
    SelfTarget = 4,
    /// The target left, or never was.
    TargetGone = 5,
    /// The target has not sent `OP_IPV6_CALLBACK_OPTIN`: eMuleAI sends
    /// `CT_MOD_IP_V6` and cannot handle 0x26, so the capability is declared,
    /// not implied.
    TargetNotOptedIn = 6,
    /// The target's connection could not take the frame (full, or gone).
    TargetUnreachable = 7,
    /// The requester used up its per-session relay allowance.
    RateLimited = 8,
}

impl Ipv6CallbackRefusal {
    /// Wire reason byte sent in `OP_CALLBACK_FAIL` (`0x36`) in reply to
    /// `0x1C` or `0x64` (stable once clients depend on it).
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// The counter on the Blocks tab. Fixed cardinality.
    pub fn counter(self) -> &'static str {
        match self {
            Self::NotOffered => "ipv6_callback_refused_not_offered",
            Self::RequesterHighId => "ipv6_callback_refused_requester_highid",
            Self::RequesterNotVerified => "ipv6_callback_refused_unverified",
            Self::SelfTarget => "ipv6_callback_refused_self",
            Self::TargetGone => "ipv6_callback_refused_target_gone",
            Self::TargetNotOptedIn => "ipv6_callback_refused_target_not_opted_in",
            Self::TargetUnreachable => "ipv6_callback_refused_target_unreachable",
            Self::RateLimited => "ipv6_callback_refused_rate_limited",
        }
    }
}

/// Build `OP_CALLBACK_FAIL` (`0x36`) carrying `<target LowID 4 LE><reason 1>`,
/// used in reply to both `OP_CALLBACKREQUEST` (`0x1C`, issue #63) and
/// `OP_IPV6_CALLBACK_REQUEST` (`0x64`, issue #62).
pub fn build_callback_fail(target_id: u32, refusal: Ipv6CallbackRefusal) -> Frame {
    let mut payload = BytesMut::with_capacity(5);
    payload.put_u32_le(target_id);
    payload.put_u8(refusal.code());
    Frame::new(OP_CALLBACK_FAIL, payload.to_vec())
}

/// Count, log, and send an `OP_CALLBACK_FAIL` (`<target LowID 4><reason 1>`)
/// in reply to `OP_IPV6_CALLBACK_REQUEST` (`0x64`).
pub async fn send_ipv6_callback_refusal(
    state: &ServerState,
    requester: &ClientHandle,
    target_id: u32,
    refusal: Ipv6CallbackRefusal,
    framed: &mut Framed<CryptStream, Ed2kCodec>,
) -> Result<()> {
    crate::server::holepunch::count(state, refusal.counter());
    debug!(
        requester = %requester.ip,
        target_id,
        ?refusal,
        reason = refusal.code(),
        "IPv6 callback refused"
    );
    framed
        .send(build_callback_fail(target_id, refusal))
        .await?;
    Ok(())
}

/// Decide an `OP_IPV6_CALLBACK_REQUEST`: the target and the address to hand it,
/// or the reason not to (issue #62).
///
/// The address is the requester's own IPv6, and only one that answered the
/// server's dial-back as that client (`ST_IPV6_STATUS` `0x07`): the target
/// dials whatever it is given, so an address that is only the requester's word
/// would let anyone aim a crowd of clients at a host of their choice.
pub fn plan_ipv6_callback(
    state: &ServerState,
    requester: &ClientHandle,
    target_id: u32,
) -> Result<(ClientHandle, Ipv6Addr), Ipv6CallbackRefusal> {
    use Ipv6CallbackRefusal::*;
    if !crate::server::login::ipv6_callback_offered(state, requester) {
        return Err(NotOffered);
    }
    if requester.is_high_id {
        return Err(RequesterHighId);
    }
    let Some(addr) = requester.ipv6 else {
        return Err(RequesterNotVerified);
    };
    if crate::server::ipv6_probe::verdict(state, &requester.user_hash, addr) != Some(true) {
        return Err(RequesterNotVerified);
    }
    let Some(target) = state.client_by_assigned_id(target_id) else {
        return Err(TargetGone);
    };
    if target.user_hash == requester.user_hash {
        return Err(SelfTarget);
    }
    if !target.ipv6_capable || !state.ipv6_callback_optin.contains(&target.user_hash) {
        return Err(TargetNotOptedIn);
    }
    Ok((target, addr))
}

/// Handle `OP_IPV6_CALLBACK_REQUEST` from a client (issue #62).
pub async fn handle_ipv6_callback_request(
    state: &ServerState,
    requester: &ClientHandle,
    target_id: u32,
    framed: &mut Framed<CryptStream, Ed2kCodec>,
) -> Result<()> {
    let refusal = match plan_ipv6_callback(state, requester, target_id) {
        Ok((target, addr)) => {
            let frame = build_ipv6_callbackrequested(
                addr,
                requester.port,
                callback_crypt(requester, &target),
            );
            let outcome = target.send_frame(frame);
            state
                .admission
                .push
                .note(crate::admission::PushKind::Callback, outcome);
            if outcome == crate::admission::PushOutcome::Queued {
                crate::server::holepunch::count(state, "ipv6_callback_forwarded");
                debug!(
                    requester = %requester.ip,
                    target_id,
                    target_ip = %target.ip,
                    "IPv6 callback forwarded"
                );
                return Ok(());
            }
            Ipv6CallbackRefusal::TargetUnreachable
        }
        Err(why) => why,
    };
    send_ipv6_callback_refusal(state, requester, target_id, refusal, framed).await
}

/// What an `OP_IPV6_CALLBACK_OPTIN` did (issue #62).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ipv6CallbackOptIn {
    OptedIn,
    OptedOut,
    /// Not offered to this client: ignored, as an unknown opcode is.
    Ignored,
}

/// Apply an `OP_IPV6_CALLBACK_OPTIN`. The payload is empty (opt in) or one
/// feature byte whose bit 0 (`IPV6CB_CALLBACK`) opts in when set and out when
/// clear. A client the server never announced the extension to is ignored.
pub fn apply_ipv6_callback_optin(
    state: &ServerState,
    client: &ClientHandle,
    payload: &[u8],
) -> Ipv6CallbackOptIn {
    if !crate::server::login::ipv6_callback_offered(state, client) {
        return Ipv6CallbackOptIn::Ignored;
    }
    let features = payload
        .first()
        .copied()
        .unwrap_or(crate::server::login::IPV6CB_CALLBACK);
    if features & crate::server::login::IPV6CB_CALLBACK != 0 {
        state.ipv6_callback_optin.insert(client.user_hash);
        Ipv6CallbackOptIn::OptedIn
    } else {
        state.ipv6_callback_optin.remove(&client.user_hash);
        Ipv6CallbackOptIn::OptedOut
    }
}

/// `OP_IPV6_CALLBACKREQUESTED`: `<ipv6 16><port 2>` and, when both sides
/// obfuscate, `<crypt options 1><user hash 16>` as in `OP_CALLBACKREQUESTED`.
/// A parser that reads only the first 18 bytes still works.
fn build_ipv6_callbackrequested(
    addr: Ipv6Addr,
    port: u16,
    crypt: Option<(u8, [u8; 16])>,
) -> Frame {
    let mut payload = BytesMut::with_capacity(35);
    payload.put_slice(&addr.octets());
    payload.put_u16_le(port);
    if let Some((options, hash)) = crypt {
        payload.put_u8(options);
        payload.put_slice(&hash);
    }
    Frame::new(OP_IPV6_CALLBACKREQUESTED, payload.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn callbackrequested_format() {
        use std::net::Ipv4Addr;
        let ip = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
        let frame = build_callbackrequested(ip, 4662, None);
        assert_eq!(frame.opcode, OP_CALLBACKREQUESTED);
        assert_eq!(frame.payload.len(), 6);
        // IP 1.2.3.4 as u32 LE
        assert_eq!(&frame.payload[..4], &[1, 2, 3, 4]);
        // Port 4662 = 0x1236 LE
        assert_eq!(&frame.payload[4..6], &[0x36, 0x12]);

        // Long form: options at byte 6, user hash at 7..23 (issue #32).
        let frame = build_callbackrequested(ip, 4662, Some((0x03, [0xAB; 16])));
        assert_eq!(frame.payload.len(), 23);
        assert_eq!(&frame.payload[..6], &[1, 2, 3, 4, 0x36, 0x12]);
        assert_eq!(frame.payload[6], 0x03);
        assert_eq!(&frame.payload[7..23], &[0xAB; 16]);
    }

    fn client(flags: u32, hash: u8) -> ClientHandle {
        ClientHandle {
            user_hash: [hash; 16],
            assigned_id: 0x0A00_0001,
            ip: IpAddr::V4(std::net::Ipv4Addr::new(1, 0, 0, 10)),
            port: 4662,
            udp_port: 0,
            natt_capable: false,
            nick: "t".into(),
            server_flags: flags,
            ipv6_capable: false,
            ipv6: None,
            is_high_id: true,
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
        }
    }

    #[test]
    fn crypt_options_go_only_between_two_obfuscating_clients() {
        let s = CAPABLE_SUPPORTCRYPT;
        let sr = s | CAPABLE_REQUESTCRYPT;
        let srq = sr | CAPABLE_REQUIRECRYPT;
        // Bits 9-11 of the requester's flags, and its own hash.
        assert_eq!(callback_crypt(&client(0x0719, 1), &client(s, 2)), Some((0x03, [1; 16])));
        assert_eq!(callback_crypt(&client(srq, 1), &client(s, 2)), Some((0x07, [1; 16])));
        assert_eq!(callback_crypt(&client(s, 1), &client(srq, 2)), Some((0x01, [1; 16])));
        // Either side without obfuscation: the 6-byte form, as Lugdunum.
        assert_eq!(callback_crypt(&client(sr, 1), &client(0x0019, 2)), None);
        assert_eq!(callback_crypt(&client(0x0019, 1), &client(sr, 2)), None);
    }

    // ── IPv6 callback (issue #62) ───────────────────────────────────────────

    #[test]
    fn ipv6_callbackrequested_format() {
        let a: Ipv6Addr = "2001:db8::7".parse().unwrap();
        let frame = build_ipv6_callbackrequested(a, 4662, None);
        assert_eq!(frame.opcode, OP_IPV6_CALLBACKREQUESTED);
        assert_eq!(frame.opcode, 0x26);
        // <ipv6 16><port 2>: all a minimal parser reads.
        assert_eq!(frame.payload.len(), 18);
        assert_eq!(&frame.payload[..16], &a.octets());
        assert_eq!(&frame.payload[16..18], &[0x36, 0x12]);

        // Long form, as 0x35: options at 18, user hash at 19..35.
        let frame = build_ipv6_callbackrequested(a, 4662, Some((0x03, [0xAB; 16])));
        assert_eq!(frame.payload.len(), 35);
        assert_eq!(&frame.payload[..18], &build_ipv6_callbackrequested(a, 4662, None).payload[..]);
        assert_eq!(frame.payload[18], 0x03);
        assert_eq!(&frame.payload[19..35], &[0xAB; 16]);
    }

    #[test]
    fn the_ipv6_callback_opcodes_are_free_and_distinct() {
        // Client→server: 0x60..0x63 are taken (hole punch, IPv6 update).
        assert_eq!(OP_IPV6_CALLBACK_REQUEST, 0x64);
        assert_eq!(OP_IPV6_CALLBACK_OPTIN, 0x65);
        let taken = [
            OP_LOWID_HOLEPUNCH_REQUEST,
            OP_LOWID_HOLEPUNCH_INFO,
            OP_LOWID_HOLEPUNCH_FAIL,
            OP_IPV6_UPDATE,
        ];
        for op in [OP_IPV6_CALLBACK_REQUEST, OP_IPV6_CALLBACK_OPTIN] {
            assert!(!taken.contains(&op));
        }
        assert_ne!(OP_IPV6_CALLBACK_REQUEST, OP_IPV6_CALLBACK_OPTIN);
        // Server→client 0x26 is clear of every server opcode in use.
        for op in [
            OP_REJECT,
            OP_SERVERLIST,
            OP_SEARCHRESULT,
            OP_SERVERSTATUS,
            OP_CALLBACKREQUESTED,
            OP_CALLBACK_FAIL,
            OP_SERVERMESSAGE,
            OP_IDCHANGE,
            OP_SERVERIDENT,
            OP_FOUNDSOURCES,
            OP_FOUNDSOURCES_OBFU,
        ] {
            assert_ne!(OP_IPV6_CALLBACKREQUESTED, op);
        }
        // And the tag is none of the ones this server or eNode-go use.
        use crate::server::login::ST_IPV6_CALLBACK;
        for t in [0xA8u8, 0xA9, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF] {
            assert_ne!(ST_IPV6_CALLBACK, t);
        }
    }

    fn state_with_probe() -> ServerState {
        let s = ServerState::for_test();
        let mut cfg = (**s.live_cfg.load()).clone();
        cfg.network.ipv6_publish_sources = true;
        cfg.network.ipv6_probe = true;
        cfg.network.ipv6_callback = true;
        s.live_cfg.store(std::sync::Arc::new(cfg));
        s.ipv6_route.store(true, std::sync::atomic::Ordering::Relaxed);
        s
    }

    /// A LowID requester with a dialled-back IPv6.
    fn verified_requester(s: &ServerState) -> ClientHandle {
        let a: Ipv6Addr = "2001:db8::7".parse().unwrap();
        let mut r = client(0x0200, 1);
        r.is_high_id = false;
        r.assigned_id = 0x0000_1001;
        r.ipv6_capable = true;
        r.ipv6 = Some(a);
        s.ipv6_probe.insert(
            r.user_hash,
            crate::server::ipv6_probe::Probe {
                addr: a,
                port: r.port,
                verdict: Some(true),
                at: std::time::Instant::now(),
                dials: 1,
                refill_at: std::time::Instant::now(),
                skipped: false,
                gen: 1,
            },
        );
        s.clients.insert(r.user_hash, r.clone());
        s.index_client_id(r.assigned_id, r.user_hash);
        r
    }

    fn opted_in_target(s: &ServerState) -> ClientHandle {
        let mut t = client(0x0200, 2);
        t.is_high_id = false;
        t.assigned_id = 0x0000_2002;
        t.ipv6_capable = true;
        s.clients.insert(t.user_hash, t.clone());
        s.index_client_id(t.assigned_id, t.user_hash);
        s.ipv6_callback_optin.insert(t.user_hash);
        t
    }

    #[test]
    fn a_verified_requester_and_an_opted_in_target_are_forwarded() {
        let s = state_with_probe();
        let r = verified_requester(&s);
        let t = opted_in_target(&s);
        let (target, addr) = plan_ipv6_callback(&s, &r, t.assigned_id).unwrap();
        assert_eq!(target.user_hash, t.user_hash);
        assert_eq!(Some(addr), r.ipv6);
    }

    #[test]
    fn every_other_case_is_refused_so_the_requester_can_punch_at_once() {
        use Ipv6CallbackRefusal::*;
        let s = state_with_probe();
        let r = verified_requester(&s);
        let t = opted_in_target(&s);

        // The target never opted in.
        s.ipv6_callback_optin.remove(&t.user_hash);
        assert_eq!(plan_ipv6_callback(&s, &r, t.assigned_id).unwrap_err(), TargetNotOptedIn);
        s.ipv6_callback_optin.insert(t.user_hash);

        // The target is gone.
        assert_eq!(plan_ipv6_callback(&s, &r, 0x0000_9999).unwrap_err(), TargetGone);

        // The requester asks for itself.
        assert_eq!(plan_ipv6_callback(&s, &r, r.assigned_id).unwrap_err(), SelfTarget);

        // A HighID requester has the classic callback.
        let mut hi = r.clone();
        hi.is_high_id = true;
        assert_eq!(plan_ipv6_callback(&s, &hi, t.assigned_id).unwrap_err(), RequesterHighId);

        // An address that failed its dial-back, or has no verdict yet, is never
        // handed to a target.
        for verdict in [Some(false), None] {
            s.ipv6_probe.get_mut(&r.user_hash).unwrap().verdict = verdict;
            assert_eq!(
                plan_ipv6_callback(&s, &r, t.assigned_id).unwrap_err(),
                RequesterNotVerified
            );
        }
        s.ipv6_probe.get_mut(&r.user_hash).unwrap().verdict = Some(true);

        // The probe verdict is about one address: another one is not covered.
        let mut moved = r.clone();
        moved.ipv6 = Some("2001:db8::8".parse().unwrap());
        assert_eq!(
            plan_ipv6_callback(&s, &moved, t.assigned_id).unwrap_err(),
            RequesterNotVerified
        );

        // A requester that never announced IPv6.
        let mut plain = r.clone();
        plain.ipv6_capable = false;
        assert_eq!(plan_ipv6_callback(&s, &plain, t.assigned_id).unwrap_err(), NotOffered);
    }

    #[test]
    fn without_the_dial_back_nothing_is_forwarded_or_offered() {
        use Ipv6CallbackRefusal::*;
        let s = state_with_probe();
        let r = verified_requester(&s);
        let t = opted_in_target(&s);
        let set = |f: &dyn Fn(&mut crate::config::Config)| {
            let mut cfg = (**s.live_cfg.load()).clone();
            f(&mut cfg);
            s.live_cfg.store(std::sync::Arc::new(cfg));
        };
        // ipv6_probe off: an address is only the client's word.
        set(&|c| c.network.ipv6_probe = false);
        assert_eq!(plan_ipv6_callback(&s, &r, t.assigned_id).unwrap_err(), NotOffered);
        assert!(!crate::server::login::ipv6_callback_offered(&s, &r));
        set(&|c| c.network.ipv6_probe = true);
        // No IPv6 route on this host: the probe is not in force.
        s.ipv6_route.store(false, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(plan_ipv6_callback(&s, &r, t.assigned_id).unwrap_err(), NotOffered);
        s.ipv6_route.store(true, std::sync::atomic::Ordering::Relaxed);
        // The switch itself.
        set(&|c| c.network.ipv6_callback = false);
        assert_eq!(plan_ipv6_callback(&s, &r, t.assigned_id).unwrap_err(), NotOffered);
        set(&|c| c.network.ipv6_callback = true);
        assert!(plan_ipv6_callback(&s, &r, t.assigned_id).is_ok());
    }

    #[test]
    fn opt_in_is_taken_only_from_a_client_that_was_offered_it() {
        let s = state_with_probe();
        let t = opted_in_target(&s);
        s.ipv6_callback_optin.remove(&t.user_hash);

        // Empty payload and a feature byte with bit 0 both opt in.
        assert_eq!(apply_ipv6_callback_optin(&s, &t, &[]), Ipv6CallbackOptIn::OptedIn);
        assert!(s.ipv6_callback_optin.contains(&t.user_hash));
        // Bit 0 clear withdraws.
        assert_eq!(apply_ipv6_callback_optin(&s, &t, &[0x00]), Ipv6CallbackOptIn::OptedOut);
        assert!(!s.ipv6_callback_optin.contains(&t.user_hash));
        assert_eq!(apply_ipv6_callback_optin(&s, &t, &[0x01]), Ipv6CallbackOptIn::OptedIn);
        // Other bits are for later features and do not matter here.
        assert_eq!(apply_ipv6_callback_optin(&s, &t, &[0xFE]), Ipv6CallbackOptIn::OptedOut);

        // A client that did not announce IPv6 was never offered it: ignored.
        let mut old = t.clone();
        old.ipv6_capable = false;
        old.user_hash = [9; 16];
        assert_eq!(apply_ipv6_callback_optin(&s, &old, &[]), Ipv6CallbackOptIn::Ignored);
        assert!(!s.ipv6_callback_optin.contains(&old.user_hash));
    }

    #[test]
    fn the_announcement_goes_only_to_a_client_that_announced_ipv6() {
        use crate::server::login::{ipv6_callback_offered, IPV6CB_CALLBACK, ST_IPV6_CALLBACK};
        assert_eq!(IPV6CB_CALLBACK, 0x01);
        let s = state_with_probe();
        let mut c = client(0x0200, 3);
        c.ipv6_capable = true;
        assert!(ipv6_callback_offered(&s, &c));
        c.ipv6_capable = false;
        assert!(!ipv6_callback_offered(&s, &c));
        let _ = ST_IPV6_CALLBACK;
    }

    #[test]
    fn serverident_carries_the_announcement_only_where_it_is_offered() {
        use crate::proto::tags::read_tag_list;
        use crate::proto::TagValue;
        use crate::server::login::{build_server_ident, IPV6CB_CALLBACK, ST_IPV6_CALLBACK};
        let s = state_with_probe();
        let live = s.live_cfg.load_full();
        // hash 16 + ip 4 + port 2, then the tag count and the tags.
        let tag_of = |c: &ClientHandle| {
            let f = build_server_ident(&live, &s, c);
            let mut buf: &[u8] = &f.payload[22..];
            let n = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
            buf = &buf[4..];
            read_tag_list(&mut buf, n)
                .into_iter()
                .find(|t| t.name.as_byte() == Some(ST_IPV6_CALLBACK))
                .map(|t| t.value)
        };
        let mut c = client(0x0200, 3);
        c.ipv6_capable = true;
        assert_eq!(tag_of(&c), Some(TagValue::U8(IPV6CB_CALLBACK)));
        // No announcement of IPv6, no new tag: the SERVERIDENT is the old one.
        c.ipv6_capable = false;
        assert_eq!(tag_of(&c), None);
        // And none while the server could not keep the promise.
        c.ipv6_capable = true;
        let mut cfg = (**s.live_cfg.load()).clone();
        cfg.network.ipv6_callback = false;
        s.live_cfg.store(std::sync::Arc::new(cfg));
        let live2 = s.live_cfg.load_full();
        let f = build_server_ident(&live2, &s, &c);
        let mut buf: &[u8] = &f.payload[22..];
        let n = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        buf = &buf[4..];
        assert!(read_tag_list(&mut buf, n)
            .iter()
            .all(|t| t.name.as_byte() != Some(ST_IPV6_CALLBACK)));
    }

    #[test]
    fn ipv6_callback_fail_carries_target_and_distinct_reason_codes() {
        use std::collections::HashSet;
        use Ipv6CallbackRefusal::*;
        let all = [
            (NotOffered, 1u8),
            (RequesterHighId, 2),
            (RequesterNotVerified, 3),
            (SelfTarget, 4),
            (TargetGone, 5),
            (TargetNotOptedIn, 6),
            (TargetUnreachable, 7),
            (RateLimited, 8),
        ];
        let mut codes = HashSet::new();
        let mut counters = HashSet::new();
        for (why, expected) in all {
            assert_eq!(why.code(), expected);
            assert!(codes.insert(why.code()));
            assert!(counters.insert(why.counter()));
            assert!(why.counter().starts_with("ipv6_callback_refused_"));
            let f = build_callback_fail(0x0102_0304, why);
            assert_eq!(f.opcode, OP_CALLBACK_FAIL);
            assert_eq!(f.payload, vec![0x04, 0x03, 0x02, 0x01, expected]);
        }
    }

    #[test]
    fn withdrawn_target_is_not_treated_as_opted_in() {
        let s = state_with_probe();
        let r = verified_requester(&s);
        let t = opted_in_target(&s);
        // Simulate a target that withdrew IPv6 (`ipv6_capable = false`) even if
        // its hash were still in `ipv6_callback_optin`.
        s.clients.get_mut(&t.user_hash).unwrap().ipv6_capable = false;
        assert_eq!(
            plan_ipv6_callback(&s, &r, t.assigned_id).unwrap_err(),
            Ipv6CallbackRefusal::TargetNotOptedIn
        );
    }

    #[tokio::test]
    async fn callback_fail_carries_target_and_reason_for_both_classic_and_ipv6() {
        use futures::StreamExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let s = std::sync::Arc::new(state_with_probe());
        let s_srv = std::sync::Arc::clone(&s);
        let srv = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut framed = Framed::new(CryptStream::plain(sock), Ed2kCodec::new(65536));
            let hi = client(0x0200, 9);
            // 1. Classic 0x1C for missing target -> TargetGone (5), no IPv6 counter.
            handle_callback_request(&s_srv, &hi, 0x0000_9999, &mut framed)
                .await
                .unwrap();
            // 2. Classic 0x1C for target with closed push channel -> TargetUnreachable (7), no IPv6 counter.
            let mut unreachable_tgt = client(0x0200, 10);
            unreachable_tgt.is_high_id = false;
            unreachable_tgt.assigned_id = 0x0000_8888;
            s_srv
                .clients
                .insert(unreachable_tgt.user_hash, unreachable_tgt.clone());
            s_srv.index_client_id(unreachable_tgt.assigned_id, unreachable_tgt.user_hash);
            handle_callback_request(&s_srv, &hi, 0x0000_8888, &mut framed)
                .await
                .unwrap();
            // 3. IPv6 0x64 for missing target -> TargetGone (5), counted in IPv6 stats.
            let r = verified_requester(&s_srv);
            handle_ipv6_callback_request(&s_srv, &r, 0x0000_7777, &mut framed)
                .await
                .unwrap();
        });
        let cli = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut framed = Framed::new(cli, Ed2kCodec::new(65536));
        let f1 = framed.next().await.unwrap().unwrap();
        assert_eq!(f1.opcode, OP_CALLBACK_FAIL);
        assert_eq!(
            f1.payload,
            vec![0x99, 0x99, 0x00, 0x00, Ipv6CallbackRefusal::TargetGone.code()]
        );
        let f2 = framed.next().await.unwrap().unwrap();
        assert_eq!(f2.opcode, OP_CALLBACK_FAIL);
        assert_eq!(
            f2.payload,
            vec![0x88, 0x88, 0x00, 0x00, Ipv6CallbackRefusal::TargetUnreachable.code()]
        );
        let f3 = framed.next().await.unwrap().unwrap();
        assert_eq!(f3.opcode, OP_CALLBACK_FAIL);
        assert_eq!(
            f3.payload,
            vec![0x77, 0x77, 0x00, 0x00, Ipv6CallbackRefusal::TargetGone.code()]
        );
        srv.await.unwrap();
        // Only the 0x64 refusal bumped ipv6_callback_refused_target_gone; classic 0x1C did not.
        assert_eq!(
            s.block_stats
                .get("ipv6_callback_refused_target_gone")
                .map(|v| *v),
            Some(1)
        );
        assert_eq!(
            s.block_stats
                .get("ipv6_callback_refused_target_unreachable")
                .map(|v| *v),
            None
        );
    }
}
