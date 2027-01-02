//! In-session IPv4 firewall / port recheck (`OP_RECHECKFIREWALL`, `0x27`, issue #92).
//!
//! Matches eNode-go's `FlagFirewallRecheck` (`0x0080_0000` in `OP_IDCHANGE` TCP
//! flags) and `OP_RECHECKFIREWALL` (`0x27`, `<tcp_port u16 LE>` or empty / `0`
//! for the current session port).
//!
//! Security & consistency rules:
//! - Only IPv4 sessions whose observed address has a valid HighID (`>= 0x0100_0000`,
//!   not ending in `.0`) can be promoted. IPv6 sessions stay separate.
//! - A bare TCP connect is never sufficient: the endpoint must answer `OP_HELLO`
//!   with a matching `user_hash` (`same_client_hash`), respecting client
//!   obfuscation flags (`CAPABLE_REQUIRECRYPT` never falls back to plaintext).
//! - Results are bound to the live session generation (`same_session` + `gen`).
//!   Stale completions after disconnect or takeover are discarded.
//! - Promoting LowID → HighID retires the old LowID mapping, decrements
//!   `lowid_count_cached`, clears old LowID NAT state, updates published source
//!   records, and invalidates `smart_sources`.
//! - Changing a HighID's port updates published source records and invalidates
//!   any IPv6 reachability verification tied to the old port.
//! - Existing HighIDs are never demoted when a new port fails verification.

use crate::config::Config;
use crate::proto::opcodes::{CAPABLE_REQUIRECRYPT, CAPABLE_SUPPORTCRYPT};
use crate::proto::Frame;
use crate::server::highid_probe::{
    high_id_from_ip, is_routable, probe_identity_hash, same_client_hash,
};
use crate::server::login::{
    build_idchange, highid_identity_answer, record_highid_outcome, HighIdProbeIdent,
};
use crate::state::{ClientHandle, ServerState};
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tracing::debug;

#[derive(Debug, Clone, Copy)]
pub(crate) struct RecheckResult {
    pub gen: u64,
    pub requested_port: u16,
    /// `Some((high_id, verified_ip))` when reachability + user_hash identity verified.
    pub verified: Option<(u32, IpAddr)>,
}

/// Parse an `OP_RECHECKFIREWALL` payload.
/// Accepts only 0 bytes (current port) or 2 bytes LE (`0` = current port).
/// Any other length is malformed and returns `None`.
pub(crate) fn parse_port(payload: &[u8], current_port: u16) -> Option<u16> {
    match payload.len() {
        0 => Some(current_port),
        2 => {
            let p = u16::from_le_bytes([payload[0], payload[1]]);
            Some(if p == 0 { current_port } else { p })
        }
        _ => None,
    }
}

/// Run the identity-verified IPv4 dial-back for `OP_RECHECKFIREWALL`.
///
/// `allow_non_routable` must always be `false` in production; tests pass `true`
/// for loopback listeners.
pub(crate) async fn verify_recheck_endpoint(
    state: &ServerState,
    peer_ip: IpAddr,
    target_port: u16,
    user_hash: [u8; 16],
    server_flags: u32,
    allow_non_routable: bool,
) -> Option<(u32, IpAddr)> {
    if target_port == 0 {
        return None;
    }
    let IpAddr::V4(v4) = peer_ip else {
        // Keep IPv6-only login behaviour separate.
        return None;
    };

    let live = state.live_cfg.load();
    let probe_ip = if allow_non_routable || is_routable(peer_ip) {
        peer_ip
    } else if live.network.hairpin_lan_clients && !v4.is_loopback() && v4.is_private() {
        let this_ip = live.server.this_ip.trim().parse::<std::net::Ipv4Addr>().ok()?;
        let candidate = IpAddr::V4(this_ip);
        if is_routable(candidate) {
            candidate
        } else {
            return None;
        }
    } else {
        return None;
    };

    // Never promote an address that cannot be represented as a HighID (e.g. .0).
    let candidate_id = high_id_from_ip(probe_ip)?;

    let Some(_permit) = state.admission.probes.try_take() else {
        state.admission.note_probe_shed();
        crate::server::holepunch::count(state, "firewall_recheck_shed");
        debug!(ip = %probe_ip, port = target_port, "firewall recheck: probe ceiling full");
        return None;
    };

    let timeout_ms = live.network.login_timeout_ms;
    let ident = HighIdProbeIdent::from_config(&live);
    let outcome = if server_flags & CAPABLE_REQUIRECRYPT != 0 {
        // Strictly obfuscated: never fall back to plaintext.
        probe_identity_hash(
            probe_ip,
            target_port,
            &user_hash,
            &ident.ours,
            ident.our_id,
            ident.our_port,
            timeout_ms,
            true,
        )
        .await
    } else if server_flags & CAPABLE_SUPPORTCRYPT != 0 {
        highid_identity_answer(probe_ip, target_port, user_hash, ident, timeout_ms, true).await
    } else {
        highid_identity_answer(probe_ip, target_port, user_hash, ident, timeout_ms, false).await
    };

    match outcome {
        Ok(answered) if same_client_hash(&answered, &user_hash) => {
            if state.highid_observe.unmark(probe_ip, target_port, &user_hash) {
                state
                    .highid_observe
                    .marks_cleared
                    .fetch_add(1, Ordering::Relaxed);
            }
            Some((candidate_id, probe_ip))
        }
        Ok(other_hash) => {
            let marking = live.network.highid_downgrade_on_wrong_hash;
            let _ = record_highid_outcome(
                &state.highid_observe,
                probe_ip,
                target_port,
                user_hash,
                Ok(other_hash),
                marking,
            );
            if marking {
                let ttl = Duration::from_secs(live.network.highid_wrong_hash_ttl_secs.max(1));
                let _ = state.highid_observe.mark(probe_ip, target_port, user_hash, ttl);
            }
            None
        }
        Err(reason) => {
            debug!(
                ip = %probe_ip,
                port = target_port,
                reason,
                "firewall recheck: identity probe did not verify"
            );
            None
        }
    }
}

/// Apply a completed recheck result to the live session and return the fresh
/// `OP_IDCHANGE` frame to send, or `None` if the session is no longer current.
pub(crate) fn apply_recheck_result(
    cfg: &Config,
    state: &Arc<ServerState>,
    client: &mut ClientHandle,
    tcp_src_port: u16,
    res: RecheckResult,
) -> Option<Frame> {
    if !state
        .clients
        .get(&client.user_hash)
        .is_some_and(|e| e.same_session(client))
    {
        crate::server::holepunch::count(state, "firewall_recheck_stale");
        return None;
    }

    let old_id = client.assigned_id;
    let old_port = client.port;
    let old_ip = client.ip;
    let was_high = client.is_high_id;

    let (new_id, new_port, new_ip, promoted) = if was_high {
        // Never demote an existing HighID: its port moves only when the new port verified.
        if let Some((_, verified_ip)) = res.verified {
            (old_id, res.requested_port, verified_ip, false)
        } else {
            (old_id, old_port, old_ip, false)
        }
    } else if let Some((high_id, verified_ip)) = res.verified {
        (high_id, res.requested_port, verified_ip, true)
    } else {
        // LowID failed verification: keep LowID and record the requested port
        // (matching eNode-go firewallrecheck.go).
        (old_id, res.requested_port, old_ip, false)
    };

    // Re-check session identity under the shard write lock before mutating.
    let updated = {
        let Some(mut h) = state.clients.get_mut(&client.user_hash) else {
            crate::server::holepunch::count(state, "firewall_recheck_stale");
            return None;
        };
        if !h.same_session(client) {
            crate::server::holepunch::count(state, "firewall_recheck_stale");
            return None;
        }
        h.assigned_id = new_id;
        h.is_high_id = was_high || promoted;
        h.port = new_port;
        h.ip = new_ip;
        true
    };
    if !updated {
        return None;
    }

    client.assigned_id = new_id;
    client.is_high_id = was_high || promoted;
    client.port = new_port;
    client.ip = new_ip;

    if promoted {
        state.unindex_client_id(old_id, &client.user_hash);
        state.index_client_id(new_id, client.user_hash);
        state.lowid_count_cached.fetch_sub(1, Ordering::Relaxed);
        // Retire old LowID NAT state on promotion.
        state.natt_udp_ports.remove(&client.user_hash);
        state.natt_keepalive_seen.remove(&client.user_hash);
        state.natt_token.remove(&client.user_hash);
        state.natt_proof_counter.remove(&client.user_hash);
        state.natt_udp_ip.remove(&client.user_hash);
        state.natt_udp6.remove(&client.user_hash);
        state.ext_timed_out.remove(&client.user_hash);
        state.natt_keepalive_waiters.remove(&client.user_hash);
        crate::server::lugdunum_natt::clear_endpoint(state, &client.user_hash);
        crate::server::holepunch::count(state, "firewall_recheck_promoted");
    } else if !was_high {
        crate::server::holepunch::count(state, "firewall_recheck_kept_lowid");
    } else if new_port != old_port {
        crate::server::holepunch::count(state, "firewall_recheck_port_changed");
    } else if res.requested_port != old_port {
        crate::server::holepunch::count(state, "firewall_recheck_port_refused");
    }

    if promoted || new_port != old_port || new_ip != old_ip {
        state.update_source_endpoint_of(&client.user_hash, new_ip, new_port, promoted);
    }

    // Moving ports invalidates any prior IPv6 reachability verification tied to
    // the old port and triggers an independent re-probe if active.
    if new_port != old_port {
        if let Some(a) = client.ipv6 {
            if crate::server::ipv6_probe::active(state) {
                if crate::server::ipv6_probe::mark_pending(state, client.user_hash, a, new_port) {
                    crate::server::ipv6_probe::start(
                        state,
                        client.user_hash,
                        a,
                        new_port,
                        client.server_flags,
                    );
                }
            }
        }
    }

    Some(build_idchange(cfg, state, client, tcp_src_port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::opcodes::{OP_IDCHANGE, PROTO_EDONKEY, SRVFLG_FIREWALL_RECHECK};
    use bytes::{BufMut, BytesMut};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn test_client(
        user_hash: [u8; 16],
        assigned_id: u32,
        ip: IpAddr,
        port: u16,
        is_high_id: bool,
        server_flags: u32,
    ) -> ClientHandle {
        ClientHandle {
            user_hash,
            assigned_id,
            ip,
            port,
            udp_port: 4672,
            natt_capable: !is_high_id,
            nick: "recheck-test".into(),
            server_flags,
            is_high_id,
            ipv6_capable: false,
            ipv6: None,
            connected_at: std::time::Instant::now(),
            country: "??".into(),
            software: "eMuleQt".into(),
            software_detail: "eMuleQt".into(),
            login_fp: String::new(),
            csam_attempts: 0,
            soft_limit_warned: false,
            offer_policy: None,
            slot: Default::default(),
            tx: None,
            last_activity_ms: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        }
    }

    fn build_hello_answer(user_hash: &[u8; 16], ip: Ipv4Addr, port: u16) -> Vec<u8> {
        let mut body = BytesMut::new();
        body.put_u8(0x4C); // OP_HELLOANSWER
        body.put_slice(user_hash);
        body.put_u32_le(u32::from_le_bytes(ip.octets()));
        body.put_u16_le(port);
        body.put_u32_le(0); // tag count
        body.put_u32_le(0); // server ip
        body.put_u16_le(0); // server port

        let mut frame = BytesMut::with_capacity(6 + body.len());
        frame.put_u8(PROTO_EDONKEY);
        frame.put_u32_le(body.len() as u32);
        frame.put_slice(&body);
        frame.to_vec()
    }

    async fn spawn_hello_peer(answer_hash: [u8; 16], send_answer: bool) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let jh = tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut hdr = [0u8; 5];
            if sock.read_exact(&mut hdr).await.is_err() {
                return;
            }
            let len = u32::from_le_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
            let mut body = vec![0u8; len];
            if sock.read_exact(&mut body).await.is_err() {
                return;
            }
            if send_answer {
                let ans = build_hello_answer(&answer_hash, Ipv4Addr::LOCALHOST, port);
                let _ = sock.write_all(&ans).await;
                let _ = sock.flush().await;
            }
        });
        (port, jh)
    }

    #[test]
    fn parse_port_accepts_only_0_or_2_bytes() {
        assert_eq!(parse_port(&[], 4662), Some(4662));
        assert_eq!(parse_port(&[0, 0], 4662), Some(4662));
        assert_eq!(parse_port(&4662u16.to_le_bytes(), 1111), Some(4662));
        assert_eq!(parse_port(&[0x36, 0x12], 1111), Some(0x1236));
        assert_eq!(parse_port(&[1], 4662), None);
        assert_eq!(parse_port(&[1, 2, 3], 4662), None);
        assert_eq!(parse_port(&[1, 2, 3, 4], 4662), None);
    }

    #[test]
    fn idchange_advertises_firewall_recheck_only_when_enabled() {
        let mut cfg = Config::minimal_test_config();
        let client = test_client(
            [0x92; 16],
            123,
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
            4662,
            false,
            0x0109,
        );

        cfg.network.firewall_recheck = true;
        let state_on = ServerState::new(
            Arc::new(crate::filter::ContentFilter::new()),
            Arc::new(cfg.clone()),
        );
        let f_on = build_idchange(&cfg, &state_on, &client, 5555);
        assert_eq!(f_on.opcode, OP_IDCHANGE);
        let flags_on = u32::from_le_bytes(f_on.payload[4..8].try_into().unwrap());
        assert_ne!(flags_on & SRVFLG_FIREWALL_RECHECK, 0);

        cfg.network.firewall_recheck = false;
        let state_off = ServerState::new(
            Arc::new(crate::filter::ContentFilter::new()),
            Arc::new(cfg.clone()),
        );
        let f_off = build_idchange(&cfg, &state_off, &client, 5555);
        let flags_off = u32::from_le_bytes(f_off.payload[4..8].try_into().unwrap());
        assert_eq!(flags_off & SRVFLG_FIREWALL_RECHECK, 0);
    }

    #[tokio::test]
    async fn verify_recheck_rejects_dot_zero_ipv6_wrong_hash_and_bare_connect() {
        let mut cfg = Config::minimal_test_config();
        cfg.network.login_timeout_ms = 500;
        let state = Arc::new(ServerState::new(
            Arc::new(crate::filter::ContentFilter::new()),
            Arc::new(cfg),
        ));

        let hash_a = [0xAA; 16];
        let hash_b = [0xBB; 16];

        // IPv6 never promotes to IPv4 HighID.
        assert!(
            verify_recheck_endpoint(
                &state,
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
                4662,
                hash_a,
                0,
                true,
            )
            .await
            .is_none()
        );

        // IPv4 ending in .0 has no HighID.
        assert!(
            verify_recheck_endpoint(
                &state,
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)),
                4662,
                hash_a,
                0,
                true,
            )
            .await
            .is_none()
        );

        // Bare TCP accept without OP_HELLOANSWER must fail verification.
        let (silent_port, j1) = spawn_hello_peer(hash_a, false).await;
        assert!(
            verify_recheck_endpoint(
                &state,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                silent_port,
                hash_a,
                0,
                true,
            )
            .await
            .is_none()
        );
        let _ = j1.await;

        // Shared egress IP: Client B probing Client A's port gets Client A's hash -> rejected.
        let (peer_a_port, j2) = spawn_hello_peer(hash_a, true).await;
        assert!(
            verify_recheck_endpoint(
                &state,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                peer_a_port,
                hash_b,
                0,
                true,
            )
            .await
            .is_none()
        );
        let _ = j2.await;

        // Matching hash succeeds and returns HighID.
        let (ok_port, j3) = spawn_hello_peer(hash_a, true).await;
        let ok = verify_recheck_endpoint(
            &state,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            ok_port,
            hash_a,
            0,
            true,
        )
        .await;
        let _ = j3.await;
        assert_eq!(
            ok,
            Some((u32::from_le_bytes(Ipv4Addr::LOCALHOST.octets()), IpAddr::V4(Ipv4Addr::LOCALHOST)))
        );

        // REQUIRECRYPT peer that speaks plain only must NOT fall back to plaintext.
        let (plain_port, j4) = spawn_hello_peer(hash_a, true).await;
        let denied = verify_recheck_endpoint(
            &state,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            plain_port,
            hash_a,
            CAPABLE_SUPPORTCRYPT | CAPABLE_REQUIRECRYPT,
            true,
        )
        .await;
        let _ = j4.await;
        assert!(denied.is_none(), "REQUIRECRYPT must never fall back to plaintext");
    }

    #[tokio::test]
    async fn promotion_port_change_refusal_and_stale_result() {
        let mut cfg = Config::minimal_test_config();
        cfg.network.ipv6_publish_sources = true;
        cfg.network.ipv6_probe = true;
        let state = Arc::new(ServerState::new(
            Arc::new(crate::filter::ContentFilter::new()),
            Arc::new(cfg.clone()),
        ));
        state.ipv6_route.store(true, Ordering::Relaxed);

        let uh = [0x42; 16];
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
        let high_id = high_id_from_ip(ip).unwrap();
        let low_id = 77u32;

        let mut c = test_client(uh, low_id, ip, 4662, false, 0x0109);
        let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9);
        c.ipv6 = Some(v6);
        state.clients.insert(uh, c.clone());
        state.index_client_id(low_id, uh);
        state.lowid_count_cached.fetch_add(1, Ordering::Relaxed);
        state.natt_udp_ports.insert(uh, (4672, std::time::Instant::now()));
        state.natt_token.insert(uh, [0x11; 16]);
        state.client_ipv6.insert(uh, v6);

        let fhash = [0x55; 16];
        state.add_file_with_source(fhash, 1000, "sample.bin".into(), (uh, ip, 4662, true));
        state.smart_sources.put_kind(fhash, false, vec![1, 2, 3], vec![0]);

        // 1. Failed recheck on LowID keeps LowID and records requested port 4665.
        let kept = apply_recheck_result(
            &cfg,
            &state,
            &mut c,
            50000,
            RecheckResult {
                gen: 1,
                requested_port: 4665,
                verified: None,
            },
        )
        .unwrap();
        assert_eq!(u32::from_le_bytes(kept.payload[0..4].try_into().unwrap()), low_id);
        assert_eq!(c.port, 4665);
        assert!(!c.is_high_id);
        assert_eq!(state.clients.get(&uh).unwrap().port, 4665);
        // Source endpoint updated to 4665 and cache invalidated.
        let src_port = state
            .file_slab
            .with_record_by_hash(&fhash, |_, r| r.sources[0].port())
            .unwrap();
        assert_eq!(src_port, 4665);
        assert!(state.smart_sources.get_kind_with(&fhash, false, |_, _| ()).is_none());

        // 2. Verified recheck promotes LowID -> HighID on port 4668.
        state.smart_sources.put_kind(fhash, false, vec![4, 5, 6], vec![0]);
        let promoted = apply_recheck_result(
            &cfg,
            &state,
            &mut c,
            50000,
            RecheckResult {
                gen: 2,
                requested_port: 4668,
                verified: Some((high_id, ip)),
            },
        )
        .unwrap();
        assert_eq!(u32::from_le_bytes(promoted.payload[0..4].try_into().unwrap()), high_id);
        assert!(c.is_high_id);
        assert_eq!(c.port, 4668);
        assert!(state.client_by_assigned_id(low_id).is_none());
        assert_eq!(state.client_by_assigned_id(high_id).unwrap().user_hash, uh);
        assert_eq!(state.lowid_count_cached.load(Ordering::Relaxed), 0);
        assert!(!state.natt_udp_ports.contains_key(&uh));
        assert!(!state.natt_token.contains_key(&uh));
        assert!(state.smart_sources.get_kind_with(&fhash, false, |_, _| ()).is_none());
        // IPv6 verification tied to the old port must be cleared.
        assert!(!state.client_ipv6.contains_key(&uh));
        let (sid, sport) = state
            .file_slab
            .with_record_by_hash(&fhash, |_, r| (r.sources[0].ipv4, r.sources[0].port()))
            .unwrap();
        assert_eq!(sid, high_id);
        assert_eq!(sport, 4668);

        // 3. Refused port change on HighID keeps HighID and old port 4668.
        let refused = apply_recheck_result(
            &cfg,
            &state,
            &mut c,
            50000,
            RecheckResult {
                gen: 3,
                requested_port: 9999,
                verified: None,
            },
        )
        .unwrap();
        assert_eq!(u32::from_le_bytes(refused.payload[0..4].try_into().unwrap()), high_id);
        assert!(c.is_high_id);
        assert_eq!(c.port, 4668);

        // 4. Stale completion after session replacement is discarded.
        let replacement = test_client(uh, high_id, ip, 4700, true, 0x0109);
        state.clients.insert(uh, replacement);
        let stale = apply_recheck_result(
            &cfg,
            &state,
            &mut c,
            50000,
            RecheckResult {
                gen: 4,
                requested_port: 8888,
                verified: Some((high_id, ip)),
            },
        );
        assert!(stale.is_none());
        assert_eq!(state.clients.get(&uh).unwrap().port, 4700);
    }
}
