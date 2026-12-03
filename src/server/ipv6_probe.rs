//! Dial-back of a client's IPv6 before it is published as a source (issue #43).
//!
//! A client tells the server its IPv6 in `CT_MOD_IP_V6` (or in
//! `OP_IPV6_UPDATE`), nearly always over an IPv4 session, so nothing has
//! checked the address. Most dual-stack homes have a global address behind a
//! router that drops unsolicited inbound IPv6: published as-is, it sends
//! requesters to an address that never answers, and a client cannot test its
//! own inbound IPv6 before peers dial it.
//!
//! So the server dials `[v6]:login port` with the identity probe the HighID
//! check uses: the answer must carry the user hash that logged in, since the
//! address is only the client's word. Until it succeeds the client is handled
//! as one without IPv6 — not published, though it stays sentinel-capable. The
//! verdict goes back in `ST_IPV6_STATUS`: `HAVE|REACHABLE|PROBED` on success,
//! `HAVE|PROBED` on failure, in a fresh `OP_SERVERIDENT`.
//!
//! Active only when the server publishes IPv6 sources, `network.ipv6_probe`
//! is on and the server has an IPv6 route to dial with; it then sets
//! `SRVFLG_IPV6_PROBE` (0x400000) in `OP_IDCHANGE`. Otherwise everything
//! works as before: the address is published on trust, status `HAVE|REACHABLE`.

use crate::proto::Frame;
use crate::state::{ServerState, UserHash};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

static NEXT_GEN: AtomicU64 = AtomicU64::new(1);

fn next_gen() -> u64 {
    NEXT_GEN.fetch_add(1, Ordering::Relaxed)
}

/// One client's probe: the endpoint `(addr, port)` it is about, its generation,
/// and the verdict (None while it runs, or when it could not run).
#[derive(Debug, Clone, Copy)]
pub struct Probe {
    pub addr: Ipv6Addr,
    pub port: u16,
    pub verdict: Option<bool>,
    pub at: Instant,
    /// Dials currently used out of `MAX_DIALS`. Refilled over time at one per
    /// `DIAL_REFILL_INTERVAL` (issue #67).
    pub dials: u8,
    /// Anchor timestamp for the dial refill clock (separate from `at`, which
    /// resets on `mark_pending`/`conclude`/`sweep` so activity never starves
    /// refill).
    pub refill_at: Instant,
    /// True when `start()` skipped launching this pending probe (session dial
    /// limit or global probe ceiling), so a later `mark_pending` for the same
    /// `(addr, port)` does not mistake it for an in-flight probe.
    pub skipped: bool,
    /// Monotonic token per probe entry (issue #66), so a delayed verdict from
    /// an earlier session or superseded attempt cannot apply to a newer one.
    pub gen: u64,
}

/// Dials per session. The login address and a few `OP_IPV6_UPDATE` changes;
/// past that a new address stays unpublished until a dial refills.
pub const MAX_DIALS: u8 = 4;

/// Interval after which one spent dial is given back to the session, up to
/// `MAX_DIALS` (issue #67). Keeps the burst cap at 4 (#53) while allowing
/// long-running sessions to re-test after ISP prefix rotations or pinhole
/// cycles (at most 48 extra dials/day).
pub const DIAL_REFILL_INTERVAL: Duration = Duration::from_secs(30 * 60);

impl Probe {
    /// Effective dials used at `now`, accounting for dials returned since `refill_at`.
    fn effective_dials(&self, now: Instant) -> u8 {
        if self.dials == 0 {
            return 0;
        }
        let step = DIAL_REFILL_INTERVAL.as_secs();
        let elapsed = now.saturating_duration_since(self.refill_at).as_secs();
        let gained = (elapsed / step).min(u64::from(self.dials)) as u8;
        self.dials - gained
    }

    /// Give back one dial per full `DIAL_REFILL_INTERVAL` elapsed since
    /// `refill_at`, preserving any partial interval remainder while dials > 0.
    fn refill(&mut self, now: Instant) {
        if self.dials == 0 {
            self.refill_at = now;
            return;
        }
        let step = DIAL_REFILL_INTERVAL.as_secs();
        let elapsed = now.saturating_duration_since(self.refill_at).as_secs();
        let gained = (elapsed / step).min(u64::from(self.dials)) as u8;
        if gained > 0 {
            self.dials -= gained;
            if self.dials == 0 {
                self.refill_at = now;
            } else {
                self.refill_at += DIAL_REFILL_INTERVAL * u32::from(gained);
            }
        }
    }
}

/// Is the dial-back in force?
pub fn active(state: &ServerState) -> bool {
    let live = state.live_cfg.load();
    live.network.ipv6_probe
        && live.network.ipv6_publish_sources
        && state.ipv6_route.load(Ordering::Relaxed)
}

/// Does this host have a route to the IPv6 internet? A UDP "connect" picks a
/// source address and route without sending anything.
pub fn detect_route() -> bool {
    std::net::UdpSocket::bind("[::]:0")
        .and_then(|s| s.connect("[2001:4860:4860::8888]:53").map(|_| s))
        .and_then(|s| s.local_addr())
        .map(|a| matches!(a.ip(), IpAddr::V6(v6) if !v6.is_loopback() && !v6.is_unspecified()))
        .unwrap_or(false)
}

/// The verdict for `addr`, when the last probe was about that address.
pub fn verdict(state: &ServerState, user_hash: &UserHash, addr: Ipv6Addr) -> Option<bool> {
    state
        .ipv6_probe
        .get(user_hash)
        .filter(|p| p.addr == addr)
        .and_then(|p| p.verdict)
}

/// `ST_IPV6_STATUS` bits for a client holding `addr`.
pub fn status_bits(state: &ServerState, user_hash: &UserHash, addr: Option<Ipv6Addr>) -> u8 {
    use crate::server::login::{
        IPV6ST_HAVE as HAVE, IPV6ST_PROBED as PROBED, IPV6ST_REACHABLE as REACHABLE,
    };
    let Some(a) = addr else { return 0 };
    if !active(state) {
        // On trust, as before the probe existed.
        return HAVE | REACHABLE;
    }
    match verdict(state, user_hash, a) {
        Some(true) => HAVE | REACHABLE | PROBED,
        Some(false) => HAVE | PROBED,
        // Running: no claim yet.
        None => HAVE,
    }
}

/// Hold `addr` back until its probe has run: not published, status `HAVE`.
/// Called before the welcome batch at login, so its `OP_SERVERIDENT` cannot
/// claim more than that. Returns whether a probe should start: not when this
/// address passed (re-applied) or has a probe running.
///
/// The same address after a FAILED probe is dialled again (issue #60), within
/// the session's `MAX_DIALS`. A client sends it again when something changed
/// on its side, typically an inbound pinhole its router opened after the
/// login (UPnP IGD2); before, the failure stood until the next login.
pub fn mark_pending(state: &ServerState, user_hash: UserHash, addr: Ipv6Addr, port: u16) -> bool {
    let prev = state.ipv6_probe.get(&user_hash).map(|p| *p);
    if let Some(p) = prev.filter(|p| p.addr == addr && p.port == port) {
        match p.verdict {
            Some(true) => {
                state.client_ipv6.insert(user_hash, addr);
                return false;
            }
            // In-flight probe: keep waiting for its verdict. If start() skipped
            // it (session dial limit or global probe ceiling), allow re-queuing.
            None if !p.skipped => {
                state.client_ipv6.remove(&user_hash);
                return false;
            }
            // Failed or skipped: falls through to a new pending entry, same count.
            None | Some(false) => {}
        }
    }
    let now = Instant::now();
    let (dials, refill_at) = prev.map_or((0, now), |p| (p.dials, p.refill_at));
    state.client_ipv6.remove(&user_hash);
    state.ipv6_probe.insert(
        user_hash,
        Probe {
            addr,
            port,
            verdict: None,
            at: now,
            dials,
            refill_at,
            skipped: false,
            gen: next_gen(),
        },
    );
    true
}

/// The client withdrew its IPv6 (`OP_IPV6_UPDATE` with the zero address).
/// The entry stays, so its dial count lasts the session (issue #53): only
/// the address goes, and a settled verdict keeps the minute's sweep from
/// retrying it. The next address starts from the same count.
pub fn withdraw(state: &ServerState, user_hash: UserHash) {
    if let Some(mut p) = state.ipv6_probe.get_mut(&user_hash) {
        p.addr = Ipv6Addr::UNSPECIFIED;
        p.verdict = Some(false);
    }
}

/// Dial `[addr]:port` and expect `user_hash`; `mark_pending` first. On the
/// verdict, publish (or not) and send the session a fresh `OP_SERVERIDENT`.
/// Left unpublished when the server-wide probe ceiling is full or the
/// session has used its dials.
pub fn start(
    state: &Arc<ServerState>,
    user_hash: UserHash,
    addr: Ipv6Addr,
    port: u16,
    client_flags: u32,
) {
    start_at(state, user_hash, addr, port, client_flags, Instant::now());
}

fn start_at(
    state: &Arc<ServerState>,
    user_hash: UserHash,
    addr: Ipv6Addr,
    port: u16,
    client_flags: u32,
    now: Instant,
) {
    let (permit, gen) = {
        let Some(mut p) = state.ipv6_probe.get_mut(&user_hash) else {
            return;
        };
        if p.addr != addr || p.port != port || p.verdict.is_some() {
            return;
        }
        p.refill(now);
        if p.dials >= MAX_DIALS {
            p.skipped = true;
            drop(p);
            crate::server::holepunch::count(state, "ipv6_probe_skipped_limit");
            return;
        }
        let Some(permit) = state.admission.probes.try_take() else {
            p.skipped = true;
            drop(p);
            crate::server::holepunch::count(state, "ipv6_probe_skipped_busy");
            return;
        };
        if p.dials == 0 {
            // Start the refill clock when the first dial is actually spent.
            p.refill_at = now;
        }
        p.dials += 1;
        p.skipped = false;
        (permit, p.gen)
    };
    crate::server::holepunch::count(state, "ipv6_probe_started");
    let live = state.live_cfg.load_full();
    let ident = crate::server::login::HighIdProbeIdent::from_config(&live);
    let timeout_ms = live.network.login_timeout_ms;
    let supports_crypt = client_flags & crate::server::login::SRVCAP_SUPPORTCRYPT != 0;
    let state = Arc::clone(state);
    tokio::spawn(async move {
        let _permit = permit;
        let answer = crate::server::login::highid_identity_answer(
            IpAddr::V6(addr),
            port,
            user_hash,
            ident,
            timeout_ms,
            supports_crypt,
        )
        .await;
        let ok = matches!(&answer, Ok(h) if crate::server::highid_probe::same_client_hash(h, &user_hash));
        crate::server::holepunch::count(
            &state,
            match &answer {
                Ok(_) if ok => "ipv6_probe_ok",
                Ok(_) => "ipv6_probe_wrong_hash",
                Err(_) => "ipv6_probe_no_answer",
            },
        );
        // Why there was no answer: dropped on the way (a firewall that
        // discards: timeout), turned away (refused: the host is reachable
        // but nothing takes the port on IPv6, or a rejecting firewall), no
        // route (unreachable), or something answered but not as a client.
        if let Err(e) = &answer {
            crate::server::holepunch::count(&state, fail_key(e));
        }
        conclude(&state, user_hash, addr, port, gen, ok);
    });
}

/// Each minute: recheck the route, drop entries of sessions gone without
/// the logout path, and retry a probe that never ran (the ceiling was full)
/// once it has waited a minute, within the session's dials.
pub fn sweep(state: &Arc<ServerState>) {
    state.ipv6_route.store(detect_route(), Ordering::Relaxed);
    sweep_at(state, Instant::now());
}

fn sweep_at(state: &Arc<ServerState>, now: Instant) {
    state
        .ipv6_probe
        .retain(|h, _| state.clients.contains_key(h));
    state
        .ipv6_callback_optin
        .retain(|h| state.clients.contains_key(h));
    if !active(state) {
        return;
    }
    let stalled: Vec<(UserHash, Ipv6Addr, u16)> = state
        .ipv6_probe
        .iter()
        .filter(|p| {
            p.verdict.is_none()
                && p.effective_dials(now) < MAX_DIALS
                && now.saturating_duration_since(p.at).as_secs() >= 60
        })
        .map(|p| (*p.key(), p.addr, p.port))
        .collect();
    for (h, a, probe_port) in stalled {
        let Some((port, flags, cur)) = state
            .clients
            .get(&h)
            .map(|c| (c.port, c.server_flags, c.ipv6))
        else {
            continue;
        };
        if cur == Some(a) && port == probe_port {
            if let Some(mut p) = state.ipv6_probe.get_mut(&h) {
                p.at = now;
            }
            start_at(state, h, a, port, flags, now);
        }
    }
}

/// The counter for a probe that got no answer, by stage.
fn fail_key(e: &str) -> &'static str {
    match e {
        "connect timeout" => "ipv6_probe_fail_timeout",
        "connect refused" => "ipv6_probe_fail_refused",
        "connect unreachable" => "ipv6_probe_fail_unreachable",
        _ => "ipv6_probe_fail_after_connect",
    }
}

/// Record the verdict and act on it, if the active session still holds
/// `(addr, port)` and the same probe generation `gen` (issue #66).
pub fn conclude(
    state: &ServerState,
    user_hash: UserHash,
    addr: Ipv6Addr,
    port: u16,
    gen: u64,
    ok: bool,
) {
    let Some(client) = state.clients.get(&user_hash).map(|c| c.clone()) else {
        state.ipv6_probe.remove_if(&user_hash, |_, p| p.gen == gen);
        return;
    };
    if client.ipv6 != Some(addr) || client.port != port {
        // Superseded by an OP_IPV6_UPDATE or a replacement session; its own
        // probe decides.
        return;
    }
    match state.ipv6_probe.get_mut(&user_hash) {
        Some(mut p) if p.addr == addr && p.port == port && p.gen == gen => {
            p.verdict = Some(ok);
            p.at = Instant::now();
        }
        // Replaced by a newer probe (or another session) meanwhile.
        _ => return,
    }
    if ok {
        state.client_ipv6.insert(user_hash, addr);
    } else {
        state.client_ipv6.remove(&user_hash);
    }
    let live = state.live_cfg.load();
    let ident: Frame = crate::server::login::build_server_ident(&live, state, &client);
    let outcome = client.send_frame(ident);
    state
        .admission
        .push
        .note(crate::admission::PushKind::Holepunch, outcome);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn on(s: &ServerState) {
        let mut cfg = (**s.live_cfg.load()).clone();
        cfg.network.ipv6_publish_sources = true;
        cfg.network.ipv6_probe = true;
        s.live_cfg.store(Arc::new(cfg));
        s.ipv6_route.store(true, Ordering::Relaxed);
    }

    #[test]
    fn the_status_follows_the_verdict() {
        let s = ServerState::for_test();
        let a: Ipv6Addr = "2001:db8::7".parse().unwrap();
        let h = [7u8; 16];
        // Off: on trust, as before.
        assert_eq!(status_bits(&s, &h, Some(a)), 0x03);
        assert_eq!(status_bits(&s, &h, None), 0);
        on(&s);
        assert_eq!(status_bits(&s, &h, Some(a)), 0x01, "running: HAVE only");
        let mut rx = s.register_test_client_at(h, 5, false, 0, "10.0.0.5".parse().unwrap());
        s.clients.get_mut(&h).unwrap().ipv6 = Some(a);
        assert!(mark_pending(&s, h, a, 4662));
        assert!(!mark_pending(&s, h, a, 4662), "already running");
        let g1 = s.ipv6_probe.get(&h).unwrap().gen;
        conclude(&s, h, a, 4662, g1, true);
        assert_eq!(status_bits(&s, &h, Some(a)), 0x07);
        assert_eq!(s.client_ipv6.get(&h).map(|e| *e), Some(a), "published");
        assert!(rx.try_recv().is_ok(), "a fresh SERVERIDENT went out");
        conclude(&s, h, a, 4662, g1, false);
        assert_eq!(status_bits(&s, &h, Some(a)), 0x05);
        assert!(s.client_ipv6.get(&h).is_none(), "withdrawn");
        // The same address again after a failure is dialled again (#60).
        assert!(mark_pending(&s, h, a, 4662));
        assert_eq!(status_bits(&s, &h, Some(a)), 0x01, "running again");
        assert!(!mark_pending(&s, h, a, 4662), "already running");
        // ... and after a success it keeps its verdict, no new dial.
        let g2 = s.ipv6_probe.get(&h).unwrap().gen;
        conclude(&s, h, a, 4662, g2, true);
        assert!(!mark_pending(&s, h, a, 4662));
        assert_eq!(status_bits(&s, &h, Some(a)), 0x07);
        assert_eq!(s.client_ipv6.get(&h).map(|e| *e), Some(a));
        conclude(&s, h, a, 4662, g2, false);
        // A verdict about another address does not count.
        let b: Ipv6Addr = "2001:db8::8".parse().unwrap();
        assert_eq!(status_bits(&s, &h, Some(b)), 0x01);
        assert!(mark_pending(&s, h, b, 4662), "a new address is dialled");
        assert!(s.client_ipv6.get(&h).is_none());
    }

    /// Issue #53: a withdraw between addresses does not reset the session's
    /// dials. Login address, then withdraw + new address, again and again:
    /// the fifth dial is skipped.
    #[tokio::test]
    async fn a_withdraw_keeps_the_dial_count() {
        let s = Arc::new(ServerState::for_test());
        on(&s);
        let h = [9u8; 16];
        let _rx = s.register_test_client_at(h, 5, false, 0, "10.0.0.9".parse().unwrap());
        // The dials themselves go nowhere (documentation prefix, 1 ms).
        let mut cfg = (**s.live_cfg.load()).clone();
        cfg.network.login_timeout_ms = 1;
        s.live_cfg.store(Arc::new(cfg));
        s.clients.get_mut(&h).unwrap().port = 1;
        for i in 1..=6u16 {
            let a = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i);
            s.clients.get_mut(&h).unwrap().ipv6 = Some(a);
            assert!(mark_pending(&s, h, a, 1));
            start(&s, h, a, 1, 0);
            withdraw(&s, h);
            s.clients.get_mut(&h).unwrap().ipv6 = None;
        }
        assert_eq!(s.ipv6_probe.get(&h).map(|p| p.dials), Some(MAX_DIALS));
        assert_eq!(s.block_stats.get("ipv6_probe_skipped_limit").map(|v| *v), Some(2));
        // The withdrawn entry is settled: the sweep does not dial it.
        assert_eq!(s.ipv6_probe.get(&h).map(|p| (p.addr, p.verdict)), Some((Ipv6Addr::UNSPECIFIED, Some(false))));
    }

    /// Issue #60: the login address fails, the client sends it again once
    /// its pinhole is open: a second dial. Repeated, the 5th is skipped.
    #[tokio::test]
    async fn a_repeated_failed_address_is_dialled_again_within_the_limit() {
        let s = Arc::new(ServerState::for_test());
        on(&s);
        let h = [10u8; 16];
        let _rx = s.register_test_client_at(h, 5, false, 0, "10.0.0.10".parse().unwrap());
        let mut cfg = (**s.live_cfg.load()).clone();
        cfg.network.login_timeout_ms = 1;
        s.live_cfg.store(Arc::new(cfg));
        let a: Ipv6Addr = "2001:db8::60".parse().unwrap();
        {
            let mut c = s.clients.get_mut(&h).unwrap();
            c.port = 1;
            c.ipv6 = Some(a);
        }
        for _ in 1..=6 {
            if mark_pending(&s, h, a, 1) {
                start(&s, h, a, 1, 0);
            }
            // The dial's own verdict, as it would come back: no answer.
            if let Some(p) = s.ipv6_probe.get(&h).map(|p| *p) {
                if p.verdict.is_none() {
                    conclude(&s, h, a, 1, p.gen, false);
                }
            }
        }
        assert_eq!(s.ipv6_probe.get(&h).map(|p| p.dials), Some(MAX_DIALS));
        assert_eq!(s.block_stats.get("ipv6_probe_skipped_limit").map(|v| *v), Some(2));
    }

    /// Issue #66: a delayed dial-back verdict from an earlier session or port
    /// never applies to a replacement session holding the same IPv6 address.
    #[test]
    fn delayed_verdict_does_not_apply_to_replacement_session() {
        let s = ServerState::for_test();
        on(&s);
        let h = [0x66u8; 16];
        let a: Ipv6Addr = "2001:db8::66".parse().unwrap();

        // Session 1 at port 4662 starts a probe.
        let _rx1 = s.register_test_client_at(h, 5, false, 0, "10.0.0.6".parse().unwrap());
        s.clients.get_mut(&h).unwrap().ipv6 = Some(a);
        assert!(mark_pending(&s, h, a, 4662));
        let g1 = s.ipv6_probe.get(&h).unwrap().gen;

        // Session 2 replaces it on the same address at port 4663.
        let mut rx2 = s.register_test_client_at(h, 6, false, 0, "10.0.0.6".parse().unwrap());
        {
            let mut c = s.clients.get_mut(&h).unwrap();
            c.port = 4663;
            c.ipv6 = Some(a);
        }
        assert!(mark_pending(&s, h, a, 4663));
        let g2 = s.ipv6_probe.get(&h).unwrap().gen;
        assert_ne!(g1, g2);

        // Session 1's delayed verdict arrives: must not touch session 2.
        conclude(&s, h, a, 4662, g1, true);
        assert_eq!(s.ipv6_probe.get(&h).unwrap().verdict, None);
        assert!(s.client_ipv6.get(&h).is_none());
        assert!(rx2.try_recv().is_err());

        // Same port in session 3: generation still separates the probes.
        let mut rx3 = s.register_test_client_at(h, 7, false, 0, "10.0.0.6".parse().unwrap());
        {
            let mut c = s.clients.get_mut(&h).unwrap();
            c.port = 4662;
            c.ipv6 = Some(a);
        }
        assert!(mark_pending(&s, h, a, 4662));
        let g3 = s.ipv6_probe.get(&h).unwrap().gen;
        assert_ne!(g1, g3);

        // Delayed failure for g1 must not fail g3, nor delayed success publish it.
        conclude(&s, h, a, 4662, g1, false);
        conclude(&s, h, a, 4662, g1, true);
        assert_eq!(s.ipv6_probe.get(&h).unwrap().verdict, None);
        assert!(s.client_ipv6.get(&h).is_none());
        assert!(rx3.try_recv().is_err());

        // Real verdict for g3 applies normally.
        conclude(&s, h, a, 4662, g3, true);
        assert_eq!(s.ipv6_probe.get(&h).unwrap().verdict, Some(true));
        assert_eq!(s.client_ipv6.get(&h).map(|e| *e), Some(a));
        assert!(rx3.try_recv().is_ok());

        // If the client entry temporarily disappears while g1 concludes, g3 is kept.
        assert!(mark_pending(&s, h, "2001:db8::67".parse().unwrap(), 4662));
        s.clients.remove(&h);
        conclude(&s, h, a, 4662, g1, false);
        assert!(s.ipv6_probe.contains_key(&h));
    }

    /// Audit: a busy-skip (probe ceiling full) must not consume a session dial.
    #[test]
    fn busy_skip_does_not_burn_session_dials() {
        let s = Arc::new(ServerState::for_test());
        on(&s);
        let h = [0x11u8; 16];
        let a: Ipv6Addr = "2001:db8::11".parse().unwrap();
        let _rx = s.register_test_client_at(h, 5, false, 0, "10.0.0.11".parse().unwrap());
        s.clients.get_mut(&h).unwrap().ipv6 = Some(a);
        assert!(mark_pending(&s, h, a, 4662));

        // Drain all global probe permits.
        let mut held = Vec::new();
        while let Some(p) = s.admission.probes.try_take() {
            held.push(p);
        }
        start(&s, h, a, 4662, 0);
        assert_eq!(s.ipv6_probe.get(&h).map(|p| p.dials), Some(0));
        assert_eq!(s.block_stats.get("ipv6_probe_skipped_busy").map(|v| *v), Some(1));
    }

    /// Issue #67: a long session recovers one dial per `DIAL_REFILL_INTERVAL`
    /// up to `MAX_DIALS`, while keeping the burst limit at 4.
    #[tokio::test]
    async fn dial_budget_refills_over_time() {
        let s = Arc::new(ServerState::for_test());
        on(&s);
        let h = [0x67u8; 16];
        let _rx = s.register_test_client_at(h, 5, false, 0, "10.0.0.67".parse().unwrap());
        let mut cfg = (**s.live_cfg.load()).clone();
        cfg.network.login_timeout_ms = 1;
        s.live_cfg.store(Arc::new(cfg));
        s.clients.get_mut(&h).unwrap().port = 1;

        let t0 = Instant::now();
        for i in 1..=MAX_DIALS {
            let a = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, u16::from(i));
            s.clients.get_mut(&h).unwrap().ipv6 = Some(a);
            assert!(mark_pending(&s, h, a, 1));
            start_at(&s, h, a, 1, 0, t0);
        }
        assert_eq!(s.ipv6_probe.get(&h).map(|p| p.dials), Some(MAX_DIALS));

        // 5th address immediately and at +29m: still capped.
        let a5 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 5);
        s.clients.get_mut(&h).unwrap().ipv6 = Some(a5);
        assert!(mark_pending(&s, h, a5, 1));
        start_at(&s, h, a5, 1, 0, t0 + Duration::from_secs(29 * 60));
        assert_eq!(s.block_stats.get("ipv6_probe_skipped_limit").map(|v| *v), Some(1));

        // At +30m: one dial refills and succeeds, consuming the refilled slot (back to 4).
        assert!(mark_pending(&s, h, a5, 1));
        start_at(&s, h, a5, 1, 0, t0 + DIAL_REFILL_INTERVAL);
        assert_eq!(s.ipv6_probe.get(&h).map(|p| p.dials), Some(MAX_DIALS));
        assert_eq!(s.block_stats.get("ipv6_probe_started").map(|v| *v), Some(u64::from(MAX_DIALS) + 1));

        // A 6th address right after is skipped again (burst stays capped at 1 per interval once empty).
        let a6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 6);
        s.clients.get_mut(&h).unwrap().ipv6 = Some(a6);
        assert!(mark_pending(&s, h, a6, 1));
        start_at(&s, h, a6, 1, 0, t0 + DIAL_REFILL_INTERVAL);
        assert_eq!(s.block_stats.get("ipv6_probe_skipped_limit").map(|v| *v), Some(2));

        // After 5 intervals past t0 + 30m: effective_dials and refill saturate cleanly at 0.
        let far = t0 + DIAL_REFILL_INTERVAL * 6;
        assert_eq!(s.ipv6_probe.get(&h).unwrap().effective_dials(far), 0);
        assert!(mark_pending(&s, h, a6, 1));
        start_at(&s, h, a6, 1, 0, far);
        assert_eq!(s.ipv6_probe.get(&h).map(|p| p.dials), Some(1));
    }

    /// Issue #67: re-advertising the same (addr, port) after a limit-skip is not
    /// mistaken for an in-flight probe and launches once a dial refills.
    #[tokio::test]
    async fn same_address_after_limit_skip_retries_once_refilled() {
        let s = Arc::new(ServerState::for_test());
        on(&s);
        let h = [0x68u8; 16];
        let _rx = s.register_test_client_at(h, 5, false, 0, "10.0.0.68".parse().unwrap());
        let mut cfg = (**s.live_cfg.load()).clone();
        cfg.network.login_timeout_ms = 1;
        s.live_cfg.store(Arc::new(cfg));
        s.clients.get_mut(&h).unwrap().port = 1;

        let t0 = Instant::now();
        for i in 1..=MAX_DIALS {
            let a = Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, u16::from(i));
            s.clients.get_mut(&h).unwrap().ipv6 = Some(a);
            assert!(mark_pending(&s, h, a, 1));
            start_at(&s, h, a, 1, 0, t0);
        }

        // 5th address (same address sent repeatedly): skipped on limit.
        let a5 = Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 5);
        s.clients.get_mut(&h).unwrap().ipv6 = Some(a5);
        assert!(mark_pending(&s, h, a5, 1));
        start_at(&s, h, a5, 1, 0, t0);
        assert!(s.ipv6_probe.get(&h).unwrap().skipped);
        assert_eq!(s.ipv6_probe.get(&h).unwrap().verdict, None);

        // Once refilled, mark_pending for the SAME (a5, 1) returns true and launches.
        assert!(mark_pending(&s, h, a5, 1));
        start_at(&s, h, a5, 1, 0, t0 + DIAL_REFILL_INTERVAL);
        assert!(!s.ipv6_probe.get(&h).unwrap().skipped);
        assert_eq!(s.block_stats.get("ipv6_probe_started").map(|v| *v), Some(u64::from(MAX_DIALS) + 1));
    }

    /// Issue #67: a pending probe skipped on the dial limit is retried by
    /// `sweep_at` once a dial has refilled.
    #[tokio::test]
    async fn sweep_retries_limit_skipped_probe_after_refill() {
        let s = Arc::new(ServerState::for_test());
        on(&s);
        let h = [0x69u8; 16];
        let _rx = s.register_test_client_at(h, 5, false, 0, "10.0.0.69".parse().unwrap());
        let mut cfg = (**s.live_cfg.load()).clone();
        cfg.network.login_timeout_ms = 1;
        s.live_cfg.store(Arc::new(cfg));
        s.clients.get_mut(&h).unwrap().port = 1;

        let t0 = Instant::now();
        for i in 1..=MAX_DIALS {
            let a = Ipv6Addr::new(0x2001, 0xdb8, 0, 2, 0, 0, 0, u16::from(i));
            s.clients.get_mut(&h).unwrap().ipv6 = Some(a);
            assert!(mark_pending(&s, h, a, 1));
            start_at(&s, h, a, 1, 0, t0);
        }

        let a5 = Ipv6Addr::new(0x2001, 0xdb8, 0, 2, 0, 0, 0, 5);
        s.clients.get_mut(&h).unwrap().ipv6 = Some(a5);
        assert!(mark_pending(&s, h, a5, 1));
        start_at(&s, h, a5, 1, 0, t0);
        assert_eq!(s.block_stats.get("ipv6_probe_skipped_limit").map(|v| *v), Some(1));

        // Sweep after 2 minutes: still no dial refilled.
        sweep_at(&s, t0 + Duration::from_secs(120));
        assert_eq!(s.block_stats.get("ipv6_probe_started").map(|v| *v), Some(u64::from(MAX_DIALS)));

        // Sweep after refill interval: stalled probe is picked up and dialled.
        sweep_at(&s, t0 + DIAL_REFILL_INTERVAL);
        assert_eq!(s.block_stats.get("ipv6_probe_started").map(|v| *v), Some(u64::from(MAX_DIALS) + 1));
    }
}
