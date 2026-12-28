//! GETSOURCES → FOUNDSOURCES handler (SPEC.md §3.5).
//!
//! Single-hash lookup. Returns up to N source endpoints for a file.
//! In production this is the hot path (~80% of total server load) and
//! would be backed by SmartSources cache; MVP does direct lookup.

use crate::proto::{opcodes::*, Frame};
use crate::state::{ClientHandle, ServerState};
use anyhow::{anyhow, Result};
use bytes::{BufMut, BytesMut};
use tracing::debug;

/// Maximum sources returned per response (SPEC.md §6.2.6 SmartSources tiers).
const MAX_SOURCES_PER_REPLY: usize = 200;

/// How many of a file's sources are looked at to fill a reply (issue #49).
/// Sources are stored in publish order and most of them are LowID (nine in
/// ten on ed2k-rust), so the first `MAX_SOURCES_PER_REPLY` alone could hide
/// every HighID behind them. Four replies' worth bounds the lookups.
const SOURCE_SCAN: usize = 4 * MAX_SOURCES_PER_REPLY;

/// Can this requester do anything with a LowID source? A HighID one by
/// callback; a LowID one only through NAT traversal: the hole punch
/// (`natt_capable`, `0x100000`) or Lugdunum's NAT callback (`0x1000`). A
/// stock LowID client cannot, and drops them itself.
pub(crate) fn reaches_lowid(c: &ClientHandle) -> bool {
    c.is_high_id || c.natt_capable || c.server_flags & (0x1000 | 0x0010_0000) != 0
}

/// Can a LowID source be reached by NAT traversal? The same bits, on the
/// source's side.
fn lowid_natt(c: &ClientHandle) -> bool {
    c.natt_capable || c.server_flags & (0x1000 | 0x0010_0000) != 0
}

/// Owner keys carry one flag in their lowest bit: the record is a LowID
/// source reachable by NAT traversal. A LowID record without it is served
/// only to HighID requesters.
const OWNER_NATT: u64 = 1;

/// ClientID marking an inline IPv6 source. `255.255.255.255` is never a real
/// client, so the value is unambiguous. Agreed with eMuleQt and eNode-go.
pub const IPV6_SOURCE_SENTINEL: u32 = 0xFFFF_FFFF;

#[derive(Debug)]
pub struct GetSourcesRequest {
    pub file_hash: [u8; 16],
    /// File size, encoded as v2 (4 bytes) or v2-large (4 + 4 bytes) extension.
    pub size: Option<u64>,
    /// Asked as OP_GETSOURCES_OBFU (0x23): answer OP_FOUNDSOURCES_OBFU (0x44),
    /// each source with its crypt options and, when it supports the crypt
    /// layer, its user hash (issue #42).
    pub obfu: bool,
}

impl GetSourcesRequest {
    pub fn parse(payload: &[u8]) -> Result<Self> {
        if payload.len() < 16 {
            return Err(anyhow!("GETSOURCES too short ({} bytes)", payload.len()));
        }
        let mut hash = [0u8; 16];
        hash.copy_from_slice(&payload[0..16]);

        // v2:       payload[16..20] = size as u32
        // v2-large: payload[16..20] = 0 (sentinel), payload[20..28] = size as u64 LE
        //
        // The layout comes straight from eMule, DownloadQueue.cpp:1352-1357:
        //
        //     if (!cur_file->IsLargeFile())
        //         smPacket.WriteUInt32((uint32)(uint64)cur_file->GetFileSize());
        //     else {
        //         smPacket.WriteUInt32(0);   // large-file marker, a u64 follows
        //         smPacket.WriteUInt64(cur_file->GetFileSize());
        //     }
        //
        // and `WriteUInt64` is `Write(&nVal, sizeof nVal)` (SafeFile.cpp:155), a
        // raw little-endian u64 — LOW dword first.
        //
        // This used to read [20..24] as the HIGH half and [24..28] as the low
        // one, i.e. the two words swapped, so a 6 GiB file decoded as
        // 9223372036854775809 instead of 6442450944.
        let size = if payload.len() >= 20 {
            let lo = u32::from_le_bytes([payload[16], payload[17], payload[18], payload[19]]);
            if lo == 0 && payload.len() >= 28 {
                let mut b = [0u8; 8];
                b.copy_from_slice(&payload[20..28]);
                Some(u64::from_le_bytes(b))
            } else {
                Some(lo as u64)
            }
        } else {
            None
        };

        Ok(Self {
            file_hash: hash,
            size,
            obfu: false,
        })
    }
}

/// Build a FOUNDSOURCES frame for the given file. Returns Frame even when
/// there are no sources (count=0) — clients expect a reply for every request.
///
/// Hot-path optimization: results are cached in the SmartSources cache for a
/// few seconds. For popular files this turns a source-list iteration + encode
/// into a single map lookup. The cache key is the file hash; the requester is
/// not part of the key, so we must still filter "self" out of a cache hit —
/// but that's a cheap scan over an already-built payload, done below.
/// A well-formed FOUNDSOURCES payload carrying zero sources.
///
/// Clients expect a reply to every request, so a listed file answers "nobody
/// has it" rather than staying silent — silence just makes the client re-ask.
/// The reply opcode for a request.
fn reply_opcode(req: &GetSourcesRequest) -> u8 {
    if req.obfu {
        OP_FOUNDSOURCES_OBFU
    } else {
        OP_FOUNDSOURCES
    }
}

/// A source's crypt options in FOUNDSOURCES_OBFU: bit 0 supports, bit 1
/// requests, bit 2 requires the crypt layer (`(CT_SERVER_FLAGS >> 9) & 7`),
/// and 0x80 when its user hash follows — set whenever it supports the layer,
/// as Lugdunum 17.15 does. A source whose client has gone is sent as 0.
fn source_crypt(state: &ServerState, user_hash: &[u8; 16]) -> u8 {
    let c = state
        .clients
        .get(user_hash)
        .map_or(0, |h| crate::server::lugdunum_natt::crypt_setting(h.server_flags));
    if c & 1 != 0 {
        c | 0x80
    } else {
        c
    }
}

fn encode_empty_sources(file_hash: &[u8; 16]) -> Vec<u8> {
    let mut payload = BytesMut::with_capacity(17);
    payload.put_slice(file_hash);
    payload.put_u8(0);
    payload.to_vec()
}

pub fn handle_get_sources(
    state: &ServerState,
    requester: &ClientHandle,
    req: GetSourcesRequest,
) -> Frame {
    // Hash lists first, BEFORE the cache. Handing out sources is how a download
    // actually starts, so a listed file must stop being served here too, not
    // just stop appearing in search — otherwise a client that already has the
    // ed2k link still gets peers for it.
    //
    // Ahead of the cache on purpose: a cached payload built before the hash was
    // listed would otherwise keep being served for the life of its TTL.
    let withheld_name = state
        .file_slab
        .with_record_by_hash(&req.file_hash, |_id, r| r.name().to_string());
    if state
        .filter
        .is_withheld_opt(&req.file_hash, withheld_name.as_deref())
    {
        debug!(
            file_hash = hex::encode(req.file_hash),
            "getsources refused: file is withheld by the content filter"
        );
        return Frame::new(reply_opcode(&req), encode_empty_sources(&req.file_hash));
    }
    // A sized request for a hash stored with another size (issue #45).
    if state.size_mismatch(&req.file_hash, req.size, false, requester.ip) {
        return Frame::new(reply_opcode(&req), encode_empty_sources(&req.file_hash));
    }

    // Whether this requester gets inline IPv6 records. Decided once, and it
    // also decides whether the cache may be used at all.
    //
    // ⚠ ONLY A LowID REQUESTER (issue #33). A HighID requester reaches a LowID
    //   source by OP_CALLBACKREQUEST, which works whenever the requester is
    //   HighID. Handing it the sentinel instead took that away and left only a
    //   dial to the source's IPv6, an address taken from the login tag and
    //   never checked: many home routers drop inbound IPv6, so the dial often
    //   failed with nothing to fall back on. A LowID requester cannot use a
    //   callback, so for it the IPv6 path is the only one and it keeps it. A
    //   session that arrived over IPv6 is always LowID (an eD2k id is an IPv4
    //   address), so it keeps the sentinel too.
    state
        .smart_sources
        .set_ttl_secs(state.live_cfg.load().limits.getsources_cache_secs);
    let v6_capable = state.live_cfg.load().network.ipv6_publish_sources
        && requester.ipv6_capable
        && !requester.is_high_id;

    // Fast path: a freshly-cached payload for this hash.
    //
    // ⚠ NOT FOR A SENTINEL-CAPABLE REQUESTER. The cache is keyed on the file
    //   hash alone, and the payload now depends on WHO asked: a v6-capable
    //   session and a legacy one must receive different bytes for the same
    //   file. Serving one from a payload built for the other hands a legacy
    //   client a record 16 bytes longer than it expects, and it mis-parses the
    //   rest of the packet.
    //
    //   Bypassing rather than adding the capability to the key, because the
    //   cache exists to absorb bursts of identical requests and v6-capable
    //   sessions are a small minority; a second keyspace would halve the hit
    //   rate for the common case to serve the rare one.
    let me = owner_key(&requester.user_hash);
    let reach = Reach::of(requester);
    if !v6_capable {
        if let Some(payload) = state
            .smart_sources
            .get_kind_with(&req.file_hash, req.obfu, |p, owners| {
                without_owner(p, owners, me, req.obfu, reach)
            })
        {
            debug!(
                file_hash = hex::encode(req.file_hash),
                "getsources answered from SmartSources cache"
            );
            return Frame::new(reply_opcode(&req), payload);
        }
    }

    // Slow path: build the source list from the index.
    // Only the sources are copied out, not the whole record and its name.
    let sources = state
        .file_slab
        .with_record_by_hash(&req.file_hash, |_id, entry| {
            entry
                .sources
                .iter()
                // The requester is NOT filtered out here: the payload built
                // from this list is cached and served to everyone who asks for
                // the file, so it must contain every source. Each requester's
                // own record is removed when the payload is served (below, and
                // on a cache hit above). One extra is taken so that removing
                // it still leaves a full reply.
                //
                //
                // More than a reply's worth is read: the HighID sources go
                // first (below), and they may sit behind hundreds of LowIDs.
                .take(SOURCE_SCAN)
                .copied()
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    // HighID (and departed) sources first, then NAT-capable LowIDs, then
    // ordinary LowIDs, each in publish order (issues #49, #76). A LowID source
    // is no use to a stock LowID requester, and a reply cut at the 201-entry
    // shared cache cap used to hide the only NAT-capable LowID behind 201
    // ordinary LowIDs. Which LowIDs a requester gets is decided when the reply
    // is served (`without_owner`): a cached payload is shared by every kind of
    // requester.
    let sources: Vec<_> = {
        let (mut direct, mut natt_low, mut plain_low) = (Vec::new(), Vec::new(), Vec::new());
        for s in sources {
            match state.clients.get(&s.user_hash) {
                Some(h) if !h.is_high_id => {
                    if lowid_natt(&h) {
                        natt_low.push(s);
                    } else {
                        plain_low.push(s);
                    }
                }
                _ => direct.push(s),
            }
        }
        direct.extend(natt_low);
        direct.extend(plain_low);
        direct
    };
    // This requester's own reach, for the per-requester (IPv6) path.
    let requester_reaches_lowid = reaches_lowid(requester);
    let requester_ipv6_callback = v6_capable
        && crate::server::login::ipv6_callback_offered(state, requester)
        && requester.ipv6.is_some_and(|a| {
            crate::server::ipv6_probe::verdict(state, &requester.user_hash, a) == Some(true)
        });

    debug!(
        file_hash = hex::encode(req.file_hash),
        source_count = sources.len(),
        "getsources answered (rebuilt)"
    );

    // The count byte has to match what actually gets written, and the loop below
    // can skip a source, so the entries are built first and the real count is
    // prefixed afterwards. Writing sources.len() and then emitting fewer would
    // leave the client parsing past the end of the payload.
    let mut entries = BytesMut::new();
    let mut emitted: u8 = 0;
    let mut owners: Vec<u64> = Vec::with_capacity(sources.len());
    for s in &sources {
        // A v6-capable reply is never cached, so it is built for this
        // requester alone: skip their own record and stop at the cap here. A
        // classic payload keeps everyone; it is cut per requester when served.
        if v6_capable {
            if s.user_hash == requester.user_hash {
                continue;
            }
            if emitted as usize == MAX_SOURCES_PER_REPLY {
                break;
            }
        } else if emitted as usize == MAX_SOURCES_PER_REPLY + 1 {
            // A shared payload keeps one more, so that removing the
            // requester's own record still leaves a full reply.
            break;
        }
        // Encode the source ID the way eD2k clients expect:
        //   * HighID source  -> its real IPv4 (client connects directly)
        //   * LowID source   -> its server-assigned low ID (< 0x01000000), so the
        //     downloader recognizes it as LowID (::IsLowID) and uses a callback /
        //     (with our mod) a NAT-traversal hole punch instead of a doomed direct
        //     connect to the firewalled peer's real IP.
        // We discover LowID-ness by looking the source up in the live client map
        // by user_hash; if it's currently connected and firewalled, use its low id.
        // If the client isn't found (stale source) we fall back to the real IP —
        // same behavior as before this change.
        // ── IPv6 sentinel ────────────────────────────────────────────────
        //
        // Only when ALL of these hold, and each guards a different failure:
        //
        //   * the requester can parse it. A classic record is 6 bytes; this one
        //     is 22 (or more, with the obfuscation fields). Sending it to a
        //     client that does not know the sentinel makes it read the next
        //     record from the middle of this one and mis-parse everything after.
        //   * the source has no usable IPv4 HighID. A HighID peer is directly
        //     reachable over IPv4 already, so its record stays classic and no
        //     requester loses anything. Only a firewalled-on-v4 peer gains from
        //     publishing the v6 path — matching what the other server doing
        //     this decided, so both produce the same answer for the same source.
        //   * the address survives the same publishability rules as IPv4.
        //
        // A requester that cannot parse the sentinel still gets the LowID for
        // that same source and reaches it by callback, exactly as before. That
        // is why gating per requester loses nothing rather than forcing a choice
        // between the two addresses.
        let v6 = if v6_capable {
            state
                .client_ipv6
                .get(&s.user_hash)
                .map(|e| *e.value())
                .filter(|a| crate::server::login::is_publishable_ipv6(*a))
                .filter(|_| {
                    !state
                        .clients
                        .get(&s.user_hash)
                        .map(|h| h.is_high_id)
                        .unwrap_or(false)
                })
        } else {
            None
        };

        let handle = state
            .clients
            .get(&s.user_hash)
            .map(|h| (h.is_high_id, lowid_natt(&h), h.ipv6_capable));
        let natt_low = matches!(handle, Some((false, true, _)));
        let ipv6_cb_low = requester_ipv6_callback
            && matches!(handle, Some((false, _, true)))
            && state.ipv6_callback_optin.contains(&s.user_hash);
        // The IPv6 path is built for one requester: a LowID source it can
        // reach neither by IPv6, nor by NAT traversal, nor by IPv6 callback
        // is left out here.
        if v6_capable
            && v6.is_none()
            && matches!(handle, Some((false, _, _)))
            && !(requester_reaches_lowid && natt_low)
            && !ipv6_cb_low
        {
            continue;
        }
        let id = match (v6, state.clients.get(&s.user_hash)) {
            (Some(_), _) => IPV6_SOURCE_SENTINEL,
            (None, Some(handle)) if !handle.is_high_id => handle.assigned_id,
            (None, _) => {
                // STALE SOURCE. The client is gone, so there is no low id to
                // substitute and the stored address goes out verbatim. If that
                // address is private it means nothing outside one LAN: every
                // peer that receives it burns a connect attempt on it and then
                // passes it on when it exchanges sources. Drop it instead.
                //
                // Only reachable for a departed client — a connected firewalled
                // one takes the branch above and is reached by callback.
                if !ServerState::is_publishable_source_ip(s.ip()) {
                    continue;
                }
                s.ipv4
            }
        };
        entries.put_u32_le(id);
        entries.put_u16_le(s.port());
        if req.obfu {
            let c = source_crypt(state, &s.user_hash);
            entries.put_u8(c);
            if c & 0x80 != 0 {
                entries.put_slice(&s.user_hash);
            }
        }
        if let Some(a) = v6 {
            // ALWAYS LAST, after any obfuscation fields — both existing
            // implementations read it there, and the position is the only thing
            // making the record self-delimiting.
            entries.put_slice(&a.octets());
        }
        emitted += 1;
        owners.push(owner_key(&s.user_hash) | if natt_low { OWNER_NATT } else { 0 });
    }

    let mut payload = BytesMut::new();
    payload.put_slice(&req.file_hash);
    payload.put_u8(emitted);
    payload.put_slice(&entries);
    let payload_vec = payload.to_vec();

    if v6_capable {
        // Already this requester's own reply (see the loop). Not cached, for
        // the reason at the read side.
        return Frame::new(reply_opcode(&req), payload_vec);
    }

    // Cache the payload with EVERY source, and serve this requester the same
    // cut every later requester gets. It used to be cached with the first
    // requester already removed: for the TTL that source was hidden from
    // everyone else, and every later requester was handed its own address.
    let reply = without_owner(&payload_vec, &owners, me, req.obfu, reach);
    state.smart_sources.put_kind(req.file_hash, req.obfu, payload_vec, owners);
    Frame::new(reply_opcode(&req), reply)
}

/// The key a cached record's owner is stored under: the first 8 bytes of the
/// user hash. A collision would only hide one source from one requester.
fn owner_key(user_hash: &[u8; 16]) -> u64 {
    u64::from_le_bytes(user_hash[..8].try_into().unwrap()) & !OWNER_NATT
}

/// Cut a requester-specific reply from a shared classic payload: drop the
/// records owned by `me` and keep at most `MAX_SOURCES_PER_REPLY`, fixing the
/// count byte to match.
///
/// Records without IPv6 only — the only kind ever cached: 6 bytes (id +
/// port), or with `obfu` 7, or 23 when the crypt byte has 0x80 and the hash
/// follows. A payload whose records do not add up to its owner list is
/// returned unchanged, rather than being cut at the wrong offsets.
/// Which LowID records a requester is served.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Reach {
    /// A HighID requester: every LowID, by callback.
    All,
    /// A LowID requester with NAT traversal: LowIDs that have it too.
    Natt,
    /// A stock LowID requester: none.
    None,
}

impl Reach {
    pub(crate) fn of(c: &ClientHandle) -> Self {
        if c.is_high_id {
            Reach::All
        } else if reaches_lowid(c) {
            Reach::Natt
        } else {
            Reach::None
        }
    }
}

fn without_owner(payload: &[u8], owners: &[u64], me: u64, obfu: bool, reach: Reach) -> Vec<u8> {
    const HDR: usize = 17;
    if payload.len() < HDR {
        return payload.to_vec();
    }
    // Record boundaries.
    let mut bounds = Vec::with_capacity(owners.len());
    let mut at = HDR;
    for _ in owners {
        let mut len = 6;
        if obfu {
            let Some(&c) = payload.get(at + 6) else {
                return payload.to_vec();
            };
            len = if c & 0x80 != 0 { 23 } else { 7 };
        }
        if at + len > payload.len() {
            return payload.to_vec();
        }
        bounds.push((at, at + len));
        at += len;
    }
    if at != payload.len() {
        return payload.to_vec();
    }
    let mut out = Vec::with_capacity(payload.len());
    out.extend_from_slice(&payload[..HDR]);
    let mut n: usize = 0;
    for (&owner, &(a, b)) in owners.iter().zip(&bounds) {
        if owner & !OWNER_NATT == me {
            continue;
        }
        // A LowID record: an id below 2^24 (eMule's IsLowID).
        let id = u32::from_le_bytes([payload[a], payload[a + 1], payload[a + 2], payload[a + 3]]);
        if id < 0x0100_0000 {
            let keep = match reach {
                Reach::All => true,
                Reach::Natt => owner & OWNER_NATT != 0,
                Reach::None => false,
            };
            if !keep {
                continue;
            }
        }
        if n == MAX_SOURCES_PER_REPLY {
            break;
        }
        out.extend_from_slice(&payload[a..b]);
        n += 1;
    }
    out[16] = n as u8;
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_v1() {
        // Just hash, no size (legacy)
        let payload = [0x42u8; 16];
        let r = GetSourcesRequest::parse(&payload).unwrap();
        assert_eq!(r.file_hash, [0x42; 16]);
        assert_eq!(r.size, None);
    }

    #[test]
    fn parse_v2() {
        // hash + 4-byte size
        let mut payload = vec![0x42u8; 16];
        payload.extend_from_slice(&1234u32.to_le_bytes());
        let r = GetSourcesRequest::parse(&payload).unwrap();
        assert_eq!(r.size, Some(1234));
    }

    #[test]
    fn parse_v2_large() {
        // The tail after the sentinel is a plain little-endian u64, exactly as
        // eMule's WriteUInt64 emits it — NOT two dwords in high/low order.
        //
        // This test previously encoded the bug: it wrote the high dword first
        // and asserted the swapped reading back, so it passed while real clients
        // were being misparsed. Build the payload the way the wire does.
        let size: u64 = (5u64 << 32) | 123;
        let mut payload = vec![0x42u8; 16];
        payload.extend_from_slice(&0u32.to_le_bytes()); // large-file sentinel
        payload.extend_from_slice(&size.to_le_bytes()); // u64 LE, low dword first
        let r = GetSourcesRequest::parse(&payload).unwrap();
        assert_eq!(r.size, Some(size));
    }

    #[test]
    fn parse_v2_large_six_gib_from_the_report() {
        // The exact frame from the interop report: 6 GiB, which used to decode
        // as 9223372036854775809 because the two dwords were swapped.
        let mut payload = vec![0x33u8; 16];
        payload.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // sentinel
        payload.extend_from_slice(&[0x00, 0x00, 0x00, 0x80, 0x01, 0x00, 0x00, 0x00]);
        let r = GetSourcesRequest::parse(&payload).unwrap();
        assert_eq!(r.size, Some(6_442_450_944));
    }

    #[test]
    fn parse_v2_large_straddling_the_4gib_boundary() {
        for size in [(1u64 << 32) - 1, 1u64 << 32, (1u64 << 32) + 1] {
            let mut payload = vec![0x11u8; 16];
            payload.extend_from_slice(&0u32.to_le_bytes());
            payload.extend_from_slice(&size.to_le_bytes());
            assert_eq!(
                GetSourcesRequest::parse(&payload).unwrap().size,
                Some(size),
                "size {size} must round-trip"
            );
        }
    }

    #[test]
    fn v2_large_sentinel_without_the_u64_is_not_misread() {
        // Sentinel present but the u64 truncated: must fall back to "size 0"
        // rather than reading past the end or inventing a value.
        let mut payload = vec![0x77u8; 16];
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.extend_from_slice(&[0xFF; 4]); // only half of the u64
        let r = GetSourcesRequest::parse(&payload).unwrap();
        assert_eq!(r.size, Some(0));
    }

    // A LowID source must be encoded as its server-assigned low id (so the
    // downloader treats it as LowID and uses callback / NAT-T), while a HighID
    // source is encoded as its real IPv4. Regression test for the bug where
    // every source (LowID included) was encoded as its real IP, making LowID
    // peers look like HighID and breaking LowID<->LowID NAT traversal.
    #[test]
    fn the_sentinel_value_is_the_agreed_one() {
        // 255.255.255.255 is never a real client, which is what makes it
        // unambiguous. Both implementations already speaking this use the same
        // value; changing it would silently break both.
        assert_eq!(IPV6_SOURCE_SENTINEL, 0xFFFF_FFFF);
    }

    #[test]
    fn a_link_local_ipv6_is_not_publishable() {
        // The case that would actually happen: a client behind a router with no
        // global prefix advertises fe80::… , which is useless to every peer that
        // receives it and spreads through source exchange like any other junk
        // address.
        use crate::server::login::is_publishable_ipv6;
        use std::net::Ipv6Addr;
        for bad in [
            "fe80::1",            // link-local
            "fd00::1",            // unique local
            "::1",                // loopback
            "::",                 // unspecified
            "ff02::1",            // multicast
            "::ffff:203.0.113.7", // IPv4 in disguise
        ] {
            let a: Ipv6Addr = bad.parse().unwrap();
            assert!(!is_publishable_ipv6(a), "{bad} must not be published");
        }
        for good in ["2001:db8::1", "2a01:4f8::1"] {
            let a: Ipv6Addr = good.parse().unwrap();
            assert!(is_publishable_ipv6(a), "{good}");
        }
    }

    #[test]
    fn a_stale_private_source_is_not_emitted() {
        // The address of a client that has gone. There is no low id left to
        // substitute, so it would go out verbatim — and outside its own LAN it
        // means nothing except a wasted connect attempt for every peer that
        // receives it, and for every peer they hand it on to.
        use std::net::{IpAddr, Ipv4Addr};
        for ip in [
            Ipv4Addr::new(192, 168, 30, 254),
            Ipv4Addr::new(10, 0, 0, 5),
            Ipv4Addr::new(172, 20, 1, 1),
            Ipv4Addr::new(100, 90, 0, 1),
        ] {
            assert!(
                !ServerState::is_publishable_source_ip(IpAddr::V4(ip)),
                "{ip}"
            );
        }
        assert!(ServerState::is_publishable_source_ip(IpAddr::V4(
            Ipv4Addr::new(85, 17, 116, 222)
        )));
    }

    #[test]
    fn lowid_source_encoded_as_assigned_id() {
        use std::net::{IpAddr, Ipv4Addr};
        let state = ServerState::for_test();

        let file_hash = [0x77u8; 16];
        let low_uh = [0xAAu8; 16];
        let high_uh = [0xBBu8; 16];

        // A firewalled (LowID) source and a HighID source for the same file.
        let low_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let high_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
        state.add_file_with_source(file_hash, 1000, "f".into(), (low_uh, low_ip, 4001, true));
        state.add_file_with_source(file_hash, 1000, "f".into(), (high_uh, high_ip, 4002, true));

        // Register both as live clients: low id 42 (firewalled), high id (real).
        state.register_test_client(low_uh, 42, /*high_id*/ false, 5001);
        state.register_test_client(high_uh, 0x0102_0304, /*high_id*/ true, 0);

        // Requester: some third client asking for the file, HighID (a
        // stock LowID one is not given LowID sources, issue #49).
        let req_uh = [0xCCu8; 16];
        state.register_test_client(req_uh, 0x0506_0708, true, 0);
        let requester = state.clients.get(&req_uh).unwrap().clone();

        let frame = handle_get_sources(
            &state,
            &requester,
            GetSourcesRequest {
                file_hash,
                size: None,
                obfu: false,
            },
        );

        // payload: hash(16) count(1) then count*(id(4) port(2))
        let p = &frame.payload;
        assert_eq!(&p[0..16], &file_hash);
        let count = p[16] as usize;
        assert_eq!(count, 2);

        // Walk the entries; collect (id, port) pairs.
        let mut got = std::collections::HashMap::new();
        for i in 0..count {
            let off = 17 + i * 6;
            let id = u32::from_le_bytes([p[off], p[off + 1], p[off + 2], p[off + 3]]);
            let port = u16::from_le_bytes([p[off + 4], p[off + 5]]);
            got.insert(port, id);
        }
        // LowID source (port 4001) must carry the assigned low id 42, NOT its IP.
        assert_eq!(
            got.get(&4001),
            Some(&42u32),
            "LowID source must encode assigned_id"
        );
        // HighID source (port 4002) must carry its real IPv4 as the id.
        let expect_high = u32::from_le_bytes(Ipv4Addr::new(198, 51, 100, 7).octets());
        assert_eq!(
            got.get(&4002),
            Some(&expect_high),
            "HighID source must encode real IP"
        );
    }

    /// Issue #33: the sentinel goes to a LowID requester only.
    #[test]
    fn a_highid_requester_keeps_the_lowid_and_its_callback() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        let state = ServerState::for_test();
        let mut cfg = (**state.live_cfg.load()).clone();
        cfg.network.ipv6_publish_sources = true;
        state.live_cfg.store(std::sync::Arc::new(cfg));

        let file_hash = [0x66u8; 16];
        let src = [0xA0u8; 16];
        state.add_file_with_source(
            file_hash,
            1000,
            "f".into(),
            (src, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)), 4001, true),
        );
        state.register_test_client(src, 42, false, 0);
        state.client_ipv6.insert(src, "2001:db8:5::1".parse::<Ipv6Addr>().unwrap());

        let ask = |uh: [u8; 16], high: bool| {
            state.register_test_client(uh, if high { 0x0102_0304 } else { 77 }, high, 0);
            let mut requester = state.clients.get(&uh).unwrap().clone();
            requester.ipv6_capable = true;
            handle_get_sources(&state, &requester, GetSourcesRequest { file_hash, size: None, obfu: false })
        };
        // HighID, sentinel-capable: the classic record with the low id.
        let p = ask([0xC1; 16], true).payload;
        assert_eq!(p[16], 1);
        assert_eq!(p.len(), 17 + 6, "classic record");
        assert_eq!(u32::from_le_bytes([p[17], p[18], p[19], p[20]]), 42);
        // LowID, sentinel-capable: no callback possible, so the IPv6 route.
        let p = ask([0xC2; 16], false).payload;
        assert_eq!(p[16], 1);
        assert_eq!(u32::from_le_bytes([p[17], p[18], p[19], p[20]]), IPV6_SOURCE_SENTINEL);
    }

    fn ports_of(frame: &Frame) -> Vec<u16> {
        let p = &frame.payload;
        let count = p[16] as usize;
        assert_eq!(p.len(), 17 + count * 6, "count byte must match the records");
        let mut v: Vec<u16> = (0..count)
            .map(|i| u16::from_le_bytes([p[17 + i * 6 + 4], p[17 + i * 6 + 5]]))
            .collect();
        v.sort();
        v
    }

    #[test]
    fn a_cached_reply_hides_each_requester_from_itself_only() {
        // The cache is shared by every requester of the file. It used to be
        // filled with the FIRST requester already removed: that source was then
        // hidden from everyone else for the TTL, and every later requester got
        // its own address back.
        use std::net::{IpAddr, Ipv4Addr};
        let state = ServerState::for_test();
        let file_hash = [0x55u8; 16];
        let users = [[0xA1u8; 16], [0xA2u8; 16], [0xA3u8; 16]];
        for (i, uh) in users.iter().enumerate() {
            let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10 + i as u8));
            state.add_file_with_source(file_hash, 1000, "f".into(), (*uh, ip, 4001 + i as u16, true));
            state.register_test_client(*uh, 0x0A00_0001 + i as u32, true, 0);
        }
        let ask = |uh: &[u8; 16]| {
            let requester = state.clients.get(uh).unwrap().clone();
            handle_get_sources(&state, &requester, GetSourcesRequest { file_hash, size: None, obfu: false })
        };
        // First requester builds the cache entry.
        assert_eq!(ports_of(&ask(&users[0])), vec![4002, 4003]);
        // The next two are answered from the cache.
        assert_eq!(ports_of(&ask(&users[1])), vec![4001, 4003]);
        assert_eq!(ports_of(&ask(&users[2])), vec![4001, 4002]);
        let (hits, _) = state.smart_sources.stats();
        assert_eq!(hits, 2, "the later requests must come from the cache");

        // A client that is not a source gets everyone.
        let outsider = [0xEEu8; 16];
        state.register_test_client(outsider, 7, false, 0);
        assert_eq!(ports_of(&ask(&outsider)), vec![4001, 4002, 4003]);
    }

    #[test]
    fn the_reply_cap_holds_after_removing_the_requester() {
        let mut payload = vec![0u8; 16];
        payload.push(0);
        let mut owners = Vec::new();
        for i in 0..=MAX_SOURCES_PER_REPLY as u64 {
            payload.extend_from_slice(&[1, 2, 3, 4, (i & 0xFF) as u8, (i >> 8) as u8]);
            owners.push(i << 1);
        }
        payload[16] = owners.len() as u8;
        // The requester is in the list: the rest exactly fills the cap.
        let out = without_owner(&payload, &owners, 4, false, Reach::All);
        assert_eq!(out[16] as usize, MAX_SOURCES_PER_REPLY);
        assert_eq!(out.len(), 17 + MAX_SOURCES_PER_REPLY * 6);
        // Not in the list: still capped.
        let out = without_owner(&payload, &owners, 99_998, false, Reach::All);
        assert_eq!(out[16] as usize, MAX_SOURCES_PER_REPLY);
    }

    /// Issue #42: 0x23 gets 0x44, each source with its crypt options and, if
    /// it supports the crypt layer, its hash; the classic answer is unchanged
    /// and the two are cached apart.
    #[test]
    fn getsources_obfu_carries_crypt_options_and_hashes() {
        use std::net::{IpAddr, Ipv4Addr};
        let state = ServerState::for_test();
        let file_hash = [0x55u8; 16];
        let (a, b, c) = ([0xA1u8; 16], [0xB2u8; 16], [0xC3u8; 16]);
        for (i, h) in [a, b, c].iter().enumerate() {
            let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20 + i as u8));
            state.add_file_with_source(file_hash, 1000, "f".into(), (*h, ip, 4100 + i as u16, true));
        }
        state.register_test_client(a, 0x0102_0304, true, 0);
        state.register_test_client(b, 77, false, 0);
        state.register_test_client(c, 0x0102_0305, true, 0);
        // a supports and requests the crypt layer, b supports it, c has none.
        state.clients.get_mut(&a).unwrap().server_flags = 0x600;
        state.clients.get_mut(&b).unwrap().server_flags = 0x200;
        let ask = |who: &[u8; 16], obfu: bool| {
            let r = state.clients.get(who).unwrap().clone();
            handle_get_sources(&state, &r, GetSourcesRequest { file_hash, size: None, obfu })
        };
        let outsider = [0xEEu8; 16];
        state.register_test_client(outsider, 0x0909_0909, true, 0);
        let f = ask(&outsider, true);
        assert_eq!(f.opcode, OP_FOUNDSOURCES_OBFU);
        let p = &f.payload;
        assert_eq!(p[16], 3);
        // HighIDs first (issue #49). a: id, port, 0x83, hash
        assert_eq!(p[17 + 6], 0x83);
        assert_eq!(&p[17 + 7..17 + 23], &a);
        // c: no crypt layer, no hash
        let rc = 17 + 23;
        assert_eq!(p[rc + 6], 0x00);
        // b: LowID 77, 0x81, hash
        let rb = rc + 7;
        assert_eq!(&p[rb..rb + 4], &77u32.to_le_bytes());
        assert_eq!(p[rb + 6], 0x81);
        assert_eq!(&p[rb + 7..rb + 23], &b);
        assert_eq!(p.len(), rb + 23);
        // From the cache, b's own record is cut out at the right offsets.
        let f = ask(&b, true);
        assert_eq!(f.payload[16], 2);
        assert_eq!(f.payload.len(), 17 + 23 + 7);
        assert_eq!(f.payload[17 + 23 + 6], 0x00);
        // The classic reply for the same file is unchanged.
        let f = ask(&outsider, false);
        assert_eq!(f.opcode, OP_FOUNDSOURCES);
        assert_eq!(f.payload.len(), 17 + 3 * 6);
    }

    /// Issue #49: HighID sources are not hidden behind a reply's worth of
    /// LowIDs, and a stock LowID requester gets no LowID source, while a NAT-T
    /// one gets those that can be punched to.
    #[test]
    fn lowid_sources_go_only_where_they_can_be_reached() {
        use std::net::{IpAddr, Ipv4Addr};
        let state = ServerState::for_test();
        let file_hash = [0x49u8; 16];
        let n = MAX_SOURCES_PER_REPLY + 20;
        for i in 0..n {
            let mut h = [0u8; 16];
            h[0] = 0x10;
            h[1] = (i & 0xFF) as u8;
            h[2] = (i >> 8) as u8;
            let ip = IpAddr::V4(Ipv4Addr::new(203, 0, (i >> 8) as u8, (i & 0xFF) as u8 + 1));
            state.add_file_with_source(file_hash, 1000, "f".into(), (h, ip, 5000, true));
            state.register_test_client(h, 100 + i as u32, false, 0);
            if i % 2 == 0 {
                // Every other LowID source can be punched to.
                state.clients.get_mut(&h).unwrap().server_flags = 0x1000;
            }
        }
        let high = [0x20u8; 16];
        state.add_file_with_source(
            file_hash,
            1000,
            "f".into(),
            (high, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)), 4662, true),
        );
        state.register_test_client(high, u32::from_le_bytes([198, 51, 100, 9]), true, 0);
        let ask = |uh: [u8; 16], id: u32, is_high: bool, flags: u32| {
            state.register_test_client(uh, id, is_high, 0);
            state.clients.get_mut(&uh).unwrap().server_flags = flags;
            let r = state.clients.get(&uh).unwrap().clone();
            handle_get_sources(&state, &r, GetSourcesRequest { file_hash, size: None, obfu: false })
        };
        let ids = |f: &Frame| -> Vec<u32> {
            let p = &f.payload;
            (0..p[16] as usize)
                .map(|i| u32::from_le_bytes([p[17 + i * 6], p[18 + i * 6], p[19 + i * 6], p[20 + i * 6]]))
                .collect()
        };
        // Stock LowID: only the HighID, which came after 220 LowIDs.
        let got = ids(&ask([0xA0; 16], 9001, false, 0x119));
        assert_eq!(got, vec![u32::from_le_bytes([198, 51, 100, 9])]);
        // NAT-T LowID (from the cache): the HighID and the punchable LowIDs.
        let got = ids(&ask([0xA1; 16], 9002, false, 0x1119));
        assert_eq!(got[0], u32::from_le_bytes([198, 51, 100, 9]));
        assert!(got.len() > 1);
        assert!(got[1..].iter().all(|id| (id - 100) % 2 == 0), "only punchable LowIDs");
        // HighID: everything, capped.
        let got = ids(&ask([0xA2; 16], 0x0A0B_0C0D, true, 0x119));
        assert_eq!(got.len(), MAX_SOURCES_PER_REPLY);
        assert_eq!(got[0], u32::from_le_bytes([198, 51, 100, 9]));
    }

    /// Issue #76: a single NAT-capable LowID at position 200, 201, or 202
    /// behind ordinary LowIDs must still be returned to a NAT-capable LowID
    /// requester on both plain and OBFU replies, cold and cached.
    #[test]
    fn nat_capable_lowid_survives_behind_201_ordinary_lowids_issue_76() {
        use std::net::{IpAddr, Ipv4Addr};
        let ids = |f: &Frame| -> Vec<u32> {
            let p = &f.payload;
            let step = if f.opcode == OP_FOUNDSOURCES_OBFU { 7 } else { 6 };
            (0..p[16] as usize)
                .map(|i| {
                    let o = 17 + i * step;
                    u32::from_le_bytes([p[o], p[o + 1], p[o + 2], p[o + 3]])
                })
                .collect()
        };

        for pos_1based in [200usize, 201, 202] {
            for obfu in [false, true] {
                let state = ServerState::for_test();
                let file_hash = [0x76u8; 16];
                let natt_id = 5001u32; // odd ID, 0x1000
                for i in 1..=202usize {
                    let mut h = [0u8; 16];
                    h[0] = 0x20;
                    h[1] = (i & 0xFF) as u8;
                    h[2] = (i >> 8) as u8;
                    let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, (i & 0xFE) as u8 + 1));
                    let (id, flags) = if i == pos_1based {
                        (natt_id, 0x1000u32)
                    } else {
                        ((1000 + i * 2) as u32, 0u32)
                    };
                    state.add_file_with_source(file_hash, 1234, "f".into(), (h, ip, 4662, true));
                    state.register_test_client(h, id, false, 0);
                    state.clients.get_mut(&h).unwrap().server_flags = flags;
                }

                let ask = |uh: [u8; 16], id: u32, is_high: bool, flags: u32| {
                    state.register_test_client(uh, id, is_high, 0);
                    state.clients.get_mut(&uh).unwrap().server_flags = flags;
                    let r = state.clients.get(&uh).unwrap().clone();
                    handle_get_sources(&state, &r, GetSourcesRequest { file_hash, size: None, obfu })
                };

                // Cold NAT-T LowID request, then cached repeat.
                let cold = ids(&ask([0xD1; 16], 9101, false, 0x1000));
                assert_eq!(cold, vec![natt_id], "pos={pos_1based} obfu={obfu} cold");
                let cached = ids(&ask([0xD1; 16], 9101, false, 0x1000));
                assert_eq!(cached, vec![natt_id], "pos={pos_1based} obfu={obfu} cached");

                // Same cache serves stock LowID (0) and HighID (200).
                let stock = ids(&ask([0xD2; 16], 9102, false, 0x0119));
                assert!(stock.is_empty(), "stock LowID gets no LowID sources");
                let high = ids(&ask([0xD3; 16], 0x0A0B_0C0D, true, 0x0119));
                assert_eq!(high.len(), MAX_SOURCES_PER_REPLY);
                assert_eq!(high[0], natt_id, "NAT-capable LowID comes before ordinary LowIDs");
            }
        }
    }

    #[test]
    fn nat_capable_publisher_requester_still_gets_full_reply_without_self_issue_76() {
        use std::net::{IpAddr, Ipv4Addr};
        let state = ServerState::for_test();
        let file_hash = [0x77u8; 16];
        let mut me_hash = [0u8; 16];
        for i in 0..201usize {
            let mut h = [0u8; 16];
            h[0] = 0x30;
            h[1] = (i & 0xFF) as u8;
            if i == 0 {
                me_hash = h;
            }
            let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, (i & 0xFE) as u8 + 1));
            state.add_file_with_source(file_hash, 1234, "f".into(), (h, ip, 4662, true));
            state.register_test_client(h, 2001 + i as u32 * 2, false, 0);
            state.clients.get_mut(&h).unwrap().server_flags = 0x1000;
        }
        let me = state.clients.get(&me_hash).unwrap().clone();
        let f = handle_get_sources(&state, &me, GetSourcesRequest { file_hash, size: None, obfu: false });
        assert_eq!(f.payload[16] as usize, MAX_SOURCES_PER_REPLY);
        let got: Vec<u32> = (0..f.payload[16] as usize)
            .map(|i| {
                let o = 17 + i * 6;
                u32::from_le_bytes([f.payload[o], f.payload[o + 1], f.payload[o + 2], f.payload[o + 3]])
            })
            .collect();
        assert!(!got.contains(&me.assigned_id));
    }

    /// Issue #62: a LowID requester with a verified IPv6 and IPv6 callback
    /// offered receives opted-in LowID sources (even with no IPv4 NAT-T and no
    /// publishable IPv6) so it can send `0x64`; non-opted-in ones are still
    /// omitted, and an unverified requester does not get them.
    #[test]
    fn ipv6_callback_requester_receives_opted_in_lowid_sources() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        let state = ServerState::for_test();
        let mut cfg = (**state.live_cfg.load()).clone();
        cfg.network.ipv6_publish_sources = true;
        cfg.network.ipv6_probe = true;
        cfg.network.ipv6_callback = true;
        state.live_cfg.store(std::sync::Arc::new(cfg));
        state
            .ipv6_route
            .store(true, std::sync::atomic::Ordering::Relaxed);

        let file_hash = [0x62u8; 16];
        let opted_src = [0xB1u8; 16];
        let plain_src = [0xB2u8; 16];
        for (uh, id, port) in [(opted_src, 101u32, 4101u16), (plain_src, 102, 4102)] {
            state.add_file_with_source(
                file_hash,
                1000,
                "f".into(),
                (uh, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), port, true),
            );
            state.register_test_client(uh, id, false, 0);
        }
        state.clients.get_mut(&opted_src).unwrap().ipv6_capable = true;
        state.clients.get_mut(&plain_src).unwrap().ipv6_capable = true;
        state.ipv6_callback_optin.insert(opted_src);

        let req_uh = [0xC1u8; 16];
        let req_v6: Ipv6Addr = "2001:db8::62".parse().unwrap();
        state.register_test_client(req_uh, 500, false, 0);
        {
            let mut c = state.clients.get_mut(&req_uh).unwrap();
            c.ipv6_capable = true;
            c.ipv6 = Some(req_v6);
        }
        let ask = || {
            let r = state.clients.get(&req_uh).unwrap().clone();
            handle_get_sources(
                &state,
                &r,
                GetSourcesRequest {
                    file_hash,
                    size: None,
                    obfu: false,
                },
            )
        };

        // Before dial-back passes, neither LowID source is reachable.
        assert_eq!(ask().payload[16], 0);

        // Once dial-back passes, the opted-in source is returned by LowID.
        state.ipv6_probe.insert(
            req_uh,
            crate::server::ipv6_probe::Probe {
                addr: req_v6,
                port: 4662,
                verdict: Some(true),
                at: std::time::Instant::now(),
                dials: 1,
                refill_at: std::time::Instant::now(),
                skipped: false,
                gen: 1,
            },
        );
        let p = ask().payload;
        assert_eq!(p[16], 1);
        assert_eq!(u32::from_le_bytes([p[17], p[18], p[19], p[20]]), 101);
        assert_eq!(u16::from_le_bytes([p[21], p[22]]), 4101);
    }
}
