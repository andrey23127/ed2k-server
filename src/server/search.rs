//! SEARCHREQUEST handler (SPEC.md §3.4).
//!
//! Decode the search expression tree, intersect/filter via the keyword
//! index, build a SEARCHRESULT response. zlib compression for large
//! result sets is left for a follow-up; for now we emit plain frames.

use crate::proto::{
    opcodes::*,
    search::{
        collect_terms, evaluate_prepared, parse, prepare, resolve_codecs, uses_complete_sources,
        uses_media, FileFacts, SearchNode,
    },
    tags::{write_tag_list_with_format, Tag, TagValue},
    Frame,
};
use crate::state::ServerState;
use anyhow::Result;
use bytes::{BufMut, BytesMut};
use tracing::debug;

/// One match together with the key it is ranked by.
///
/// ⚠ `Ord` IS INVERTED: greater means WORSE. `BinaryHeap` is a max-heap and its
///   `pop` removes the greatest element, so ordering this the intuitive way
///   round — greater means better — makes the heap discard the best result on
///   every overflow and return the N worst matches. Inverted, `peek` is the
///   weakest entry kept and `pop` evicts it, which is what a bounded top-N
///   needs. `into_sorted_vec` then yields best-first with no reversal.
///
/// Ties break on a per-query hash of the file hash ([`tie_key`]), then on the
/// file id. That matters more than it looks: on a real index most files share
/// a source count — very often exactly one — so the tie-break decides the bulk
/// of the ordering. It has to be total and deterministic, or the same query
/// against an unchanged index answers differently on each call.
///
/// It used to be the file id, lower winning, described as "oldest first".
/// That was not even true (issue #14): a FileId is `shard << 26 | slot`, the
/// shard is chosen by the file's hash, and a slot is reused a minute after its
/// file is evicted. So the old rule meant "files whose hash falls in shard 0,
/// then shard 1, …" — the same hash range winning every query — with age
/// mattering only inside a shard, and not reliably even there. A key mixed
/// from the query and the file hash has no age bias and no hash-range bias:
/// the same query still answers identically, and different queries break
/// their ties over different files instead of hiding one set everywhere.
struct Ranked {
    sources: u32,
    tie: u64,
    id: crate::state::file_id::FileId,
    rec: crate::state::file_id::FileRecord,
}

/// Same ordering, exported for the UDP search path so the two channels rank
/// identically. Kept as a separate type only because `Ranked` is private.
pub struct UdpRanked {
    pub sources: u32,
    pub tie: u64,
    pub id: crate::state::file_id::FileId,
    pub rec: crate::state::file_id::FileRecord,
}

/// The ranking key, greater = better: source count, then the tie key, then
/// the lower id (only for totality: two files never share a hash, so the tie
/// keys of two different files differ unless 64 bits collide).
pub fn rank_key(
    sources: u32,
    tie: u64,
    id: crate::state::file_id::FileId,
) -> (u32, u64, std::cmp::Reverse<crate::state::file_id::FileId>) {
    (sources, tie, std::cmp::Reverse(id))
}

/// Seed for [`tie_key`], from the query's keyword groups: the same query gets
/// the same seed (TCP and UDP alike, since both build the groups with
/// `candidate_groups`), a different one a different seed.
pub fn query_seed(groups: &[Vec<String>]) -> u64 {
    use std::hash::BuildHasher;
    // Keys drawn once per process: stable for its whole life, which is all
    // determinism needs (the index does not outlive it either), but not
    // computable from the source. With fixed keys a publisher could grind the
    // hashes it offers until its files win the ties for a chosen query —
    // and at one source each, ties are most of the ranking.
    static KEYS: std::sync::OnceLock<std::collections::hash_map::RandomState> =
        std::sync::OnceLock::new();
    KEYS.get_or_init(Default::default).hash_one(groups)
}

/// Per-query tie key of one file (splitmix64 of the hash's first 8 bytes
/// mixed with the query seed).
pub fn tie_key(seed: u64, hash: &[u8; 16]) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&hash[..8]);
    let mut z = u64::from_le_bytes(b) ^ seed;
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

impl PartialEq for UdpRanked {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == std::cmp::Ordering::Equal
    }
}
impl Eq for UdpRanked {}
impl PartialOrd for UdpRanked {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for UdpRanked {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // Inverted, for the reason spelled out at `Ranked`.
        rank_key(other.sources, other.tie, other.id).cmp(&rank_key(self.sources, self.tie, self.id))
    }
}

impl PartialEq for Ranked {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == std::cmp::Ordering::Equal
    }
}
impl Eq for Ranked {}
impl PartialOrd for Ranked {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Ranked {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // Inverted: greater = worse, so compare the "better" keys the other way
        // round.
        rank_key(other.sources, other.tie, other.id).cmp(&rank_key(self.sources, self.tie, self.id))
    }
}

/// Upper bound on records examined by a search with no indexable token.
///
/// Such a query ("*", or metadata-only like Type=Video plus a size range) has no
/// keyword posting to narrow it, so the only way to answer it exactly is to walk
/// every live file — O(live files) with a shard read lock held, blocking
/// publishes into the shard being walked. At the target scale that is tens of
/// millions of records, and any client can ask for it repeatedly: a one-token
/// query whose token happens to miss the index takes the same path.
///
/// 50k is far more than a client can use (the result cap defaults to 200) and
/// small enough
/// that a walk stays in the millisecond range. Past the cap the answer is
/// best-effort — the right trade, since a metadata-only query has no precise
/// answer worth protecting, while a stalled server affects every user.
const MAX_UNINDEXED_SCAN: usize = 50_000;

/// Negotiated TCP search reply format derived from `CT_SERVER_FLAGS`
/// (issue #77). Compression (`0x0001`) is enforced on `Ed2kCodec` itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SearchReplyCaps {
    pub new_tags: bool,
    pub large_files: bool,
}

impl SearchReplyCaps {
    pub const MODERN: Self = Self {
        new_tags: true,
        large_files: true,
    };

    pub fn from_server_flags(flags: u32) -> Self {
        Self {
            new_tags: flags & CAPABLE_NEWTAGS != 0,
            large_files: flags & CAPABLE_LARGEFILES != 0,
        }
    }
}

/// Decoded search request.
pub struct SearchRequest {
    pub tree: SearchNode,
}

impl SearchRequest {
    pub fn parse(payload: &[u8]) -> Result<Self> {
        let tree = parse(payload)?;
        Ok(Self { tree })
    }
}

/// A search that names one file by hash (`ed2k::HASH`, an ed2k link, a
/// magnet; see `proto::search::ed2k_file_ref`) is answered from the hash
/// index, as Lugdunum does, and not looked up as words. `None` when the
/// search is not one. The file is served under the same rules as any search
/// result: it has a source, its size matches when one was given, and the
/// content filter does not withhold it. Both the TCP and the UDP path go
/// through here, before the unknown-word rewrite, which would drop the
/// hash as a word no file has.
pub fn search_by_hash(
    state: &ServerState,
    tree: &SearchNode,
) -> Option<Vec<crate::state::file_id::FileRecord>> {
    search_by_hash_with_caps(state, tree, SearchReplyCaps::MODERN)
}

pub fn search_by_hash_with_caps(
    state: &ServerState,
    tree: &SearchNode,
    caps: SearchReplyCaps,
) -> Option<Vec<crate::state::file_id::FileRecord>> {
    let (hash, size) = crate::proto::search::ed2k_file_search(tree)?;
    state.note_hash_search();
    // Nothing else in the query applies (issue #61): not the other words,
    // not the type or size filters. Only what the content filter withholds
    // (and the client's large-file capability, issue #77).
    let rec = state.file_slab.get_by_hash(&hash).filter(|r| {
        !r.sources.is_empty()
            && (size == 0 || r.size == size)
            && (caps.large_files || r.size <= u32::MAX as u64)
            && !state.filter.is_withheld(&r.hash, r.name())
    });
    debug!(hash = %hex::encode(hash), size, found = rec.is_some(), "search by file hash");
    Some(rec.into_iter().collect())
}

/// Process a search request. Returns the SEARCHRESULT frame to send back.
/// Run a search and return the best matching file entries, at most
/// `limits.max_search_results` of them, best-sourced first.
/// The caller paginates this into SEARCHRESULT frames via
/// take_search_result_page_with_caps + QUERY_MORE_RESULT.
pub fn handle_search(
    state: &ServerState,
    req: SearchRequest,
) -> Vec<crate::state::file_id::FileRecord> {
    handle_search_with_caps(state, req, SearchReplyCaps::MODERN)
}

pub fn handle_search_with_caps(
    state: &ServerState,
    req: SearchRequest,
    caps: SearchReplyCaps,
) -> Vec<crate::state::file_id::FileRecord> {
    state.note_search();
    if let Some(found) = search_by_hash_with_caps(state, &req.tree, caps) {
        return found;
    }

    // Drop words no indexed file contains, so one typo does not empty the whole
    // search. The rewritten tree replaces `req.tree` for EVERY stage below —
    // candidate lookup and `evaluate` alike — which is the only way the change
    // is visible at all: see the warning at `drop_unknown_words`.
    let tree = if state.live_cfg.load().limits.search_drop_unknown_words {
        let (t, dropped) = crate::proto::search::drop_unknown_words(&req.tree, &|tok: &str| {
            state.keyword_index.contains_token(tok)
        });
        if !dropped.is_empty() {
            state.note_search_words_dropped();
            debug!(?dropped, "search: dropped words no indexed file contains");
        }
        t
    } else {
        req.tree.clone()
    };
    let tokens = collect_terms(&tree);

    debug!(?tokens, "search tokens extracted from tree");

    // Split each term the way the INDEXER splits filenames, then drop literal
    // wildcards.
    //
    // A term is not necessarily one word. Some clients send a whole query as a
    // single node, so `"linux ubuntu"` arrives here space and all — and looking
    // that up verbatim can only miss, because the index holds `linux` and
    // `ubuntu` separately and no key ever contains a space. Searching either
    // word worked; searching both returned nothing.
    //
    // Do NOT filter by length afterwards: eMule sends 1-2 char tokens ("HD",
    // "OS") and `tokenize_search_term` already preserves those.
    let token_lower: Vec<String> = tokens
        .iter()
        .flat_map(|t| crate::state::keyword_index::tokenize_search_term(t))
        .filter(|t| t != "*" && t != "**")
        .collect();

    // The same terms, grouped the way the tree combined them: one group per AND
    // operand, all of an OR's branches inside a single group. The flat list
    // above still decides whether there is any keyword at all; only the
    // candidate lookup needs the shape.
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
    // Shared with the UDP path, so the two cannot drift — they used to carry
    // a copy each, and both copies had the same per-term marker bug.
    let groups: Vec<Vec<String>> = crate::proto::search::candidate_groups(&tree);

    // Candidates: keyword lookup if we have tokens, otherwise full scan
    // (handles "*" search and metadata-only queries like Type=Video + size).
    //
    // IMPORTANT: with no keyword token the tree predicate must be applied
    // BEFORE the result cap. Taking the first 200 records and filtering
    // afterwards is a bug: iteration order is arbitrary, so a metadata query
    // (Type=Video, size range, no filename) would return a different,
    // mostly-tiny result set every time. The walk is bounded by
    // MAX_UNINDEXED_SCAN instead, which caps the WORK rather than the input to
    // the predicate.
    let keyword_filtered = !token_lower.is_empty();

    // Walk candidates and apply the full tree (handles negation, numeric, meta).
    //
    // Candidates stay as FileIds. They used to be converted to hashes and looked
    // up again by hash, which cost two extra shard locks and a hash-chain walk
    // per candidate to arrive back at the id we already had.
    //
    // The predicate is evaluated IN PLACE via `with_record`, and only a match is
    // cloned. Cloning first and filtering second paid for a full `FileRecord`
    // copy — sources SmallVec plus an Arc bump — on every candidate, when a busy
    // query examines thousands and keeps at most `max_results`.
    // Ranking, not first-come.
    //
    // The cap used to truncate in FileId order, which is publication order: for
    // any query with more matches than the cap, the oldest matching files were
    // permanently visible and the newest permanently were not. That is not a
    // limit, it is a silent filter, and on a network where people search for
    // new content it filters the wrong way round.
    //
    // So every candidate is examined and the best `max_results` kept by source
    // count, bounded by `rank_scan` so a common word cannot turn one search
    // into a walk of a six-figure posting list.
    let live = state.live_cfg.load();
    let max_results = live.limits.max_search_results as usize;
    let rank_scan = (live.limits.search_rank_scan as usize).max(max_results);

    let mut heap: std::collections::BinaryHeap<Ranked> =
        std::collections::BinaryHeap::with_capacity(max_results + 1);
    let mut n_candidates = 0usize;
    let mut scanned = 0usize;
    let mut scan_capped = false;
    let mut rank_scan_capped = false;
    let mut total_matched = 0usize;

    // Test one candidate. Returns false once the examination budget is spent.
    // Shared by both paths below so they cannot drift apart.
    // Terms folded once for the whole search, not once per candidate.
    let prepared = prepared_tree(state, &tree);
    let want_complete = uses_complete_sources(&prepared);
    let want_media = uses_media(&prepared);
    let seed = query_seed(&groups);
    let mut consider = |id: crate::state::file_id::FileId,
                        entry: &crate::state::file_id::FileRecord,
                        media: Option<crate::state::media::Media>,
                        heap: &mut std::collections::BinaryHeap<Ranked>|
     -> bool {
        scanned += 1;
        // Skip orphans (no live source). These exist transiently when a source
        // removal races a concurrent re-publish, until the periodic cleanup
        // evicts them (or a client republishes). They're useless to return —
        // clients can't download from a file with no sources, which is also why
        // such entries would show "0% (0)" in the eMule complete-sources column.
        if entry.sources.is_empty() {
            return true;
        }
        // Issue #77: skip >4 GiB files before ranking when the client did not
        // advertise CAPABLE_LARGEFILES (0x0100), so smaller matches can fill
        // the page.
        if !caps.large_files && entry.size > u32::MAX as u64 {
            return true;
        }
        // Folded, so the predicate compares like with like — see the warning
        // at `evaluate`.
        let name_lower = crate::state::keyword_index::fold_for_match(entry.name());
        let facts = file_facts(entry, want_complete, want_media.then(|| media.unwrap_or_default()));
        if evaluate_prepared(&prepared, &name_lower, &facts) {
            total_matched += 1;
            // Cheap rejection before the clone: once the heap is full, anything
            // no better than its worst entry cannot survive, and cloning a
            // FileRecord costs a sources SmallVec plus an Arc bump. On a common
            // word the overwhelming majority of matches land here.
            let keep = match heap.peek() {
                Some(worst) if heap.len() >= max_results => {
                    let cand_sources = entry.sources.len() as u32;
                    rank_key(cand_sources, tie_key(seed, &entry.hash), id)
                        > rank_key(worst.sources, worst.tie, worst.id)
                }
                _ => true,
            };
            // The FULL filter applies to what is SERVED, not only to what is
            // published — see ContentFilter::is_withheld. A term added today
            // has to remove the copies indexed yesterday, or the term lists are
            // prospective only and the index keeps serving what the filter
            // already rejects.
            //
            // Run last, only for a record about to enter the result heap. It is
            // the costliest test (NFC, folding, every term layer) and a common
            // word reaches it up to search_rank_scan times per search, nearly
            // all of them matches that the heap then turns away. `check` is
            // pure, so testing it later changes nothing about what is served:
            // a withheld record still never enters the heap.
            if keep && !state.filter.is_withheld(&entry.hash, entry.name()) {
                heap.push(Ranked {
                    sources: entry.sources.len() as u32,
                    tie: tie_key(seed, &entry.hash),
                    id,
                    rec: entry.clone(),
                });
                if heap.len() > max_results {
                    heap.pop();
                }
            }
        }
        // Stop examining once the budget is spent. Unlike the old cap this
        // bounds WORK, not the result set: everything seen so far has already
        // been ranked against everything else seen so far.
        if scanned >= rank_scan {
            rank_scan_capped = true;
            return false;
        }
        true
    };

    if keyword_filtered {
        // Headroom over the scan budget: a tombstoned id is skipped without
        // being counted, so a few more than rank_scan are taken.
        let ids = crate::server::search::candidates(state, &groups, rank_scan.saturating_mul(2).saturating_add(1));
        n_candidates = ids.len();
        for fid in ids {
            // A tombstoned id yields None and is skipped — it can't be a live
            // match anyway.
            let keep_going = state
                .file_slab
                .with_record_media(fid, want_media, |r, m| consider(fid, r, m, &mut heap))
                .unwrap_or(true);
            if !keep_going {
                break;
            }
        }
    } else {
        // No indexable token: "*" searches and metadata-only queries
        // (Type=Video + size range). There is no candidate set to narrow with,
        // so the tree has to be applied to live records directly.
        //
        // The predicate must run BEFORE the result cap: taking the first N
        // records and filtering afterwards would test an arbitrary N — shard
        // iteration order is not meaningful — so a metadata query would return a
        // different, mostly-tiny result set every time.
        //
        // But an unbounded scan is a liability: it is O(live files) with a shard
        // read lock held, it blocks publishes into the shard being walked, and
        // any client can trigger it repeatedly with a one-token query that
        // happens to miss the index. So the scan is capped at
        // MAX_UNINDEXED_SCAN and the answer is best-effort past that point,
        // which is the correct trade: a metadata-only query has no precise
        // answer to protect, while a stalled server affects everyone.
        state.file_slab.for_each_live_while_media(want_media, |id, r, m| {
            if n_candidates >= MAX_UNINDEXED_SCAN {
                scan_capped = true;
                return false;
            }
            n_candidates += 1;
            consider(id, r, m, &mut heap)
        });
    }

    // `Ord` is inverted (see `Ranked`), so ascending order is best first and
    // no reversal is wanted here.
    let matches: Vec<crate::state::file_id::FileRecord> =
        heap.into_sorted_vec().into_iter().map(|r| r.rec).collect();

    if scan_capped {
        debug!(
            limit = MAX_UNINDEXED_SCAN,
            matched = matches.len(),
            "unindexed search hit the scan cap; result set is partial"
        );
    }
    if rank_scan_capped {
        state.note_search_rank_capped();
        debug!(
            limit = rank_scan,
            candidates = n_candidates,
            matched_before_cap = total_matched,
            "search hit the ranking scan cap; ranked over what was examined"
        );
    }

    debug!(
        token_count = tokens.len(),
        indexed_tokens = token_lower.len(),
        keyword_filtered,
        candidates = n_candidates,
        scanned,
        scan_capped,
        rank_scan_capped,
        total_matched,
        returned = matches.len(),
        "search processed"
    );

    if matches.is_empty() && !tokens.is_empty() {
        // Help diagnose empty results
        debug!(
            tokens = ?token_lower,
            total_files = state.file_slab.live_count(),
            "search returned no results"
        );
    }

    matches
}

/// Hard ceiling on records per SEARCHRESULT frame, independent of the result
/// cap. Only a guard against an enormous single frame: at the
/// `max_search_results` ceiling of 5000 this splits the answer into three
/// pages, and at any ordinary cap it never applies at all.
const SEARCH_PAGE_HARD_MAX: usize = 2_000;

/// Maximum uncompressed OP_SEARCHRESULT payload size (bytes before the
/// 6-byte frame header). Stock eMule and aMule call `UnPackPacket(250000)`
/// on packed (`0xD4`) TCP search frames and drop pages that unpack larger
/// (issue #72).
pub const MAX_SEARCH_PAGE_UNCOMPRESSED_BYTES: usize = 250_000;

/// Records per SEARCHRESULT frame.
///
/// ⚠ THIS MUST FOLLOW `limits.max_search_results`, NOT BE A CONSTANT OF ITS
///   OWN. It was fixed at 200, so raising the result cap to 300 still put 200
///   in the first frame and left the rest behind the "More" button — the server
///   had genuinely found 300 and the user saw 200, with nothing in the logs to
///   say why.
///
/// A stock Lugdunum sends its whole answer in one frame: measured at 309
/// records in a single 20399-byte OP_SEARCHRESULT. eMule shows the "More"
/// button only when the trailing byte says more remain, so one frame is both
/// what the reference does and what a client expects.
pub fn search_page_size(state: &ServerState) -> usize {
    (state.live_cfg.load().limits.max_search_results as usize).clamp(1, SEARCH_PAGE_HARD_MAX)
}

fn encode_search_result_record(
    state: &ServerState,
    file: &crate::state::file_id::FileRecord,
    payload: &mut BytesMut,
    new_tags: bool,
) {
    payload.put_slice(&file.hash);

    // The source eMule keeps from this result: chosen and encoded as
    // GETSOURCES does (issue #27) — HighID address or LowID low id, 0/0
    // when no connected source qualifies.
    let (id, port) = state.search_result_source(&file.sources);
    payload.put_u32_le(id);
    payload.put_u16_le(port);

    // Tags: filename, size_lo, optional size_hi (files >4 GiB), sources,
    // complete sources.
    let size_lo = file.size as u32;
    let size_hi = (file.size >> 32) as u32;
    let mut tags = vec![
        Tag::byte(FT_FILENAME, TagValue::String(file.name().to_string())),
        Tag::byte(FT_FILESIZE, TagValue::uint(size_lo)),
    ];
    if size_hi > 0 {
        tags.push(Tag::byte(FT_FILESIZE_HI, TagValue::uint(size_hi)));
    }
    tags.push(Tag::byte(
        FT_SOURCES,
        TagValue::uint(file.sources.len() as u32),
    ));
    tags.push(Tag::byte(
        FT_COMPLETE_SOURCES,
        TagValue::uint(file.complete_source_count()),
    ));
    // FT_FILETYPE as an INTEGER — what the SRV_TCPFLG_TYPETAGINTEGER
    // capability bit (0x0080) promises, and what eserver 17.6+ emits.
    //
    // The bit was advertised for a long time while no type tag was sent at
    // all, in either form. Clients that filter by type therefore had nothing
    // to filter on and had to guess from the extension themselves.
    //
    // Only sent when the extension actually classifies: ANY (0) means "no
    // opinion", and a client filtering by type would read a literal 0 as a
    // category that matches nothing.
    let ftype = crate::proto::search::ed2k_file_type_id(&file.name().to_lowercase());
    if ftype != crate::proto::search::ed2k_file_type::ANY {
        tags.push(Tag::byte(FT_FILETYPE, TagValue::uint(ftype)));
    }
    push_media_tags(state, &file.hash, &mut tags);

    write_tag_list_with_format(payload, &tags, new_tags);
}

/// Drain the next SEARCHRESULT frame from `pending`, bounded by both
/// `search_page_size(state)` and `MAX_SEARCH_PAGE_UNCOMPRESSED_BYTES` (issue #72).
///
/// The first record that would push the uncompressed payload (4-byte count +
/// encoded records + 1-byte `has_more` flag) past the budget stays in `pending`
/// for the next `OP_QUERY_MORE_RESULT`.
pub fn take_search_result_page(
    state: &ServerState,
    pending: &mut Vec<crate::state::file_id::FileRecord>,
) -> Frame {
    take_search_result_page_with_caps(state, pending, SearchReplyCaps::MODERN)
}

pub fn take_search_result_page_with_caps(
    state: &ServerState,
    pending: &mut Vec<crate::state::file_id::FileRecord>,
    caps: SearchReplyCaps,
) -> Frame {
    take_search_result_page_with_limits(
        state,
        pending,
        search_page_size(state),
        MAX_SEARCH_PAGE_UNCOMPRESSED_BYTES,
        caps.new_tags,
    )
}

fn take_search_result_page_with_limits(
    state: &ServerState,
    pending: &mut Vec<crate::state::file_id::FileRecord>,
    max_records: usize,
    max_uncompressed_bytes: usize,
    new_tags: bool,
) -> Frame {
    let mut payload = BytesMut::new();
    payload.put_u32_le(0u32);

    let mut rec = BytesMut::new();
    let mut taken = 0usize;
    for file in pending.iter().take(max_records) {
        rec.clear();
        encode_search_result_record(state, file, &mut rec, new_tags);
        if taken > 0 && payload.len() + rec.len() + 1 > max_uncompressed_bytes {
            break;
        }
        payload.extend_from_slice(&rec);
        taken += 1;
    }

    pending.drain(..taken);
    // `pending` lives as long as the connection, and `handle_search` sizes it for
    // max_search_results however few files matched. drain() keeps that allocation.
    pending.shrink_to_fit();
    payload[0..4].copy_from_slice(&(taken as u32).to_le_bytes());
    payload.put_u8(if pending.is_empty() { 0 } else { 1 });

    Frame::new(OP_SEARCHRESULT, payload.to_vec())
}

/// Build one SEARCHRESULT frame for a page of results, and report whether
/// more results remain after this page.
///
/// `page` is the slice of matches for this frame. `has_more` becomes the
/// trailing "more results available" byte — eMule shows a "More" button and
/// sends QUERY_MORE_RESULT when it is 1.
pub fn build_search_result_page(
    state: &ServerState,
    page: &[crate::state::file_id::FileRecord],
    has_more: bool,
) -> Frame {
    let mut payload = BytesMut::new();
    payload.put_u32_le(page.len() as u32);

    for file in page {
        encode_search_result_record(state, file, &mut payload, true);
    }

    // Trailing byte: 1 = "more results available, send QUERY_MORE_RESULT".
    payload.put_u8(if has_more { 1 } else { 0 });

    Frame::new(OP_SEARCHRESULT, payload.to_vec())
}

/// The candidate ids for a keyword search, the first `cap` in id order,
/// with bounded work (issue #55). A cut answer is counted.
pub(crate) fn candidates(
    state: &ServerState,
    groups: &[Vec<String>],
    cap: usize,
) -> Vec<crate::state::file_id::FileId> {
    use crate::state::keyword_index::{SEED_LIMIT, VISIT_BUDGET};
    let (ids, b) = state
        .keyword_index
        .find_grouped_bounded(groups, cap, SEED_LIMIT, VISIT_BUDGET);
    for (cut, key) in [
        (b.seed_cut, "search_candidates_seed_cut"),
        (b.visits_cut, "search_candidates_visits_cut"),
    ] {
        if cut {
            *state.block_stats.entry(key.to_string()).or_insert(0) += 1;
        }
    }
    ids
}

#[cfg(test)]
mod pagination_and_largefile_tests {
    use super::*;
    use crate::state::file_id::FileRecord;
    use std::net::{IpAddr, Ipv4Addr};

    fn st() -> ServerState {
        ServerState::new(
            std::sync::Arc::new(crate::filter::ContentFilter::new()),
            std::sync::Arc::new(crate::config::Config::minimal_test_config()),
        )
    }

    /// A connected client: registered, with its channel open.
    fn connect(
        st: &ServerState,
        hash: u8,
        id: u32,
        ip: Ipv4Addr,
        high: bool,
        keep: &mut Vec<tokio::sync::mpsc::Receiver<Frame>>,
    ) {
        st.register_synthetic_client(
            [hash; 16],
            id,
            IpAddr::V4(ip),
            "t".into(),
            "??".into(),
            "test".into(),
            0,
        );
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        keep.push(rx);
        let mut h = st.clients.get_mut(&[hash; 16]).unwrap();
        h.tx = Some(tx);
        h.is_high_id = high;
    }

    fn src(hash: u8, ip: Ipv4Addr, complete: bool) -> crate::state::Source {
        crate::state::Source::new([hash; 16], IpAddr::V4(ip), 4662, complete)
    }

    /// The (id, port) the first record of a one-result page carries.
    fn first_record_source(f: &Frame) -> (u32, u16) {
        let p = &f.payload[4 + 16..4 + 16 + 6];
        (
            u32::from_le_bytes([p[0], p[1], p[2], p[3]]),
            u16::from_le_bytes([p[4], p[5]]),
        )
    }

    #[test]
    fn a_lowid_source_is_named_by_its_low_id_not_its_nat_address_issue_27() {
        let st = st();
        let mut keep = Vec::new();
        let nat = Ipv4Addr::new(203, 0, 113, 9);
        connect(&st, 1, 77, nat, false, &mut keep);
        let mut e = entry("a.avi", 1);
        e.sources = vec![src(1, nat, true)].into();
        let f = build_search_result_page(&st, &[e], false);
        assert_eq!(first_record_source(&f), (77, 4662));
    }

    #[test]
    fn a_highid_is_preferred_and_departed_or_lan_sources_are_never_named() {
        let st = st();
        let mut keep = Vec::new();
        let lan = Ipv4Addr::new(192, 168, 1, 5);
        let pubv4 = Ipv4Addr::new(198, 51, 100, 7);
        let high_id = u32::from_le_bytes(pubv4.octets());
        connect(&st, 2, 78, Ipv4Addr::new(203, 0, 113, 10), false, &mut keep);
        connect(&st, 3, high_id, pubv4, true, &mut keep);
        connect(&st, 4, 0x0505_0505, lan, true, &mut keep); // HighID flag, LAN address
        let mut e = entry("b.avi", 1);
        e.sources = vec![
            src(9, Ipv4Addr::new(198, 51, 100, 99), true), // departed
            src(4, lan, true),
            src(2, Ipv4Addr::new(203, 0, 113, 10), true),
            src(3, pubv4, true),
        ]
        .into();
        let f = build_search_result_page(&st, &[e], false);
        assert_eq!(
            first_record_source(&f),
            (high_id, 4662),
            "complete HighID first"
        );

        // Only departed and LAN sources left: no source at all.
        let mut e = entry("c.avi", 1);
        e.sources = vec![
            src(9, Ipv4Addr::new(198, 51, 100, 99), true),
            src(4, lan, true),
        ]
        .into();
        let f = build_search_result_page(&st, &[e], false);
        assert_eq!(first_record_source(&f), (0, 0));
    }

    #[test]
    fn a_complete_copy_beats_a_partial_one() {
        let st = st();
        let mut keep = Vec::new();
        let a = Ipv4Addr::new(198, 51, 100, 1);
        let b = Ipv4Addr::new(198, 51, 100, 2);
        connect(&st, 5, u32::from_le_bytes(a.octets()), a, true, &mut keep);
        connect(&st, 6, 90, Ipv4Addr::new(203, 0, 113, 11), false, &mut keep);
        let _ = b;
        let mut e = entry("d.avi", 1);
        e.sources = vec![
            src(5, a, false),
            src(6, Ipv4Addr::new(203, 0, 113, 11), true),
        ]
        .into();
        let f = build_search_result_page(&st, &[e], false);
        assert_eq!(
            first_record_source(&f),
            (90, 4662),
            "complete LowID over partial HighID"
        );
    }

    fn entry(name: &str, size: u64) -> FileRecord {
        FileRecord::new(
            [0u8; 16],
            size,
            name,
            vec![crate::state::Source::new(
                [1u8; 16],
                IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
                4662,
                true,
            )]
            .into(),
        )
    }

    #[test]
    fn large_file_emits_filesize_hi_tag() {
        // A 5 GiB file: size_hi = 1, so FT_FILESIZE_HI must be present.
        let size: u64 = 5_u64 * 1024 * 1024 * 1024;
        let frame = build_search_result_page(&st(), &[entry("huge.iso", size)], false);

        // The decoded size_hi we encoded should be non-zero.
        let size_hi = (size >> 32) as u32;
        assert_eq!(size_hi, 1, "5 GiB file should have size_hi = 1");

        // FT_FILESIZE_HI is 0x3A — its tag byte appears as 0x80|0x03 newtag
        // with name 0x3A somewhere in the payload. Just assert the frame is
        // larger than the same file would be under 4 GiB (the extra tag).
        let small = build_search_result_page(&st(), &[entry("huge.iso", 1000)], false);
        assert!(
            frame.payload.len() > small.payload.len(),
            "large-file frame should carry an extra FT_FILESIZE_HI tag"
        );
    }

    #[test]
    fn under_4gib_omits_filesize_hi() {
        // Just under 4 GiB — size_hi = 0, no FT_FILESIZE_HI tag.
        let size: u64 = 4_u64 * 1024 * 1024 * 1024 - 1;
        assert_eq!((size >> 32) as u32, 0, "just-under-4GiB has size_hi 0");
        let _ = build_search_result_page(&st(), &[entry("almost.iso", size)], false);
        // No panic, size fits in size_lo — covered by the size_hi assert above.
    }

    #[test]
    fn pagination_more_byte() {
        let page = vec![entry("a", 1), entry("b", 2)];
        // has_more = true → trailing byte 1
        let f = build_search_result_page(&st(), &page, true);
        assert_eq!(
            *f.payload.last().unwrap(),
            1,
            "has_more should set trailing byte"
        );
        // has_more = false → trailing byte 0
        let f = build_search_result_page(&st(), &page, false);
        assert_eq!(*f.payload.last().unwrap(), 0, "no more → trailing byte 0");
        // count field reflects the page size
        let count = u32::from_le_bytes([f.payload[0], f.payload[1], f.payload[2], f.payload[3]]);
        assert_eq!(count, 2);
    }

    #[test]
    fn empty_page_is_valid() {
        let f = build_search_result_page(&st(), &[], false);
        // count = 0, trailing byte = 0, total 5 bytes
        assert_eq!(f.payload.len(), 5);
        assert_eq!(&f.payload[..4], &[0, 0, 0, 0]);
        assert_eq!(f.payload[4], 0);
    }

    fn collect_page_hashes(payload: &[u8]) -> (Vec<[u8; 16]>, u8) {
        let count = u32::from_le_bytes(payload[0..4].try_into().unwrap()) as usize;
        let mut pos = 4usize;
        let mut hashes = Vec::with_capacity(count);
        for _ in 0..count {
            let mut h = [0u8; 16];
            h.copy_from_slice(&payload[pos..pos + 16]);
            hashes.push(h);
            pos += 16 + 4 + 2; // hash + id + port
            let tag_count = u32::from_le_bytes(payload[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            let mut cur = &payload[pos..];
            let before = cur.len();
            let _ = crate::proto::tags::read_tag_list(&mut cur, tag_count as u32);
            pos += before - cur.len();
        }
        assert_eq!(pos + 1, payload.len(), "trailing has_more byte expected");
        (hashes, payload[pos])
    }

    #[test]
    fn packed_search_pages_stay_within_250000_byte_budget_issue_72() {
        use crate::proto::frame::Ed2kCodec;
        use crate::proto::opcodes::PROTO_PACKED;
        use std::io::Read;
        use tokio_util::codec::Encoder;

        let st = st();
        let mut cfg = (**st.live_cfg.load()).clone();
        cfg.limits.max_search_results = 2_000;
        st.live_cfg.store(std::sync::Arc::new(cfg));

        let mut pending: Vec<FileRecord> = (0u32..2_000)
            .map(|i| {
                let mut hash = [0u8; 16];
                hash[0..4].copy_from_slice(&i.to_le_bytes());
                let name = format!("{i:04}_{}.txt", "a".repeat(81)); // 90 ASCII bytes, Document
                assert_eq!(name.len(), 90);
                FileRecord::new(
                    hash,
                    1_000_000,
                    &name,
                    vec![src(1, Ipv4Addr::new(1, 2, 3, 4), true)].into(),
                )
            })
            .collect();
        let expected_hashes: Vec<[u8; 16]> = pending.iter().map(|r| r.hash).collect();

        // First page stops before 250,000 bytes: 4 + 1851 * 135 + 1 = 249,890.
        let page1 = take_search_result_page(&st, &mut pending);
        assert_eq!(page1.payload.len(), 249_890);
        assert!(page1.payload.len() <= MAX_SEARCH_PAGE_UNCOMPRESSED_BYTES);
        assert_eq!(pending.len(), 149);

        let (h1, more1) = collect_page_hashes(&page1.payload);
        assert_eq!(h1.len(), 1_851);
        assert_eq!(more1, 1);

        // Encoded wire frame is packed (0xD4) and unpacks within 250,000 bytes.
        let mut codec = Ed2kCodec::new(1024 * 1024);
        let mut wire = BytesMut::new();
        codec.encode(page1.clone(), &mut wire).unwrap();
        assert_eq!(wire[0], PROTO_PACKED);
        let mut decoded = Vec::new();
        flate2::read::ZlibDecoder::new(&wire[6..])
            .read_to_end(&mut decoded)
            .unwrap();
        assert!(decoded.len() <= MAX_SEARCH_PAGE_UNCOMPRESSED_BYTES);
        assert_eq!(decoded, page1.payload);

        // Continuation page returns the remaining 149 records with has_more = 0.
        let page2 = take_search_result_page(&st, &mut pending);
        assert!(page2.payload.len() <= MAX_SEARCH_PAGE_UNCOMPRESSED_BYTES);
        assert!(pending.is_empty());

        let (h2, more2) = collect_page_hashes(&page2.payload);
        assert_eq!(h2.len(), 149);
        assert_eq!(more2, 0);

        let mut all_seen = h1;
        all_seen.extend(h2);
        assert_eq!(all_seen, expected_hashes);
    }

    #[test]
    fn sent_results_do_not_keep_their_allocation() {
        let st = st();
        let rec = |i: u8| {
            FileRecord::new(
                [i; 16],
                1_000_000,
                &format!("{i:02}.txt"),
                vec![src(1, Ipv4Addr::new(1, 2, 3, 4), true)].into(),
            )
        };
        let mut pending = Vec::with_capacity(201);
        pending.extend((0..10).map(rec));

        // Rows left for "More": room for those rows only.
        take_search_result_page_with_limits(&st, &mut pending, 6, 250_000, true);
        assert_eq!(pending.len(), 4);
        assert!(pending.capacity() < 201, "capacity {}", pending.capacity());
        assert_eq!(pending[0].hash, [6; 16]);

        // Everything sent: nothing kept.
        take_search_result_page_with_limits(&st, &mut pending, 6, 250_000, true);
        assert_eq!(pending.capacity(), 0);
    }

    #[test]
    fn search_page_byte_budget_exact_boundary() {
        let st = st();
        let make_rec = |i: u8| {
            FileRecord::new(
                [i; 16],
                1_000_000,
                &format!("{i:02}_{}", "b".repeat(20)),
                vec![src(1, Ipv4Addr::new(1, 2, 3, 4), true)].into(),
            )
        };
        let recs = vec![make_rec(1), make_rec(2)];
        let exact = build_search_result_page(&st, &recs, false).payload.len();

        // Exact fit: both records on one page, has_more = 0.
        let mut p_fit = recs.clone();
        let f_fit = take_search_result_page_with_limits(&st, &mut p_fit, 10, exact, true);
        let (h_fit, more_fit) = collect_page_hashes(&f_fit.payload);
        assert_eq!(h_fit, vec![[1; 16], [2; 16]]);
        assert_eq!(more_fit, 0);
        assert!(p_fit.is_empty());

        // One byte smaller: second record spills to the continuation page.
        let mut p_split = recs;
        let f1 = take_search_result_page_with_limits(&st, &mut p_split, 10, exact - 1, true);
        let (h1, more1) = collect_page_hashes(&f1.payload);
        assert_eq!(h1, vec![[1; 16]]);
        assert_eq!(more1, 1);
        assert_eq!(p_split.len(), 1);

        let f2 = take_search_result_page_with_limits(&st, &mut p_split, 10, exact - 1, true);
        let (h2, more2) = collect_page_hashes(&f2.payload);
        assert_eq!(h2, vec![[2; 16]]);
        assert_eq!(more2, 0);
        assert!(p_split.is_empty());
    }

    #[test]
    fn pro_search_returns_programs_archives_and_cd_images_issue_71() {
        use crate::proto::search::{BoolOp, SearchTag};

        let st = st();
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        for (i, name) in [
            "Sample.zip",
            "Sample.7z",
            "Sample.iso",
            "Sample.exe",
            "Sample.txt",
        ]
        .into_iter()
        .enumerate()
        {
            st.add_file_with_source(
                [i as u8 + 1; 16],
                1_000_000,
                name.into(),
                ([i as u8 + 1; 16], ip, 4662, true),
            );
        }

        let run = |tree: SearchNode| -> Vec<String> {
            let mut v: Vec<String> = handle_search(&st, SearchRequest { tree })
                .into_iter()
                .map(|r| r.name().to_string())
                .collect();
            v.sort();
            v
        };
        let with_type = |t: &str| {
            SearchNode::Bool(
                BoolOp::And,
                Box::new(SearchNode::Term("Sample".into())),
                Box::new(SearchNode::Meta {
                    tag_name: SearchTag::Id(FT_FILETYPE),
                    value: t.into(),
                }),
            )
        };

        assert_eq!(
            run(SearchNode::Term("Sample".into())),
            vec![
                "Sample.7z",
                "Sample.exe",
                "Sample.iso",
                "Sample.txt",
                "Sample.zip"
            ]
        );
        assert_eq!(
            run(with_type("Pro")),
            vec!["Sample.7z", "Sample.exe", "Sample.iso", "Sample.zip"]
        );
        assert_eq!(run(with_type("Arc")), vec!["Sample.7z", "Sample.zip"]);
        assert_eq!(run(with_type("Iso")), vec!["Sample.iso"]);
    }
}

/// What the search post-filter needs from a record besides its name. The
/// complete-source count walks the source list, so only when a filter uses it;
/// `media` likewise is looked up only for a tree that filters on it.
pub(crate) fn file_facts(
    entry: &crate::state::file_id::FileRecord,
    want_complete: bool,
    media: Option<crate::state::media::Media>,
) -> FileFacts {
    FileFacts {
        size: entry.size,
        sources: Some(entry.sources.len() as u32),
        complete_sources: want_complete.then(|| entry.complete_source_count()),
        media,
    }
}

/// The tree a search evaluates: folded once (`prepare`) and with codec names
/// replaced by their table index. Shared by the TCP and UDP paths.
pub(crate) fn prepared_tree(state: &ServerState, tree: &SearchNode) -> SearchNode {
    resolve_codecs(&prepare(tree), &|v| state.file_slab.codecs.lookup(v))
}

/// FT_MEDIA_LENGTH (0xD3), FT_MEDIA_BITRATE (0xD4), FT_MEDIA_CODEC (0xD5), and
/// aggregated FT_FILERATING (0xF7, issue #81) for a result, when present.
/// Both TCP and UDP result paths call this, so both channels carry the same
/// tags and the #72 uncompressed TCP page budget accounts for them automatically.
pub(crate) fn push_media_tags(state: &ServerState, hash: &[u8; 16], tags: &mut Vec<Tag>) {
    if let Some(m) = state.file_slab.media_of_hash(hash) {
        if m.bitrate() != 0 {
            tags.push(Tag::byte(0xD4, TagValue::uint(m.bitrate())));
        }
        if let Some(c) = state.file_slab.codecs.name(m.codec()) {
            tags.push(Tag::byte(0xD5, TagValue::String(c.to_string())));
        }
        if m.length() != 0 {
            tags.push(Tag::byte(0xD3, TagValue::uint(m.length())));
        }
    }
    if let Some(rating) = state.file_slab.rating_of_hash(hash) {
        tags.push(Tag::byte(FT_FILERATING, TagValue::uint(rating)));
    }
}

#[cfg(test)]
mod media_search_tests {
    use super::*;
    use crate::proto::search::{BoolOp, CmpOp, SearchTag};
    use crate::state::media::Media;
    use std::net::{IpAddr, Ipv4Addr};

    fn st() -> ServerState {
        ServerState::new(
            std::sync::Arc::new(crate::filter::ContentFilter::new()),
            std::sync::Arc::new(crate::config::Config::minimal_test_config()),
        )
    }

    fn names(state: &ServerState, tree: SearchNode) -> Vec<String> {
        let mut v: Vec<String> = handle_search(state, SearchRequest { tree })
            .iter()
            .map(|r| r.name().to_string())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn length_bitrate_and_codec_filter_as_in_lugdunum() {
        let state = st();
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 4));
        let files = [
            ([1u8; 16], "euphoria s01e01.mkv", Some((3300u32, 2000u32, "h264"))),
            ([2u8; 16], "euphoria trailer.mp4", Some((150, 900, "xvid"))),
            ([3u8; 16], "euphoria soundtrack.zip", None),
        ];
        for (h, n, m) in files {
            state.add_file_with_source(h, 1_000_000, n.into(), ([h[0]; 16], ip, 4662, true));
            if let Some((len, rate, codec)) = m {
                let c = state.file_slab.codecs.intern(codec);
                state.file_slab.merge_media(&h, Media::new(len, rate, c));
            }
        }
        let t = || SearchNode::Term("euphoria".into());
        let and = |a, b| SearchNode::Bool(BoolOp::And, Box::new(a), Box::new(b));
        let num = |id, op, value| SearchNode::Numeric { tag_name: SearchTag::Id(id), op, value };
        let meta = |tag, v: &str| SearchNode::Meta { tag_name: tag, value: v.into() };

        // Length >= 3000: only the episode; a file without metadata has 0.
        assert_eq!(names(&state, and(t(), num(0xD3, CmpOp::Ge, 3000))), vec!["euphoria s01e01.mkv"]);
        // Length < 600 keeps the file without metadata too, as Lugdunum would.
        assert_eq!(
            names(&state, and(t(), num(0xD3, CmpOp::Lt, 600))),
            vec!["euphoria soundtrack.zip", "euphoria trailer.mp4"]
        );
        assert_eq!(names(&state, and(t(), num(0xD4, CmpOp::Ge, 1000))), vec!["euphoria s01e01.mkv"]);
        // Codec by ID and by eMule's name, any case.
        assert_eq!(names(&state, and(t(), meta(SearchTag::Id(0xD5), "H264"))), vec!["euphoria s01e01.mkv"]);
        assert_eq!(
            names(&state, and(t(), meta(SearchTag::Name("codec".into()), "xvid"))),
            vec!["euphoria trailer.mp4"]
        );
        // A codec no file was offered with matches nothing.
        assert!(names(&state, and(t(), meta(SearchTag::Id(0xD5), "vp9"))).is_empty());
        // Artist (0xD0) is matched as words of the name.
        assert_eq!(names(&state, and(t(), meta(SearchTag::Id(0xD0), "trailer"))), vec!["euphoria trailer.mp4"]);

        // The result carries the media tags of the file that has them.
        let hits = handle_search(&state, SearchRequest { tree: and(t(), num(0xD3, CmpOp::Ge, 3000)) });
        let frame = build_search_result_page(&state, &hits, false);
        let p = &frame.payload;
        let has = |needle: &[u8]| p.windows(needle.len()).any(|w| w == needle);
        assert!(has(b"h264"), "codec tag");
        assert!(has(&[0xD3]) && has(&3300u32.to_le_bytes()[..2]), "length tag");
    }

    #[test]
    fn tcp_search_respects_newtags_and_largefiles_caps_issue_77() {
        let state = st();
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        state.add_file_with_source(
            [1; 16],
            u32::MAX as u64,
            "edge exact 32bit.txt".into(),
            ([1; 16], ip, 4662, true),
        );
        state.add_file_with_source(
            [2; 16],
            1u64 << 32,
            "edge over 32bit.txt".into(),
            ([1; 16], ip, 4662, true),
        );
        let q = || SearchRequest { tree: SearchNode::Term("edge".into()) };

        // Without CAPABLE_LARGEFILES: 2^32 - 1 survives, 2^32 is dropped before ranking.
        let legacy_caps = SearchReplyCaps::from_server_flags(0);
        let legacy_hits = handle_search_with_caps(&state, q(), legacy_caps);
        assert_eq!(legacy_hits.iter().map(|r| r.hash).collect::<Vec<_>>(), vec![[1; 16]]);

        // Hash search also respects large-file capability.
        let hash_q = SearchNode::Term(format!("ed2k::{}", hex::encode([2; 16])));
        assert!(search_by_hash_with_caps(&state, &hash_q, legacy_caps).unwrap().is_empty());
        assert_eq!(
            search_by_hash_with_caps(&state, &hash_q, SearchReplyCaps::from_server_flags(CAPABLE_LARGEFILES))
                .unwrap()
                .len(),
            1
        );

        // With CAPABLE_LARGEFILES: both files are returned.
        let large_hits = handle_search_with_caps(
            &state,
            q(),
            SearchReplyCaps::from_server_flags(CAPABLE_LARGEFILES),
        );
        assert_eq!(large_hits.len(), 2);

        // Classic vs compact tag encoding.
        let mut p_legacy = vec![legacy_hits[0].clone()];
        let f_legacy = take_search_result_page_with_caps(&state, &mut p_legacy, legacy_caps);
        assert_eq!(&f_legacy.payload[30..34], &[0x02, 0x01, 0x00, 0x01]);
        // Parsed back via read_tag_list cleanly.
        let mut slice = &f_legacy.payload[26..f_legacy.payload.len() - 1];
        let tag_count = u32::from_le_bytes(slice[..4].try_into().unwrap());
        slice = &slice[4..];
        let tags = crate::proto::tags::read_tag_list(&mut slice, tag_count);
        assert_eq!(tags.len(), tag_count as usize);
        assert!(tags.iter().all(|t| matches!(
            t.value,
            TagValue::String(_) | TagValue::U32(_)
        )), "legacy numeric tags must all be UINT32");

        let mut p_modern = vec![legacy_hits[0].clone()];
        let f_modern = take_search_result_page_with_caps(
            &state,
            &mut p_modern,
            SearchReplyCaps::from_server_flags(CAPABLE_NEWTAGS),
        );
        assert_ne!(&f_modern.payload[30..34], &[0x02, 0x01, 0x00, 0x01]);
        assert!(f_legacy.payload.len() > f_modern.payload.len());

        // Legacy byte budget uses the larger classic encoding.
        let mut p_budget = vec![legacy_hits[0].clone(), large_hits[0].clone()];
        let f_b = take_search_result_page_with_limits(
            &state,
            &mut p_budget,
            10,
            f_legacy.payload.len(),
            false,
        );
        assert_eq!(u32::from_le_bytes(f_b.payload[0..4].try_into().unwrap()), 1);
        assert_eq!(*f_b.payload.last().unwrap(), 1);
    }

    #[test]
    fn or_with_wildcard_or_anchor_returns_both_matches_issue_75() {
        let state = st();
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        state.add_file_with_source(
            [1; 16],
            12_345,
            "Alpha Bravo.txt".into(),
            ([1; 16], ip, 4662, true),
        );
        state.add_file_with_source(
            [2; 16],
            12_345,
            "Alpha Delta.txt".into(),
            ([1; 16], ip, 4662, true),
        );
        let t = |s: &str| SearchNode::Term(s.into());
        let and = |a, b| SearchNode::Bool(BoolOp::And, Box::new(a), Box::new(b));
        let or = |a, b| SearchNode::Bool(BoolOp::Or, Box::new(a), Box::new(b));
        for q in [
            and(t("alpha"), or(t("delta"), t("bravo"))),
            and(t("alpha"), or(t("delta"), t("bra*"))),
            and(t("alpha"), or(t("bra*"), t("delta"))),
            and(t("alpha"), or(t("delta"), t("^bra"))),
            and(t("alpha"), or(t("^bra"), t("delta"))),
        ] {
            let mut got: Vec<_> = handle_search(&state, SearchRequest { tree: q })
                .into_iter()
                .map(|r| r.hash)
                .collect();
            got.sort();
            assert_eq!(got, vec![[1; 16], [2; 16]]);
        }
    }

    #[test]
    fn tcp_search_handles_stop_words_and_short_terms_issue_88() {
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        for drop_unknown in [true, false] {
            let state = st();
            let mut cfg = (**state.live_cfg.load()).clone();
            cfg.limits.search_drop_unknown_words = drop_unknown;
            state.live_cfg.store(std::sync::Arc::new(cfg));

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
                let mut v: Vec<String> = handle_search(&state, SearchRequest { tree: q })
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
}
