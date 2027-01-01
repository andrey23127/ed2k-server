//! Search expression tree (SPEC.md §2.4).
//!
//! Recursive binary tree as the payload of SEARCHREQUEST.
//!
//! Node types:
//!   0x00 = boolean op (AND/OR/NOT) + two children
//!   0x01 = string term (utf-8 with length prefix)
//!   0x02 = meta-tag (string value + tag name)
//!   0x03 = numeric u32 (value + cmp_op + tag name)
//!   0x08 = numeric u64 (value + cmp_op + tag name)

use anyhow::{anyhow, bail, Result};

const NODE_BOOL: u8 = 0x00;
const NODE_STRING: u8 = 0x01;
const NODE_META: u8 = 0x02;
const NODE_NUMERIC32: u8 = 0x03;
const NODE_NUMERIC64: u8 = 0x08;

const OP_AND: u8 = 0x00;
const OP_OR: u8 = 0x01;
const OP_NOT: u8 = 0x02;

const CMP_EQ: u8 = 0x00;
const CMP_GT: u8 = 0x01;
const CMP_LT: u8 = 0x02;
const CMP_GE: u8 = 0x03;
const CMP_LE: u8 = 0x04;
const CMP_NE: u8 = 0x05;

const MAX_DEPTH: u32 = 24;

/// Nodes one search tree may have (issue #54). The depth limit alone let a
/// balanced tree stay 12 deep with 8k nodes, each a heap allocation made
/// before the search waits for its turn. eMule's own searches stay far
/// below this: a query of a few words plus every advanced field is around
/// 30 nodes.
pub const MAX_NODES: u32 = 256;
/// Bytes of text (terms, meta values, tag names) one tree may copy out.
pub const MAX_STRING_BYTES: usize = 4096;

/// The error for a tree over `MAX_NODES` or `MAX_STRING_BYTES`, so callers
/// can count those apart from malformed ones.
#[derive(Debug)]
pub struct OverBudget(&'static str);

impl std::fmt::Display for OverBudget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for OverBudget {}

/// Was this parse refused for size (issue #54) rather than for its format?
pub fn is_over_budget(e: &anyhow::Error) -> bool {
    e.downcast_ref::<OverBudget>().is_some()
}

/// What one parse may still use. Taken before each node or string is
/// allocated, so a tree over budget is refused having cost at most that.
struct Budget {
    nodes: u32,
    bytes: usize,
}

impl Budget {
    fn node(&mut self) -> Result<()> {
        if self.nodes == 0 {
            return Err(OverBudget("search tree has too many nodes").into());
        }
        self.nodes -= 1;
        Ok(())
    }
    fn bytes(&mut self, n: usize) -> Result<()> {
        if n > self.bytes {
            return Err(OverBudget("search tree text too long").into());
        }
        self.bytes -= n;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoolOp {
    And,
    Or,
    Not, // binary: left AND NOT right
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CmpOp {
    Eq,
    Gt,
    Lt,
    Ge,
    Le,
    Ne,
}

impl CmpOp {
    pub fn matches_u64(&self, value: u64, threshold: u64) -> bool {
        match self {
            CmpOp::Eq => value == threshold,
            CmpOp::Ne => value != threshold,
            CmpOp::Gt => value > threshold,
            CmpOp::Lt => value < threshold,
            CmpOp::Ge => value >= threshold,
            CmpOp::Le => value <= threshold,
        }
    }
}

/// The tag a meta or numeric node refers to.
///
/// eMule writes a tag name of length 1 holding the raw tag ID
/// (`WriteUInt16(1); WriteUInt8(id)`). The media IDs are 0xD0-0xD5, and a lone
/// byte >= 0x80 is not valid UTF-8 — reading names as strings made every
/// artist/album/title/length/bitrate/codec search fail to parse (issue #24).
/// So a one-byte name is an ID, whatever its value; a longer one is a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SearchTag {
    Id(u8),
    Name(String),
}

impl SearchTag {
    fn from_bytes(b: &[u8]) -> Self {
        match b {
            [id] => SearchTag::Id(*id),
            _ => SearchTag::Name(String::from_utf8_lossy(b).into_owned()),
        }
    }

    /// The one-byte tag ID, if this is one.
    pub fn id(&self) -> Option<u8> {
        match self {
            SearchTag::Id(id) => Some(*id),
            SearchTag::Name(_) => None,
        }
    }

    /// Is this the tag `id`, or a name that some client uses for it?
    pub fn is(&self, id: u8, names: &[&str]) -> bool {
        match self {
            SearchTag::Id(i) => *i == id,
            SearchTag::Name(n) => names.iter().any(|x| n.eq_ignore_ascii_case(x)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SearchNode {
    /// Boolean combinator with two operands
    Bool(BoolOp, Box<SearchNode>, Box<SearchNode>),
    /// String term: must be a token in the filename
    Term(String),
    /// Meta-tag string: tag_name = value (e.g. type="Video")
    Meta { tag_name: SearchTag, value: String },
    /// Numeric constraint on a tag (size, bitrate, length…)
    Numeric {
        tag_name: SearchTag,
        op: CmpOp,
        value: u64,
    },
}

/// A search string that names one file by its hash, as Lugdunum reads it
/// (`Is_ed2k_search`): `ed2k::HASH`, `ed2k:SIZE:HASH`,
/// `ed2k://|file|NAME|SIZE|HASH|…`, `magnet:?xt=urn:ed2k:HASH`,
/// `magnet:?xt=urn:ed2khash:HASH`, or an `<a href= ed2k://|file|…` link.
/// Returns the hash and the size (0 = not given). Hash search services
/// (ed2k.shortypower.org) send `ed2k::HASH` as a UDP search and got nothing
/// from this server, where it was looked up as a word.
pub fn ed2k_file_ref(s: &str) -> Option<([u8; 16], u64)> {
    let s = s.trim();
    let b = s.as_bytes();
    let starts = |p: &str| b.len() >= p.len() && b[..p.len()].eq_ignore_ascii_case(p.as_bytes());
    fn digits(t: &str) -> (u64, usize) {
        let n = t.bytes().take_while(u8::is_ascii_digit).count();
        (t[..n].parse::<u64>().unwrap_or(0), n)
    }
    // `NAME|SIZE|HASH` after the `ed2k://|file|` part.
    fn link(rest: &str) -> Option<(&str, u64)> {
        let (_, after_name) = rest.split_once('|')?;
        let (size, n) = digits(after_name);
        let (_, hash) = after_name[n..].split_once('|')?;
        Some((hash, size))
    }
    let (hash, size) = if starts("ed2k://|file|") {
        link(&s[13..])?
    } else if starts("<a href= ed2k://|file|") {
        link(&s[22..])?
    } else if starts("magnet:?xt=urn:ed2khash:") {
        (&s[24..], 0)
    } else if starts("magnet:?xt=urn:ed2k:") {
        (&s[20..], 0)
    } else if starts("ed2k:") {
        let rest = &s[5..];
        let (size, n) = digits(rest);
        (rest[n..].strip_prefix(':')?, size)
    } else {
        return None;
    };
    let hex = hash.get(..32)?;
    let mut h = [0u8; 16];
    for (i, out) in h.iter_mut().enumerate() {
        *out = u8::from_str_radix(hex.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some((h, size))
}

/// The file a search names by its hash.
///
/// A hash search is one whose FIRST term is such a string: the whole tree,
/// or the leftmost term of an AND chain, which is where eMule puts the typed
/// text, ahead of the type, size and other filters of its search window.
/// Everything else in the query is then ignored, the file type included
/// (issue #61): someone who searches by hash knows which file they want,
/// and if the server has it, it is the answer. That is Lugdunum's rule
/// (eserver 17.15 also ignores the extra terms and filters, though it keeps
/// the type). The size inside a link (`ed2k:SIZE:HASH`, `ed2k://|file|..|`)
/// is part of the reference, not a filter, and still applies.
///
/// 0.9.89 applied the filters to the file (issue #58); a type chosen in the
/// search window then hid the very file the hash named.
pub fn ed2k_file_search(tree: &SearchNode) -> Option<([u8; 16], u64)> {
    let mut parts = Vec::new();
    flatten_and(tree, &mut parts);
    match parts.first()? {
        SearchNode::Term(s) => ed2k_file_ref(s),
        _ => None,
    }
}

fn flatten_and<'a>(node: &'a SearchNode, out: &mut Vec<&'a SearchNode>) {
    match node {
        SearchNode::Bool(BoolOp::And, l, r) => {
            flatten_and(l, out);
            flatten_and(r, out);
        }
        other => out.push(other),
    }
}

pub fn parse(payload: &[u8]) -> Result<SearchNode> {
    let mut slice = payload;
    let mut budget = Budget {
        nodes: MAX_NODES,
        bytes: MAX_STRING_BYTES,
    };
    let node = parse_node(&mut slice, 0, &mut budget)?;
    if !slice.is_empty() {
        // Trailing bytes - some clients send them; warn but accept
        tracing::debug!(
            trailing = slice.len(),
            "trailing bytes after search tree (ignored)"
        );
    }
    Ok(node)
}

fn parse_node(buf: &mut &[u8], depth: u32, budget: &mut Budget) -> Result<SearchNode> {
    if depth > MAX_DEPTH {
        bail!("search tree too deep (>{MAX_DEPTH})");
    }
    budget.node()?;
    if buf.is_empty() {
        bail!("empty buffer at node start");
    }

    let kind = buf[0];
    *buf = &buf[1..];

    match kind {
        NODE_BOOL => {
            if buf.is_empty() {
                bail!("missing bool op byte");
            }
            let op_byte = buf[0];
            *buf = &buf[1..];
            let op = match op_byte {
                OP_AND => BoolOp::And,
                OP_OR => BoolOp::Or,
                OP_NOT => BoolOp::Not,
                other => bail!("unknown bool op 0x{other:02x}"),
            };
            let left = parse_node(buf, depth + 1, budget)?;
            let right = parse_node(buf, depth + 1, budget)?;
            Ok(SearchNode::Bool(op, Box::new(left), Box::new(right)))
        }
        NODE_STRING => {
            let s = read_short_string(buf, budget)?;
            Ok(SearchNode::Term(s))
        }
        NODE_META => {
            // value (string), then tag_name (string)
            let value = read_short_string(buf, budget)?;
            let tag_name = SearchTag::from_bytes(read_tag_name(buf, budget)?);
            Ok(SearchNode::Meta { tag_name, value })
        }
        NODE_NUMERIC32 => {
            if buf.len() < 4 {
                bail!("numeric32 truncated");
            }
            let value = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as u64;
            *buf = &buf[4..];
            let op = read_cmp_op(buf)?;
            let tag_name = SearchTag::from_bytes(read_tag_name(buf, budget)?);
            Ok(SearchNode::Numeric {
                tag_name,
                op,
                value,
            })
        }
        NODE_NUMERIC64 => {
            if buf.len() < 8 {
                bail!("numeric64 truncated");
            }
            let mut arr = [0u8; 8];
            arr.copy_from_slice(&buf[..8]);
            let value = u64::from_le_bytes(arr);
            *buf = &buf[8..];
            let op = read_cmp_op(buf)?;
            let tag_name = SearchTag::from_bytes(read_tag_name(buf, budget)?);
            Ok(SearchNode::Numeric {
                tag_name,
                op,
                value,
            })
        }
        other => Err(anyhow!("unknown node type 0x{other:02x}")),
    }
}

fn read_short_bytes<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8]> {
    if buf.len() < 2 {
        bail!("string length prefix missing");
    }
    let len = u16::from_le_bytes([buf[0], buf[1]]) as usize;
    *buf = &buf[2..];
    if buf.len() < len {
        bail!("string body truncated ({} of {} bytes)", buf.len(), len);
    }
    let (body, rest) = buf.split_at(len);
    *buf = rest;
    Ok(body)
}

/// A search term or meta value. Decoded lossily: one bad byte from an old or
/// odd client turns into U+FFFD — that word then matches nothing — instead of
/// failing the whole request.
fn read_short_string(buf: &mut &[u8], budget: &mut Budget) -> Result<String> {
    let b = read_short_bytes(buf)?;
    budget.bytes(b.len())?;
    Ok(String::from_utf8_lossy(b).into_owned())
}

/// A tag name: counted against the same text budget, since a long one is
/// copied into a `String` as well.
fn read_tag_name<'a>(buf: &mut &'a [u8], budget: &mut Budget) -> Result<&'a [u8]> {
    let b = read_short_bytes(buf)?;
    budget.bytes(b.len())?;
    Ok(b)
}

fn read_cmp_op(buf: &mut &[u8]) -> Result<CmpOp> {
    if buf.is_empty() {
        bail!("cmp op byte missing");
    }
    let op = match buf[0] {
        CMP_EQ => CmpOp::Eq,
        CMP_GT => CmpOp::Gt,
        CMP_LT => CmpOp::Lt,
        CMP_GE => CmpOp::Ge,
        CMP_LE => CmpOp::Le,
        CMP_NE => CmpOp::Ne,
        other => bail!("unknown cmp op 0x{other:02x}"),
    };
    *buf = &buf[1..];
    Ok(op)
}

/// Split a query term into its text and the markers around it.
///
/// Returns `(core, anchored, starred)`. `*` may appear at either end and means
/// "do not require this as an index token"; `^` leads and means "match at the
/// start". Both are stripped from the text.
pub fn parse_markers(t: &str) -> (&str, bool, bool) {
    let mut s = t;
    let mut starred = false;
    let mut anchored = false;
    while let Some(rest) = s.strip_prefix('*') {
        starred = true;
        s = rest;
    }
    if let Some(rest) = s.strip_prefix('^') {
        anchored = true;
        s = rest;
    }
    while let Some(rest) = s.strip_suffix('*') {
        starred = true;
        s = rest;
    }
    (s, anchored, starred)
}

/// Remove words no indexed file contains, instead of letting them empty the
/// whole search.
///
/// Returns the rewritten tree and the words that were dropped.
///
/// Before this, one word that is a token nowhere — a typo, a word from another
/// language, a release tag nobody else used — made the AND intersection empty,
/// and the search returned nothing however good the other words were. The
/// reference server behaves the same way (an unknown word sorts first at count
/// 0 and kills its branch); we deliberately do not copy that.
///
/// ⚠ THIS REWRITES THE TREE, AND BOTH SEARCH STAGES MUST USE THE RESULT.
///   Dropping the word from the candidate lookup alone does nothing visible:
///   `evaluate` requires every word of a term via `contains`, so it throws the
///   candidates away again and the search still returns nothing. This is the
///   seam between candidate lookup and post-filter that has leaked three times
///   already (#10, the diacritic fold, the starred terms). Rewriting once and
///   handing the SAME tree to both stages is what closes it.
///
/// Rules, in order of how much they protect:
///
/// * NEVER drop every word. If nothing known remains, the ORIGINAL tree is
///   returned and the search returns nothing, as before. An all-unknown query
///   must not turn into a match-everything query — that is a full scan of the
///   index on demand, from any client.
/// * Only in conjunctions. Inside an OR an unknown alternative already costs
///   nothing: the union simply gains an empty set. Rewriting there could only
///   turn a false alternative into a true one and make the OR match everything.
/// * Never on the negated side of NOT. A word there is an exclusion, not a
///   requirement; dropping it would broaden the search the other way round.
/// * Never a marked word. `*` and `^` terms are not index lookups in the first
///   place, so "unknown to the index" does not apply to them.
///
/// `is_known(token)` reports whether an index token has any posting. A word is
/// unknown if ANY of its tokens is unknown, because that is exactly the
/// condition under which it would have emptied the intersection.
pub fn drop_unknown_words(
    node: &SearchNode,
    is_known: &dyn Fn(&str) -> bool,
) -> (SearchNode, Vec<String>) {
    let mut dropped = Vec::new();
    match rewrite_conjunction(node, is_known, &mut dropped) {
        // A rewrite must leave a word to search for. Checking only for an
        // empty tree missed the usual case (issue #58): clients send a type
        // or size filter with the words, so dropping every word left the
        // filters alone, and a filter-only search scans the whole index and
        // returns its best-sourced files of that type, which look random.
        Some(tree) if !dropped.is_empty() && has_search_word(&tree) => (tree, dropped),
        // Nothing dropped, or every word was: keep the query as sent.
        _ => (node.clone(), Vec::new()),
    }
}

/// Does the tree still ask for a word? Words on the excluded side of a NOT
/// do not count: they only take files away.
fn has_search_word(node: &SearchNode) -> bool {
    match node {
        SearchNode::Term(_) => true,
        SearchNode::Bool(BoolOp::Not, l, _) => has_search_word(l),
        SearchNode::Bool(_, l, r) => has_search_word(l) || has_search_word(r),
        SearchNode::Meta { .. } | SearchNode::Numeric { .. } => false,
    }
}

/// `None` means "this subtree was made of unknown words only and is removed
/// from the conjunction it sits in".
fn rewrite_conjunction(
    node: &SearchNode,
    is_known: &dyn Fn(&str) -> bool,
    dropped: &mut Vec<String>,
) -> Option<SearchNode> {
    match node {
        SearchNode::Term(s) => {
            // ⚠ CLASSIFY WORDS EXACTLY AS THE LOOKUP USES THEM, NOT BY A RULE OF
            //   OUR OWN. The candidate lookup tokenises the WHOLE term, and the
            //   tokenizer silently skips stop-words ("the", "and", "for") and
            //   one-character words. Those never emptied a search, so they are
            //   not ours to drop. The first version checked each word on its own
            //   through `tokenize_search_term`, whose fallback hands a skipped
            //   word back as a key; "the" then looked unknown, and on the live
            //   server 39% of searches were counted as rescued, most of them by
            //   dropping a stop-word that had never been looked up.
            //
            //   The one case where a skipped word IS the key: a term with no
            //   indexable word at all ("2", "a") is looked up whole, through
            //   that same fallback. If that key is unknown, the term emptied the
            //   search, and it is dropped as a unit.
            if crate::state::keyword_index::tokenize(s).is_empty() {
                let folded = crate::state::keyword_index::fold_for_match(s);
                let (core, anchored, starred) = parse_markers(folded.trim());
                if starred || anchored || core.is_empty() || core == "*" || core == "**" {
                    return Some(node.clone());
                }
                let key = s.trim().to_lowercase();
                if is_known(&key) {
                    return Some(node.clone());
                }
                dropped.push(s.trim().to_string());
                return None;
            }
            // A quoted phrase goes as a unit (issue #59): with one word no
            // file holds, no file holds the phrase either.
            let mut kept: Vec<String> = Vec::new();
            let mut lost: Vec<String> = Vec::new();
            for part in term_parts(s) {
                let unknown = match &part {
                    TermPart::Word(w) => word_is_unknown(w, is_known),
                    TermPart::Phrase(p) => p.split_whitespace().any(|w| word_is_unknown(w, is_known)),
                };
                if unknown {
                    lost.push(part.text());
                } else {
                    kept.push(part.text());
                }
            }
            if lost.is_empty() {
                return Some(node.clone());
            }
            dropped.extend(lost);
            if kept.is_empty() {
                None
            } else {
                Some(SearchNode::Term(kept.join(" ")))
            }
        }
        SearchNode::Bool(BoolOp::And, l, r) => {
            let nl = rewrite_conjunction(l, is_known, dropped);
            let nr = rewrite_conjunction(r, is_known, dropped);
            match (nl, nr) {
                (Some(a), Some(b)) => Some(SearchNode::Bool(BoolOp::And, Box::new(a), Box::new(b))),
                (Some(a), None) | (None, Some(a)) => Some(a),
                (None, None) => None,
            }
        }
        SearchNode::Bool(BoolOp::Not, l, r) => {
            // Only the positive side is a requirement. If it vanishes entirely
            // the NOT would stand alone and match everything except `r`, so keep
            // the original left side in that case.
            let before = dropped.len();
            match rewrite_conjunction(l, is_known, dropped) {
                Some(nl) => Some(SearchNode::Bool(BoolOp::Not, Box::new(nl), r.clone())),
                None => {
                    dropped.truncate(before);
                    Some(node.clone())
                }
            }
        }
        // OR, meta-tags and numeric constraints are left exactly as sent.
        _ => Some(node.clone()),
    }
}

fn word_is_unknown(word: &str, is_known: &dyn Fn(&str) -> bool) -> bool {
    let folded = crate::state::keyword_index::fold_for_match(word);
    let (core, anchored, starred) = parse_markers(&folded);
    if starred || anchored || core.is_empty() {
        return false;
    }
    // `tokenize`, not `tokenize_search_term`: inside a multi-word term a word the
    // tokenizer skips (stop-word, one character) is never a lookup key, so it
    // cannot be what emptied the search. See the warning in the Term arm above.
    let toks = crate::state::keyword_index::tokenize(core);
    if toks.is_empty() {
        return false;
    }
    toks.iter().any(|t| !is_known(t))
}

/// Walk the tree and collect leaf string terms (used as keywords for index lookup).
/// Skips Meta and Numeric nodes; the caller applies those as post-filters.
pub fn collect_terms(node: &SearchNode) -> Vec<String> {
    let mut out = Vec::new();
    walk_terms(node, &mut out, false);
    out
}

/// What the candidate set must contain, with the tree's shape preserved.
///
/// Each inner Vec is an OR group: a file qualifies if it holds ANY member. A
/// file must satisfy EVERY group. So `A AND (B OR C)` yields `[[A], [B, C]]`,
/// and the caller intersects the per-group unions.
///
/// ⚠ THIS EXISTS BECAUSE THE FLAT LIST SILENTLY LOST OR. `collect_terms` walks
///   And and Or identically, and the caller intersected the result — so every
///   branch of an OR was demanded at once. A client sending
///   `<series> AND (S01E05 OR 1x05 OR 01x05 OR 1x5 OR 05)`, which is what eMule,
///   aMule and the aMuTorrent bridge send for a television search, was asking
///   for a file holding all five. No file holds more than one. Every television
///   search against this server returned nothing, with no error to explain it.
pub fn collect_candidate_terms(node: &SearchNode) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    walk_groups(node, &mut out, false);
    out
}

/// The candidate lookup's groups, tokenised and ready for `find_grouped`.
///
/// ONE implementation for the TCP and UDP search paths. They used to carry a
/// copy each, identical line for line, and both had the same bug: see below.
///
/// ⚠ MARKERS BELONG TO WORDS, NOT TO TERMS. aMule sends a conjunction of plain
///   words as ONE string — `mark dvdr*` — and `*` is an ordinary word character
///   to its parser, so it arrives inside that string. This used to run
///   `parse_markers` on the whole string: the trailing star made the ENTIRE term
///   "starred", so it was dropped from the lookup, nothing was left to seed the
///   candidates, and every multi-word query containing a wildcard returned
///   nothing. Only a starred word typed on its own worked. The reference parses
///   markers per word, in `find_word`.
///
///   It went unnoticed because the test probe sent each word as its own tree
///   node — a shape no client produces for a conjunction.
pub fn candidate_groups(node: &SearchNode) -> Vec<Vec<String>> {
    candidate_constraints(node).unwrap_or_default()
}

/// Build safe exact-token candidate constraints for a subtree.
///
/// Returns `None` when the subtree has no exact-token superset that covers
/// every file `evaluate` can accept (wildcard/prefix words like `bra*`,
/// word-prefix anchors like `^bra`, stop words / single-character tokens not
/// indexed by `keyword_index` (issue #88), metadata-only filters, or an `OR`
/// where either branch is unconstrained). `AND` intersects available
/// constraints; `OR` requires a usable constraint from *both* branches,
/// otherwise leaving the `OR` unconstrained so an enclosing `AND` can still
/// seed candidates (issue #75).
fn candidate_constraints(node: &SearchNode) -> Option<Vec<Vec<String>>> {
    match node {
        SearchNode::Term(s) => {
            let mut groups: Vec<Vec<String>> = Vec::new();
            for part in term_parts(s) {
                let toks = match part {
                    TermPart::Word(w) => {
                        let (core, anchored, starred) = parse_markers(w);
                        if starred || anchored || core.is_empty() {
                            continue;
                        }
                        // Use `tokenize` (no fallback): stop words and single
                        // characters are skipped at index time and would empty
                        // mixed terms / OR branches (issue #88).
                        crate::state::keyword_index::tokenize(core)
                    }
                    TermPart::Phrase(p) => crate::state::keyword_index::tokenize(p),
                };
                for t in toks {
                    groups.push(vec![t]);
                }
            }
            if groups.is_empty() {
                None
            } else {
                Some(groups)
            }
        }
        SearchNode::Bool(BoolOp::And, l, r) => {
            match (candidate_constraints(l), candidate_constraints(r)) {
                (Some(mut a), Some(b)) => {
                    a.extend(b);
                    Some(a)
                }
                (Some(a), None) | (None, Some(a)) => Some(a),
                (None, None) => None,
            }
        }
        SearchNode::Bool(BoolOp::Not, l, _) => candidate_constraints(l),
        SearchNode::Bool(BoolOp::Or, l, r) => {
            let lg = candidate_constraints(l)?;
            let rg = candidate_constraints(r)?;
            let mut flat: Vec<String> = Vec::new();
            for t in lg.into_iter().chain(rg).flatten() {
                if !flat.contains(&t) {
                    flat.push(t);
                }
            }
            if flat.is_empty() {
                None
            } else {
                Some(vec![flat])
            }
        }
        SearchNode::Meta { .. } | SearchNode::Numeric { .. } => None,
    }
}

fn walk_groups(node: &SearchNode, out: &mut Vec<Vec<String>>, in_negation: bool) {
    match node {
        SearchNode::Term(s) => {
            if !in_negation {
                out.push(vec![s.clone()]);
            }
        }
        SearchNode::Bool(op, l, r) => match op {
            BoolOp::And => {
                walk_groups(l, out, in_negation);
                walk_groups(r, out, in_negation);
            }
            BoolOp::Or => {
                if in_negation {
                    return;
                }
                // One group holding both sides' terms. An AND nested inside an
                // OR is flattened into that group, which WIDENS the candidate
                // set rather than narrowing it — `evaluate` still applies the
                // real condition afterwards, so a superset is safe and a subset
                // is not. That asymmetry is the rule for everything here.
                let mut flat = Vec::new();
                walk_terms(l, &mut flat, false);
                walk_terms(r, &mut flat, false);
                if !flat.is_empty() {
                    out.push(flat);
                }
            }
            BoolOp::Not => {
                walk_groups(l, out, in_negation);
                // The right side is negated: it must not constrain candidates.
                walk_groups(r, out, !in_negation);
            }
        },
        _ => {}
    }
}

fn walk_terms(node: &SearchNode, out: &mut Vec<String>, in_negation: bool) {
    match node {
        SearchNode::Term(s) => {
            if !in_negation {
                out.push(s.clone());
            }
        }
        SearchNode::Bool(op, l, r) => match op {
            BoolOp::And | BoolOp::Or => {
                walk_terms(l, out, in_negation);
                walk_terms(r, out, in_negation);
            }
            BoolOp::Not => {
                walk_terms(l, out, in_negation);
                // right side is negated
                walk_terms(r, out, !in_negation);
            }
        },
        _ => {}
    }
}

/// Evaluate the tree against a candidate file. Returns true if the file matches.
/// Classify a filename by extension and check if it matches an eD2k file-type
/// category ("Audio", "Video", "Pro", "Doc", "Image", "Arc", "Iso").
/// This mirrors how Lugdunum and other eD2k servers handle FT_FILETYPE search
/// constraints — they map the extension to a category, since the server only
/// stores filenames, not media metadata.
// ── Extension sets per eD2k file-type category ──────────────────────────
// Shared by the numeric classifier and the string matcher, so the two cannot
// disagree about what counts as a video.
const AUDIO_EXT: &[&str] = &[
    "669", "aa", "aac", "aax", "ac3", "aif", "aifc", "aiff", "amf", "amr", "ams", "ape", "au",
    "aud", "audio", "caf", "cda", "dbm", "dff", "dmf", "dsf", "dsm", "dts", "far", "flac", "it",
    "m1a", "m2a", "m4a", "m4b", "mdl", "med", "mid", "midi", "mka", "mod", "mol", "mp1", "mp2",
    "mp3", "mpa", "mpc", "mpp", "mtm", "nst", "oga", "ogg", "okt", "opus", "psm", "ptm", "ra",
    "rmi", "s3m", "snd", "stm", "ult", "umx", "wav", "weba", "wma", "wow", "wv", "xm",
];
const VIDEO_EXT: &[&str] = &[
    "3g2", "3gp", "3gp2", "3gpp", "amv", "asf", "avi", "bik", "divx", "dvr-ms", "f4v", "flc",
    "fli", "flic", "flv", "h264", "h265", "hdmov", "hevc", "ifo", "m1v", "m2t", "m2ts", "m2v",
    "m4v", "mkv", "mov", "movie", "mp1v", "mp2v", "mp4", "mpe", "mpeg", "mpg", "mps", "mpv",
    "mpv1", "mpv2", "mts", "mxf", "ogm", "ogv", "pva", "qt", "ram", "ratdvd", "rm", "rmm",
    "rmvb", "rv", "rv9", "smil", "smk", "swf", "tp", "ts", "vid", "video", "vivo", "vob", "vp6",
    "webm", "wm", "wmv", "xvid",
];
const IMAGE_EXT: &[&str] = &[
    "apng", "arw", "avif", "bmp", "cr2", "cr3", "dcx", "dng", "emf", "gif", "heic", "heif", "ico",
    "j2k", "jfif", "jp2", "jpe", "jpeg", "jpg", "jxl", "nef", "orf", "pct", "pcx", "pic", "pict",
    "png", "psd", "psp", "raf", "raw", "rw2", "svg", "tga", "tif", "tiff", "wbmp", "webp", "wmf",
    "wmp", "xcf", "xif", "xpm",
];
const PROGRAM_EXT: &[&str] = &[
    "apk", "app", "appimage", "appx", "bat", "bin", "cmd", "com", "cpl", "deb", "dll", "exe",
    "flatpak", "hta", "jar", "js", "jse", "msc", "msi", "msix", "ps1", "psd1", "psm1", "rpm",
    "run", "scr", "sh", "snap", "vbe", "vbs", "wsf", "wsh", "xpi",
];
const DOCUMENT_EXT: &[&str] = &[
    "azw", "azw3", "chm", "css", "csv", "diz", "djvu", "doc", "docm", "docx", "dot", "dotx",
    "epub", "fb2", "hlp", "htm", "html", "json", "key", "kfx", "markdown", "md", "mobi", "nfo",
    "numbers", "odp", "ods", "odt", "otp", "ots", "ott", "oxps", "pages", "pdf", "potx", "pps",
    "ppsx", "ppt", "pptm", "pptx", "ps", "rtf", "stc", "sti", "stw", "sxc", "sxi", "sxw", "tex",
    "text", "txt", "wri", "xls", "xlsm", "xlsx", "xlt", "xltx", "xml", "xps", "yaml", "yml",
];
const ARCHIVE_EXT: &[&str] = &[
    "7z", "ace", "alz", "arc", "arj", "bz2", "cab", "cb7", "cba", "cbr", "cbt", "cbz", "gz",
    "hqx", "lha", "lz", "lz4", "lzh", "lzma", "pak", "par", "par2", "rar", "sea", "sit", "sitx",
    "tar", "tbz2", "tgz", "tlz", "txz", "uc2", "xz", "z", "zip", "zoo", "zst",
];
const CDIMAGE_EXT: &[&str] = &[
    "b5t", "b6t", "bin", "bwa", "bwi", "bws", "bwt", "ccd", "cdi", "cue", "daa", "dmg", "img",
    "iso", "isz", "mdf", "mds", "mdx", "nrg", "qcow2", "sub", "toast", "uif", "vcd", "vdi", "vhd",
    "vhdx", "vmdk", "wim",
];

/// eD2k numeric file-type IDs, as defined by eserver 17.6+ and mirrored in
/// eMule's `EED2KFileType` (OtherFunctions.h:442). These are what the
/// `SRV_TCPFLG_TYPETAGINTEGER` capability bit promises: `FT_FILETYPE` delivered
/// as an integer rather than as the older "Video"/"Audio" strings.
///
/// Server→client TCP and UDP search replies emit these stable IDs (`ANY` = 0
/// is omitted), separate from the client→server `OFFERFILES` mapping (1–5,
/// with archives/disc images folded to 4 by stock eMule/aMule). String search
/// predicates (`Pro` = Program|Archive|CD image, explicit `Arc`/`Iso`/
/// `EmuleCollection`) remain unchanged (issue #84).
pub mod ed2k_file_type {
    pub const ANY: u32 = 0;
    pub const AUDIO: u32 = 1;
    pub const VIDEO: u32 = 2;
    pub const IMAGE: u32 = 3;
    pub const PROGRAM: u32 = 4;
    pub const DOCUMENT: u32 = 5;
    pub const ARCHIVE: u32 = 6;
    pub const CDIMAGE: u32 = 7;
    pub const EMULECOLLECTION: u32 = 8;
}

/// Classify a filename into an eD2k file-type ID by its extension.
///
/// Returns `ANY` (0) when the extension is unknown or absent, which is the
/// "no opinion" value — a client filtering by type treats it as non-matching
/// rather than as a wrong answer.
///
/// The server stores filenames and nothing else, so extension is all there is
/// to go on; this is exactly how Lugdunum does it too.
pub fn ed2k_file_type_id(name_lower: &str) -> u32 {
    use ed2k_file_type as t;
    let ext = match name_lower.rsplit('.').next() {
        Some(e) if e != name_lower => e,
        _ => return t::ANY,
    };
    // Order matters where an extension appears in two tables: "bin" is both a
    // raw executable and a CD-image track, and PROGRAM is checked first. Either
    // answer is defensible; what matters is that it is stable, since a client
    // filtering by type will not find the file under the other category.
    for (cat, set) in [
        (t::AUDIO, AUDIO_EXT),
        (t::VIDEO, VIDEO_EXT),
        (t::IMAGE, IMAGE_EXT),
        (t::PROGRAM, PROGRAM_EXT),
        (t::DOCUMENT, DOCUMENT_EXT),
        (t::ARCHIVE, ARCHIVE_EXT),
        (t::CDIMAGE, CDIMAGE_EXT),
    ] {
        if set.contains(&ext) {
            return cat;
        }
    }
    if ext == "emulecollection" {
        return t::EMULECOLLECTION;
    }
    t::ANY
}

fn file_type_matches(name_lower: &str, type_value: &str) -> bool {
    let ext = match name_lower.rsplit('.').next() {
        Some(e) if e != name_lower => e, // require an actual "." in the name
        _ => return false,
    };

    // Extension sets per eD2k file-type category.
    match type_value {
        "audio" => AUDIO_EXT.contains(&ext),
        "video" => VIDEO_EXT.contains(&ext),
        "image" => IMAGE_EXT.contains(&ext),
        // Stock eMule and aMule send FT_FILETYPE = "Pro" for simple Archive
        // and CD-Image searches as well as Programs, then refine by filename
        // client-side (issue #71). Explicit "arc"/"iso" filters and numeric
        // ed2k_file_type_id() stay narrow.
        "pro" => {
            PROGRAM_EXT.contains(&ext)
                || ARCHIVE_EXT.contains(&ext)
                || CDIMAGE_EXT.contains(&ext)
        }
        "doc" => DOCUMENT_EXT.contains(&ext),
        "arc" => ARCHIVE_EXT.contains(&ext),
        "iso" => CDIMAGE_EXT.contains(&ext),
        "emulecollection" => ext == "emulecollection",
        // Unknown category — don't filter the file out.
        _ => true,
    }
}

/// One (already folded) query word against a folded name.
///
/// Wildcard and anchor markers, as the reference server parses them: `find_word`
/// in the Lugdunum source sets one flag bit for a `*` at either end of a word
/// and another for a leading `^`, strips them, and a starred word is NOT fed to
/// the keyword index — it survives only as a string filter over candidates the
/// other words produced. The anchor selects a match at the start of a word
/// rather than anywhere in the name.
///
/// A plain word is matched with `contains`, NOT as a whole token. That keeps
/// single-word behaviour exactly as it was: "linux" goes on matching
/// "linuxmint", and a query that worked before cannot start returning less.
/// One piece of a search term: a word, or a phrase the user put in double
/// quotes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TermPart<'a> {
    Word(&'a str),
    Phrase(&'a str),
}

impl TermPart<'_> {
    /// As it is written in a term.
    fn text(&self) -> String {
        match self {
            TermPart::Word(w) => (*w).to_string(),
            TermPart::Phrase(p) => format!("\"{p}\""),
        }
    }
}

/// Split a term into words and quoted phrases (issue #59).
///
/// eMule keeps the quotes of a quoted string when it builds a server search
/// (`LexInit(expr, bKeepQuotedStrings = true)`), so `alpha "word1 word2"`
/// arrives as one term with the quotes in it. Split on spaces, the phrase
/// became the words `"word1` and `word2"`, which no file name contains.
/// A quote without a partner is not a phrase: it is dropped and the rest is
/// read as words.
pub fn term_parts(t: &str) -> Vec<TermPart<'_>> {
    let mut out = Vec::new();
    let mut rest = t;
    loop {
        let Some(open) = rest.find('"') else {
            out.extend(words_of(rest));
            break;
        };
        let after = &rest[open + 1..];
        let Some(close) = after.find('"') else {
            out.extend(words_of(&rest[..open]));
            out.extend(words_of(after));
            break;
        };
        out.extend(words_of(&rest[..open]));
        let phrase = after[..close].trim();
        if !phrase.is_empty() {
            out.push(TermPart::Phrase(phrase));
        }
        rest = &after[close + 1..];
    }
    out
}

fn words_of(s: &str) -> impl Iterator<Item = TermPart<'_>> {
    s.split_whitespace().map(TermPart::Word)
}

/// The words of `s` (runs of letters and digits), lowercase input assumed.
fn alnum_words(s: &str) -> impl Iterator<Item = &str> {
    s.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty())
}

/// Does the name contain the phrase: its words, in this order, next to each
/// other? Separators do not count, so "word1 word2" is found in
/// "Word1.Word2.avi", "word1_word2" and "word1 - word2". Like a single word,
/// the first and the last word may be part of a longer one ("linux" matches
/// "linuxmint").
fn phrase_matches(phrase: &str, name_lower: &str) -> bool {
    let p: Vec<&str> = alnum_words(phrase).collect();
    match p.len() {
        0 => true,
        1 => name_lower.contains(p[0]),
        n => {
            let words: Vec<&str> = alnum_words(name_lower).collect();
            words.windows(n).any(|w| {
                w[0].ends_with(p[0])
                    && w[n - 1].starts_with(p[n - 1])
                    && w[1..n - 1] == p[1..n - 1]
            })
        }
    }
}

/// Every word and phrase of a term against a (folded) name.
fn term_matches(t: &str, name_lower: &str) -> bool {
    term_parts(t).iter().all(|part| match part {
        TermPart::Word(w) => word_matches(w, name_lower),
        TermPart::Phrase(p) => phrase_matches(p, name_lower),
    })
}

fn word_matches(w: &str, name_lower: &str) -> bool {
    // "*" or "**" alone: eMule sends this for a "list everything" search.
    if w == "*" || w == "**" {
        return true;
    }
    let (core, anchored, starred) = parse_markers(w);
    if core.is_empty() {
        // A word that is nothing but markers constrains nothing.
        return true;
    }
    if anchored {
        // At the start of the name, or at the start of any word in it — a
        // leading `^` anchors to a word, not to the whole string, or `^dvd`
        // would only ever match a file whose name begins with it.
        return name_lower.starts_with(core)
            || name_lower
                .split(|c: char| !c.is_alphanumeric())
                .any(|x| x.starts_with(core));
    }
    if starred {
        return name_lower.contains(core);
    }
    name_lower.contains(w)
}

/// What the post-filter knows about one file besides its name.
///
/// A count left `None` is unknown, and a constraint on it is left out like a
/// media constraint (see `eval_node`). The search paths always know the
/// source count; `evaluate` leaves both unknown for callers that only have a
/// name and a size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileFacts {
    pub size: u64,
    /// Live sources: the number a result carries as FT_SOURCES (0x15).
    pub sources: Option<u32>,
    /// Sources holding a complete copy, as FT_COMPLETE_SOURCES (0x30).
    pub complete_sources: Option<u32>,
    /// Length, bitrate and codec index; all zero for a file offered without
    /// them. `None` when the caller has no media store to look in, and then
    /// media constraints are left out.
    pub media: Option<crate::state::media::Media>,
}

impl FileFacts {
    pub fn sized(size: u64) -> Self {
        Self { size, sources: None, complete_sources: None, media: None }
    }
}

pub fn evaluate(node: &SearchNode, name_lower: &str, size: u64) -> bool {
    evaluate_facts(node, name_lower, &FileFacts::sized(size))
}

/// `evaluate` with the source counts known.
pub fn evaluate_facts(node: &SearchNode, name_lower: &str, facts: &FileFacts) -> bool {
    eval_node(node, name_lower, facts, true).unwrap_or(true)
}

/// The tree with every term and meta value folded once, for
/// `evaluate_prepared`.
///
/// A search tests its tree against up to `search_rank_scan` candidates, and
/// `evaluate` folds each term again for every one of them. Folding the tree
/// once up front, with the same function, and then evaluating without folding
/// gives the same answer for the same name.
pub fn prepare(node: &SearchNode) -> SearchNode {
    use crate::state::keyword_index::fold_for_match;
    match node {
        SearchNode::Term(t) => SearchNode::Term(fold_for_match(t)),
        SearchNode::Meta { tag_name, value } => SearchNode::Meta {
            tag_name: tag_name.clone(),
            value: fold_for_match(value),
        },
        SearchNode::Numeric { .. } => node.clone(),
        SearchNode::Bool(op, l, r) => {
            SearchNode::Bool(op.clone(), Box::new(prepare(l)), Box::new(prepare(r)))
        }
    }
}

/// `evaluate` for a tree from `prepare`.
pub fn evaluate_prepared(prepared: &SearchNode, name_lower: &str, facts: &FileFacts) -> bool {
    eval_node(prepared, name_lower, facts, false).unwrap_or(true)
}

const LENGTH_NAMES: &[&str] = &["length"];
const BITRATE_NAMES: &[&str] = &["bitrate"];
const CODEC_NAMES: &[&str] = &["codec"];

/// The prefix of a codec value `resolve_codecs` has replaced by its index.
/// A NUL cannot come from a client's search text, which is folded first.
const CODEC_INDEX_MARK: char = '\u{0}';

/// Does the tree constrain length, bitrate or codec? The search paths look
/// up a file's media fields only then.
pub fn uses_media(node: &SearchNode) -> bool {
    match node {
        SearchNode::Numeric { tag_name, .. } => {
            tag_name.is(0xD3, LENGTH_NAMES) || tag_name.is(0xD4, BITRATE_NAMES)
        }
        SearchNode::Meta { tag_name, .. } => {
            tag_name.is(0xD5, CODEC_NAMES) || tag_name.is(0xD3, LENGTH_NAMES)
        }
        SearchNode::Bool(_, l, r) => uses_media(l) || uses_media(r),
        _ => false,
    }
}

/// Replace every codec value in a prepared tree by its index in the codec
/// table, so a candidate is tested with one byte compare. A codec no file was
/// offered with becomes index 0, which matches nothing, as in Lugdunum.
pub fn resolve_codecs(node: &SearchNode, lookup: &dyn Fn(&str) -> Option<u8>) -> SearchNode {
    match node {
        SearchNode::Meta { tag_name, value } if tag_name.is(0xD5, CODEC_NAMES) => SearchNode::Meta {
            tag_name: tag_name.clone(),
            value: format!("{CODEC_INDEX_MARK}{}", lookup(value).unwrap_or(0)),
        },
        SearchNode::Bool(op, l, r) => SearchNode::Bool(
            op.clone(),
            Box::new(resolve_codecs(l, lookup)),
            Box::new(resolve_codecs(r, lookup)),
        ),
        _ => node.clone(),
    }
}

/// Does the tree constrain FT_COMPLETE_SOURCES? Counting complete sources walks
/// the source list, so the search paths only do it when a filter asks.
pub fn uses_complete_sources(node: &SearchNode) -> bool {
    match node {
        SearchNode::Numeric { tag_name, .. } => tag_name.is(0x30, COMPLETE_SOURCES_NAMES),
        SearchNode::Bool(_, l, r) => uses_complete_sources(l) || uses_complete_sources(r),
        _ => false,
    }
}

const SOURCES_NAMES: &[&str] = &["sources", "availability"];
const COMPLETE_SOURCES_NAMES: &[&str] = &["completesources", "complete_sources"];

/// `Some(verdict)` for a node the server can judge, `None` for one it cannot.
///
/// Length, bitrate and codec are judged from `FileFacts::media`, as Lugdunum
/// does from its record: a file offered without them has zeros, so
/// `length >= 3000` leaves it out and `length < 600` keeps it. Artist, album
/// and title (0xD0-0xD2) are not stored, by Lugdunum either, and are matched
/// as words in the file name, as it does. A constraint the server cannot judge
/// (no media store at hand, an unknown tag) is left out of the expression, as
/// if the client had not sent it: `A AND x` is `A`,
/// `A OR x` is `A`, `A NOT x` is `A`, and a tree of nothing else matches
/// everything. Answering `true` instead works for a lone node but not under
/// NOT, where `A NOT codec=h264` would then drop every file.
///
/// ⚠ An unknown meta tag used to be tested as a file-name substring (issue
///   #31), so a codec filter `h264` kept only files with "h264" in the name
///   and dropped the correct results.
fn eval_node(node: &SearchNode, name_lower: &str, facts: &FileFacts, fold: bool) -> Option<bool> {
    use std::borrow::Cow;
    fn fold_str(s: &str, fold: bool) -> Cow<'_, str> {
        if fold {
            Cow::Owned(crate::state::keyword_index::fold_for_match(s))
        } else {
            Cow::Borrowed(s)
        }
    }
    match node {
        SearchNode::Term(t) => {
            // Wildcard term: "*" or "**" matches every file. eMule sends this
            // for a "list everything" search. Without this check, contains("*")
            // is always false and the wildcard search returns nothing.
            // ⚠ FOLDED, NOT MERELY LOWERCASED — and the caller must hand us a
            //   folded `name_lower` to match. The candidate lookup folds
            //   diacritics, so `château` finds a file named `chateau`; if this
            //   predicate then compares the raw accented term against the raw
            //   name it throws that file away again, and the search returns
            //   nothing while the index did its job perfectly.
            //
            //   This is the second time the same seam has leaked. The comment
            //   below records #10, where the candidate lookup was taught to
            //   split multi-word terms and this predicate was left comparing the
            //   unsplit string. Whatever the index does to a token, this has to
            //   do to the term.
            let tl = fold_str(t, fold);
            // A term is not necessarily one word. Some clients send a whole
            // query as a single node, and testing it as one substring makes the
            // WORD ORDER significant: "Ubuntu Linux Bible" contains the phrase
            // "ubuntu linux" and not "linux ubuntu", so the same two words
            // returned 12 results one way round and 3 the other. Lugdunum
            // returns the same count either way. So every word must appear, in
            // any order — the second half of the #10 fix.
            //
            // ⚠ AND EACH WORD CARRIES ITS OWN MARKERS. `mark ^dvdrip` used to be
            //   tested for the literal substring `^dvdrip`, and `mark dvdr*` as
            //   the phrase `mark dvdr`, because `*` and `^` were only recognised
            //   at the ends of the whole string. See `candidate_groups`.
            //
            // ⚠ AND A PHRASE IN DOUBLE QUOTES IS ONE PART (issue #59): its
            //   words must stand together, in that order. See `term_parts`.
            Some(term_matches(&tl, name_lower))
        }
        SearchNode::Meta { tag_name, value } => {
            // tag_name is usually a 1-char string holding a byte ID (eMule sends
            // the meta-tag ID as a 1-byte name). Match the known search tags:
            //   FT_FILETYPE   (0x03) — value is "Audio"/"Video"/"Pro"/"Doc"/etc.
            //   FT_FILEFORMAT (0x04) — value is a file extension like "avi"
            // Folded for the same reason as the term above: the name we are
            // handed is folded, so an unfolded value would never match one.
            let val_lower = fold_str(value, fold);
            let val_lower: &str = &val_lower;

            if tag_name.is(0x03, &["type"]) {
                // FT_FILETYPE — classify by the file's extension
                Some(file_type_matches(name_lower, val_lower))
            } else if tag_name.is(0x04, &["format"]) {
                // FT_FILEFORMAT — the file's extension must equal `value`
                Some(name_lower.rsplit('.').next().map(|ext| ext == val_lower).unwrap_or(false))
            } else if tag_name.is(0xD5, CODEC_NAMES) {
                // Resolved to a table index by `resolve_codecs`; a value that
                // was not (an unprepared tree) cannot be judged.
                let m = facts.media?;
                let idx: u8 = val_lower.strip_prefix(CODEC_INDEX_MARK)?.parse().ok()?;
                Some(idx != 0 && m.codec() == idx)
            } else if tag_name.is(0xD3, LENGTH_NAMES) {
                // Length as text ("1:30:00"): equal, as Lugdunum compares it.
                let m = facts.media?;
                Some(m.length() == crate::state::media::parse_length_text(val_lower))
            } else if matches!(tag_name.id(), Some(0xD0..=0xD2)) {
                // Artist, album, title: words of the file name, as Lugdunum.
                Some(term_matches(val_lower, name_lower))
            } else {
                // Unknown tags: not judged.
                None
            }
        }
        SearchNode::Numeric {
            tag_name,
            op,
            value,
        } => {
            // eMule sends the meta-tag ID as a 1-byte name. FT_FILESIZE = 0x02.
            // Some clients send the literal string "size". Handle both.
            if tag_name.is(0x02, &["size", "filesize"]) {
                Some(op.matches_u64(facts.size, *value))
            } else if tag_name.is(0x15, SOURCES_NAMES) {
                // FT_SOURCES: eMule's and aMule's minimum-availability filter.
                // The same count the result carries, so what the filter keeps
                // agrees with the column the user sorts by.
                facts.sources.map(|n| op.matches_u64(n as u64, *value))
            } else if tag_name.is(0x30, COMPLETE_SOURCES_NAMES) {
                facts.complete_sources.map(|n| op.matches_u64(n as u64, *value))
            } else if tag_name.is(0xD3, LENGTH_NAMES) {
                facts.media.map(|m| op.matches_u64(m.length() as u64, *value))
            } else if tag_name.is(0xD4, BITRATE_NAMES) {
                facts.media.map(|m| op.matches_u64(m.bitrate() as u64, *value))
            } else {
                None
            }
        }
        SearchNode::Bool(op, l, r) => {
            let lv = eval_node(l, name_lower, facts, fold);
            // Short cuts that do not depend on the right side.
            match (op, lv) {
                (BoolOp::And | BoolOp::Not, Some(false)) => return Some(false),
                (BoolOp::Or, Some(true)) => return Some(true),
                _ => {}
            }
            let rv = eval_node(r, name_lower, facts, fold);
            match (op, lv, rv) {
                (_, None, None) => None,
                (BoolOp::Not, None, Some(r)) => Some(!r),
                (BoolOp::Not, Some(l), None) => Some(l),
                (BoolOp::Not, Some(l), Some(r)) => Some(l && !r),
                (_, Some(x), None) | (_, None, Some(x)) => Some(x),
                (BoolOp::And, Some(l), Some(r)) => Some(l && r),
                (BoolOp::Or, Some(l), Some(r)) => Some(l || r),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc_str(s: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + s.len());
        out.extend_from_slice(&(s.len() as u16).to_le_bytes());
        out.extend_from_slice(s.as_bytes());
        out
    }

    #[test]
    fn a_prepared_tree_evaluates_like_the_original() {
        use crate::state::keyword_index::fold_for_match;
        let t = |s: &str| SearchNode::Term(s.to_string());
        let and = |a, b| SearchNode::Bool(BoolOp::And, Box::new(a), Box::new(b));
        let or = |a, b| SearchNode::Bool(BoolOp::Or, Box::new(a), Box::new(b));
        let not = |a, b| SearchNode::Bool(BoolOp::Not, Box::new(a), Box::new(b));
        let meta = |id: u8, v: &str| SearchNode::Meta { tag_name: SearchTag::Id(id), value: v.to_string() };
        let size = |op, v| SearchNode::Numeric { tag_name: SearchTag::Id(0x02), op, value: v };
        let trees = vec![
            t("Château"),
            t("ubuntu LINUX"),
            t("^DVD"),
            t("dvdr*"),
            t("*"),
            t("ŒUVRE Ärger"),
            and(t("Holiday"), meta(0x03, "Video")),
            or(t("İstanbul"), t("straße")),
            not(t("clip"), t("SAMPLE")),
            and(meta(0x04, "AVI"), size(CmpOp::Gt, 1000)),
            meta(0x99, "Ärger"),
        ];
        let names = [
            "Château Margaux.avi", "chateau.mkv", "Ubuntu Linux Bible.pdf", "dvdrip holiday clip.avi",
            "OEUVRE ärger.mp3", "istanbul.avi", "Strasse.iso", "holiday clip sample.avi", "x.AVI",
            "İstanbul 2019.mkv", "", "plain.txt",
        ];
        for tree in &trees {
            let prepared = prepare(tree);
            for n in names {
                let folded = fold_for_match(n);
                for sz in [10u64, 5000] {
                    assert_eq!(
                        evaluate(tree, &folded, sz),
                        evaluate_prepared(&prepared, &folded, &FileFacts::sized(sz)),
                        "{tree:?} on {n:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_multi_word_term_ignores_word_order() {
        // Issue #10, second half. The candidate lookup was fixed to split terms,
        // but this predicate still tested the unsplit string as one substring —
        // so "Ubuntu Linux Bible" matched "ubuntu linux" and not "linux ubuntu",
        // and the same two words returned 12 results one way and 3 the other.
        let name = "ubuntu linux bible, 10ed, clinton, negus, 2021.pdf";
        for q in ["ubuntu linux", "linux ubuntu", "bible ubuntu", "linux 2021"] {
            assert!(
                evaluate(&SearchNode::Term(q.to_string()), name, 0),
                "{q} must match regardless of order"
            );
        }
        // A word that is absent still fails the whole term.
        assert!(!evaluate(
            &SearchNode::Term("ubuntu fedora".to_string()),
            name,
            0
        ));
    }

    #[test]
    fn single_word_terms_are_untouched() {
        // Each word is matched with `contains`, not as a whole token, so a
        // one-word query behaves exactly as before — including matching inside a
        // longer word. A query that worked must not start returning less.
        assert!(evaluate(
            &SearchNode::Term("linux".to_string()),
            "linuxmint tutorial.pdf",
            0
        ));
        assert!(evaluate(
            &SearchNode::Term("mint".to_string()),
            "linuxmint tutorial.pdf",
            0
        ));
        assert!(!evaluate(
            &SearchNode::Term("fedora".to_string()),
            "linuxmint tutorial.pdf",
            0
        ));
    }

    #[test]
    fn wildcards_still_match_everything() {
        for w in ["*", "**"] {
            assert!(evaluate(
                &SearchNode::Term(w.to_string()),
                "anything.avi",
                0
            ));
        }
    }

    #[test]
    fn parse_simple_term() {
        // [01] [05 00] "linux"
        let mut data = vec![NODE_STRING];
        data.extend(enc_str("linux"));
        let tree = parse(&data).unwrap();
        assert_eq!(tree, SearchNode::Term("linux".into()));
    }

    #[test]
    fn parse_and_two_terms() {
        // [00] [00] [01 "linux"] [01 "debian"]
        let mut data = vec![NODE_BOOL, OP_AND, NODE_STRING];
        data.extend(enc_str("linux"));
        data.push(NODE_STRING);
        data.extend(enc_str("debian"));
        let tree = parse(&data).unwrap();
        match tree {
            SearchNode::Bool(BoolOp::And, l, r) => {
                assert_eq!(*l, SearchNode::Term("linux".into()));
                assert_eq!(*r, SearchNode::Term("debian".into()));
            }
            _ => panic!("expected AND tree"),
        }
    }

    #[test]
    fn parse_size_constraint() {
        // numeric32: value=1000000, op=GT, tag_name="size"
        let mut data = vec![NODE_NUMERIC32];
        data.extend_from_slice(&1_000_000u32.to_le_bytes());
        data.push(CMP_GT);
        data.extend(enc_str("size"));
        let tree = parse(&data).unwrap();
        match tree {
            SearchNode::Numeric { op, value, .. } => {
                assert_eq!(op, CmpOp::Gt);
                assert_eq!(value, 1_000_000);
            }
            _ => panic!("expected numeric"),
        }
    }

    #[test]
    fn rejects_too_deep() {
        // Build 30 nested AND nodes manually
        let mut data = Vec::new();
        for _ in 0..30 {
            data.push(NODE_BOOL);
            data.push(OP_AND);
        }
        data.push(NODE_STRING);
        data.extend(enc_str("a"));
        data.push(NODE_STRING);
        data.extend(enc_str("b"));
        // Will fail at depth 24
        assert!(parse(&data).is_err());
    }

    #[test]
    fn collect_terms_skips_negated() {
        // (linux AND NOT windows)
        let tree = SearchNode::Bool(
            BoolOp::Not,
            Box::new(SearchNode::Term("linux".into())),
            Box::new(SearchNode::Term("windows".into())),
        );
        let terms = collect_terms(&tree);
        assert_eq!(terms, vec!["linux".to_string()]);
    }

    #[test]
    fn evaluates_complex() {
        // (linux AND NOT windows) with size > 1000
        let inner = SearchNode::Bool(
            BoolOp::Not,
            Box::new(SearchNode::Term("linux".into())),
            Box::new(SearchNode::Term("windows".into())),
        );
        let tree = SearchNode::Bool(
            BoolOp::And,
            Box::new(inner),
            Box::new(SearchNode::Numeric {
                tag_name: SearchTag::Name("size".into()),
                op: CmpOp::Gt,
                value: 1000,
            }),
        );
        assert!(evaluate(&tree, "linux mint installer", 5000));
        assert!(!evaluate(&tree, "linux mint", 100)); // size too small
        assert!(!evaluate(&tree, "windows 11 iso", 5000)); // matches windows
    }
}

#[cfg(test)]
mod filetype_tests {
    use super::*;

    #[test]
    fn numeric_file_type_ids_match_the_ed2k_table() {
        use ed2k_file_type as t;
        // Values are fixed by eserver 17.6+ / eMule's EED2KFileType — a client
        // filtering by type compares against these exact numbers.
        assert_eq!(ed2k_file_type_id("song.mp3"), t::AUDIO);
        assert_eq!(ed2k_file_type_id("movie.mkv"), t::VIDEO);
        assert_eq!(ed2k_file_type_id("photo.jpeg"), t::IMAGE);
        assert_eq!(ed2k_file_type_id("setup.exe"), t::PROGRAM);
        assert_eq!(ed2k_file_type_id("book.pdf"), t::DOCUMENT);
        assert_eq!(ed2k_file_type_id("pack.rar"), t::ARCHIVE);
        assert_eq!(ed2k_file_type_id("disc.iso"), t::CDIMAGE);
        assert_eq!(
            ed2k_file_type_id("list.emulecollection"),
            t::EMULECOLLECTION
        );

        // ANY means "no opinion", and the caller must not emit a tag for it —
        // a literal 0 would read as a category matching nothing.
        assert_eq!(ed2k_file_type_id("readme"), t::ANY, "no extension at all");
        assert_eq!(ed2k_file_type_id("data.qqq"), t::ANY, "unknown extension");
        assert_eq!(
            ed2k_file_type_id(".hidden"),
            t::ANY,
            "dotfile, not an extension"
        );

        // Ambiguous extension resolves to the first table that lists it.
        assert_eq!(ed2k_file_type_id("firmware.bin"), t::PROGRAM);
    }

    #[test]
    fn numeric_and_string_classifiers_agree() {
        // The two share one set of extension tables precisely so they cannot
        // drift; this pins that.
        use ed2k_file_type as t;
        for (name, cat, s) in [
            ("a.mp3", t::AUDIO, "audio"),
            ("a.avi", t::VIDEO, "video"),
            ("a.png", t::IMAGE, "image"),
            ("a.exe", t::PROGRAM, "pro"),
            ("a.epub", t::DOCUMENT, "doc"),
            ("a.7z", t::ARCHIVE, "arc"),
        ] {
            assert_eq!(ed2k_file_type_id(name), cat);
            assert!(file_type_matches(name, s), "{name} vs {s}");
        }
    }

    #[test]
    fn file_type_by_extension() {
        // FT_FILETYPE meta tag (id 0x02 as 1-char string) — eMule sends tag
        // name as a single byte. Here we test the classifier directly.
        assert!(file_type_matches("cool.movie.avi", "video"));
        assert!(file_type_matches("song.mp3", "audio"));
        assert!(file_type_matches("ubuntu.iso", "iso"));
        assert!(file_type_matches("setup.exe", "pro"));
        assert!(file_type_matches("book.pdf", "doc"));
        assert!(!file_type_matches("song.mp3", "video"));
        assert!(!file_type_matches("noextension", "video"));
        // Unknown category is permissive
        assert!(file_type_matches("whatever.xyz", "unknowncat"));
    }

    #[test]
    fn pro_filter_includes_programs_archives_and_cd_images_issue_71() {
        use ed2k_file_type as t;
        for name in ["sample.exe", "sample.zip", "sample.7z", "sample.iso"] {
            assert!(file_type_matches(name, "pro"), "{name} should match pro");
        }
        for name in ["sample.txt", "sample.mp3", "sample.avi", "sample.png"] {
            assert!(
                !file_type_matches(name, "pro"),
                "{name} should not match pro"
            );
        }
        // Explicit "arc" and "iso" filters stay narrow.
        assert!(file_type_matches("sample.zip", "arc"));
        assert!(file_type_matches("sample.7z", "arc"));
        assert!(!file_type_matches("sample.exe", "arc"));
        assert!(!file_type_matches("sample.iso", "arc"));

        assert!(file_type_matches("sample.iso", "iso"));
        assert!(!file_type_matches("sample.exe", "iso"));
        assert!(!file_type_matches("sample.zip", "iso"));

        // Numeric result classification stays specific.
        assert_eq!(ed2k_file_type_id("sample.exe"), t::PROGRAM);
        assert_eq!(ed2k_file_type_id("sample.zip"), t::ARCHIVE);
        assert_eq!(ed2k_file_type_id("sample.7z"), t::ARCHIVE);
        assert_eq!(ed2k_file_type_id("sample.iso"), t::CDIMAGE);
    }

    #[test]
    fn extended_common_extensions_match_issue_82() {
        use ed2k_file_type as t;
        for (name, id, cat, wrong) in [
            ("sample.m4b", t::AUDIO, "audio", "video"),
            ("sample.heic", t::IMAGE, "image", "audio"),
            ("sample.html", t::DOCUMENT, "doc", "image"),
            ("sample.cbz", t::ARCHIVE, "arc", "doc"),
            ("sample.mp3", t::AUDIO, "audio", "video"),
            ("sample.dmg", t::CDIMAGE, "iso", "arc"),
        ] {
            assert_eq!(ed2k_file_type_id(name), id, "{name} id");
            assert!(file_type_matches(name, cat), "{name} should match {cat}");
            assert!(!file_type_matches(name, wrong), "{name} should not match {wrong}");
        }
        assert!(file_type_matches("sample.cbz", "pro"), "archive folds to Pro");
        assert!(file_type_matches("sample.dmg", "pro"), "cdimage folds to Pro");
    }

    #[test]
    fn emulecollection_filter_is_selective_issue_83() {
        use ed2k_file_type as t;
        assert_eq!(ed2k_file_type_id("sample.emulecollection"), t::EMULECOLLECTION);
        assert!(file_type_matches("sample.emulecollection", "emulecollection"));
        assert!(!file_type_matches("sample.zip", "emulecollection"));
        assert!(!file_type_matches("sample.mp3", "emulecollection"));
        // Mixed-case via evaluate (folds both name and value).
        let tree = SearchNode::Bool(
            BoolOp::And,
            Box::new(SearchNode::Term("sample".into())),
            Box::new(SearchNode::Meta {
                tag_name: SearchTag::Id(0x03),
                value: "EmuleCollection".into(),
            }),
        );
        let q = prepare(&tree);
        assert!(evaluate_prepared(&q, "sample.emulecollection", &FileFacts::sized(100)));
        assert!(!evaluate_prepared(&q, "sample.zip", &FileFacts::sized(100)));
        assert!(!evaluate_prepared(&q, "sample.mp3", &FileFacts::sized(100)));
        // Unknown type strings remain permissive.
        assert!(file_type_matches("sample.mp3", "unknowncat"));
    }

    #[test]
    fn search_with_filetype_meta() {
        // Tree: AND( Term("ubuntu"), Meta{tag=[0x03], value="Iso"} )
        // File "ubuntu-22.04.iso" should match: name has "ubuntu" + ext "iso"
        let tree = SearchNode::Bool(
            BoolOp::And,
            Box::new(SearchNode::Term("ubuntu".into())),
            Box::new(SearchNode::Meta {
                tag_name: SearchTag::Id(0x03),
                value: "Iso".into(),
            }),
        );
        assert!(
            evaluate(&tree, "ubuntu-22.04.iso", 1_000_000),
            "ubuntu iso should match type=Iso search"
        );
        assert!(
            !evaluate(&tree, "ubuntu-manual.pdf", 1000),
            "ubuntu pdf should NOT match type=Iso search"
        );
    }

    /// eMule's meta-tag name: length 1, then the raw tag ID.
    fn enc_tag_id(id: u8) -> Vec<u8> {
        vec![1, 0, id]
    }

    fn enc_str(s: &str) -> Vec<u8> {
        let mut out = (s.len() as u16).to_le_bytes().to_vec();
        out.extend_from_slice(s.as_bytes());
        out
    }

    #[test]
    fn media_tag_searches_parse_issue_24() {
        // AND( "beatles", bitrate >= 128 ), bitrate tag 0xD4 as eMule sends it.
        let mut data = vec![NODE_BOOL, OP_AND, NODE_STRING];
        data.extend(enc_str("beatles"));
        data.push(NODE_NUMERIC32);
        data.extend_from_slice(&128u32.to_le_bytes());
        data.push(CMP_GE);
        data.extend(enc_tag_id(0xD4));
        let tree = parse(&data).expect("a lone byte >= 0x80 is a tag ID, not text");
        match &tree {
            SearchNode::Bool(BoolOp::And, _, r) => assert_eq!(
                **r,
                SearchNode::Numeric {
                    tag_name: SearchTag::Id(0xD4),
                    op: CmpOp::Ge,
                    value: 128
                }
            ),
            other => panic!("unexpected tree {other:?}"),
        }
        // Bitrate is not tracked per file: the constraint does not drop files.
        assert!(evaluate(&tree, "beatles - help.mp3", 4_000_000));
        assert!(!evaluate(&tree, "stones - angie.mp3", 4_000_000));

        // Artist (0xD0) as a string meta node.
        let mut data = vec![NODE_META];
        data.extend(enc_str("Beatles"));
        data.extend(enc_tag_id(0xD0));
        assert_eq!(
            parse(&data).unwrap(),
            SearchNode::Meta {
                tag_name: SearchTag::Id(0xD0),
                value: "Beatles".into()
            }
        );

        // Every media ID 0xD0-0xD5 parses, as a numeric and as a meta node.
        for id in 0xD0..=0xD5u8 {
            let mut n = vec![NODE_NUMERIC32, 1, 0, 0, 0, CMP_GT];
            n.extend(enc_tag_id(id));
            assert!(parse(&n).is_ok(), "numeric 0x{id:02x}");
            let mut m = vec![NODE_META];
            m.extend(enc_str("x"));
            m.extend(enc_tag_id(id));
            assert!(parse(&m).is_ok(), "meta 0x{id:02x}");
        }
    }

    #[test]
    fn longer_tag_names_stay_names() {
        let mut data = vec![NODE_NUMERIC32];
        data.extend_from_slice(&5u32.to_le_bytes());
        data.push(CMP_GT);
        data.extend(enc_str("size"));
        match parse(&data).unwrap() {
            SearchNode::Numeric { tag_name, .. } => {
                assert_eq!(tag_name, SearchTag::Name("size".into()));
                assert!(tag_name.is(0x02, &["size"]));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn a_bad_byte_in_a_term_no_longer_fails_the_request() {
        let mut data = vec![NODE_STRING, 4, 0];
        data.extend_from_slice(b"ab\xffc");
        match parse(&data).unwrap() {
            SearchNode::Term(t) => assert_eq!(t, "ab\u{FFFD}c"),
            other => panic!("unexpected {other:?}"),
        }
    }

    /// Issue #31.
    #[test]
    fn source_counts_filter_and_media_constraints_are_left_out() {
        let t = |s: &str| SearchNode::Term(s.to_string());
        let and = |a, b| SearchNode::Bool(BoolOp::And, Box::new(a), Box::new(b));
        let or = |a, b| SearchNode::Bool(BoolOp::Or, Box::new(a), Box::new(b));
        let not = |a, b| SearchNode::Bool(BoolOp::Not, Box::new(a), Box::new(b));
        let num = |tag_name, op, value| SearchNode::Numeric { tag_name, op, value };
        let meta = |tag_name, v: &str| SearchNode::Meta { tag_name, value: v.into() };
        let f = |sources, complete| FileFacts {
            size: 700,
            sources: Some(sources),
            complete_sources: Some(complete),
            media: None,
        };
        let name = "euphoria s01e01 1080p.mkv";

        // Minimum availability, by ID and by name.
        for tag in [SearchTag::Id(0x15), SearchTag::Name("availability".into())] {
            let q = and(t("euphoria"), num(tag, CmpOp::Ge, 5));
            assert!(evaluate_facts(&q, name, &f(5, 0)));
            assert!(!evaluate_facts(&q, name, &f(4, 4)));
            // An unknown count is left out, not failed.
            assert!(evaluate(&q, name, 700));
        }
        let q = and(t("euphoria"), num(SearchTag::Id(0x30), CmpOp::Ge, 1));
        assert!(uses_complete_sources(&q));
        assert!(!evaluate_facts(&q, name, &f(9, 0)));
        assert!(evaluate_facts(&q, name, &f(9, 1)));

        // Media constraints: a codec value absent from the name no longer
        // drops the file, under AND, OR or NOT, as an ID or as eMule's name.
        let media = [
            meta(SearchTag::Id(0xD5), "h264"),
            meta(SearchTag::Name("codec".into()), "h264"),
            num(SearchTag::Id(0xD3), CmpOp::Ge, 3000),
        ];
        for m in media {
            assert!(evaluate_facts(&and(t("euphoria"), m.clone()), name, &f(1, 1)));
            assert!(evaluate_facts(&not(t("euphoria"), m.clone()), name, &f(1, 1)));
            assert!(!evaluate_facts(&or(t("succession"), m.clone()), name, &f(1, 1)));
            assert!(!evaluate_facts(&and(t("succession"), m.clone()), name, &f(1, 1)));
            assert!(evaluate_facts(&m, name, &f(1, 1)));
            // NOT of a known node still applies when the left side is unknown.
            assert!(!evaluate_facts(&not(m.clone(), t("euphoria")), name, &f(1, 1)));
        }
        // Type and format still filter, by ID and by name.
        let avi = and(t("euphoria"), meta(SearchTag::Id(0x04), "avi"));
        assert!(!evaluate(&avi, name, 700));
        let mkv = and(t("euphoria"), meta(SearchTag::Name("format".into()), "mkv"));
        assert!(evaluate(&mkv, name, 700));
    }

    #[test]
    fn search_filesize_byte_id() {
        // Numeric with tag_name = 1-char string holding byte 0x02 (FT_FILESIZE)
        let tree = SearchNode::Numeric {
            tag_name: SearchTag::Id(0x02),
            op: CmpOp::Ge,
            value: 1000,
        };
        assert!(evaluate(&tree, "anyfile.bin", 5000));
        assert!(!evaluate(&tree, "anyfile.bin", 500));
    }
    #[test]
    fn the_post_filter_folds_the_same_way_the_index_does() {
        // The seam that leaked twice. The candidate lookup folds diacritics, so
        // `château` finds a file named `chateau`; if this predicate compares the
        // raw accented term against the raw name it discards the file again and
        // the search returns nothing while the index did its job perfectly.
        //
        // The caller hands us a FOLDED name, so these tests do too.
        let folded_name =
            crate::state::keyword_index::fold_for_match("Le Chateau dans le Ciel 1986");
        for q in ["chateau", "château", "CHÂTEAU", "chateau\u{301}"] {
            assert!(
                evaluate(&SearchNode::Term(q.to_string()), &folded_name, 0),
                "{q} should match a folded name"
            );
        }
        assert!(!evaluate(
            &SearchNode::Term("castle".to_string()),
            &folded_name,
            0
        ));
    }

    #[test]
    fn wildcard_and_anchor_markers_are_parsed_off_the_term() {
        assert_eq!(parse_markers("1080*"), ("1080", false, true));
        assert_eq!(parse_markers("*1080"), ("1080", false, true));
        assert_eq!(parse_markers("*1080*"), ("1080", false, true));
        assert_eq!(parse_markers("^dvd"), ("dvd", true, false));
        assert_eq!(parse_markers("^dvd*"), ("dvd", true, true));
        assert_eq!(parse_markers("plain"), ("plain", false, false));
        // Nothing but markers constrains nothing.
        assert_eq!(parse_markers("*").0, "");
        assert_eq!(parse_markers("**").0, "");
    }

    #[test]
    fn a_starred_term_matches_a_longer_token() {
        // The compatibility gap: `1080*` tokenised to `1080`, was demanded as
        // an exact keyword, and matched nothing because the file's token is
        // `1080p`. The reference server drops a starred term from the lookup
        // and applies it as a filter, which is what this asserts.
        let name =
            crate::state::keyword_index::fold_for_match("Some.Title.S01E08.1080p.WEB-DL.mkv");
        assert!(evaluate(&SearchNode::Term("1080*".into()), &name, 0));
        assert!(evaluate(&SearchNode::Term("s01*".into()), &name, 0));
        // A star does not turn the term into "match anything".
        assert!(!evaluate(&SearchNode::Term("2160*".into()), &name, 0));
    }

    #[test]
    fn an_anchor_matches_the_start_of_a_word_not_the_middle() {
        // `^` anchors to a word, not to the whole string — otherwise `^dvd`
        // could only ever match a file whose NAME begins with it, which is not
        // what a user means by it.
        let name = crate::state::keyword_index::fold_for_match("Some.Title.dvdrip.avi");
        assert!(evaluate(&SearchNode::Term("^dvd".into()), &name, 0));
        assert!(evaluate(&SearchNode::Term("^some".into()), &name, 0));
        // An infix must not match an anchored term, which is the one thing the
        // reporter's measurements were unambiguous about.
        assert!(!evaluate(&SearchNode::Term("^rip".into()), &name, 0));
        assert!(!evaluate(&SearchNode::Term("^itle".into()), &name, 0));
    }

    // ─── drop_unknown_words ───────────────────────────────────────────────

    fn known(tok: &str) -> bool {
        // A stand-in index: these tokens exist, everything else does not.
        matches!(tok, "alpha" | "bravo" | "show" | "s01e05" | "1x05" | "mkv")
    }

    fn term(s: &str) -> SearchNode {
        SearchNode::Term(s.to_string())
    }
    fn and(l: SearchNode, r: SearchNode) -> SearchNode {
        SearchNode::Bool(BoolOp::And, Box::new(l), Box::new(r))
    }
    fn or(l: SearchNode, r: SearchNode) -> SearchNode {
        SearchNode::Bool(BoolOp::Or, Box::new(l), Box::new(r))
    }
    fn not(l: SearchNode, r: SearchNode) -> SearchNode {
        SearchNode::Bool(BoolOp::Not, Box::new(l), Box::new(r))
    }

    #[test]
    fn an_unknown_word_in_a_one_string_query_is_dropped() {
        // The shape aMule actually sends for a conjunction: one string.
        let (t, dropped) = drop_unknown_words(&term("alpha zzznope"), &known);
        assert_eq!(t, term("alpha"));
        assert_eq!(dropped, vec!["zzznope"]);
    }

    #[test]
    fn an_unknown_word_as_its_own_and_operand_is_dropped() {
        let (t, dropped) = drop_unknown_words(&and(term("alpha"), term("zzznope")), &known);
        assert_eq!(t, term("alpha"));
        assert_eq!(dropped, vec!["zzznope"]);
    }

    #[test]
    fn a_query_of_only_unknown_words_is_left_as_sent() {
        // The guard that matters most: dropping everything would leave a query
        // that matches everything — a full index scan, on demand, from anyone.
        for q in [
            term("zzznope"),
            term("zzznope qqqnope"),
            and(term("zzznope"), term("qqqnope")),
        ] {
            let (t, dropped) = drop_unknown_words(&q, &known);
            assert_eq!(t, q);
            assert!(dropped.is_empty());
        }
    }

    #[test]
    fn an_or_is_never_rewritten() {
        // An unknown alternative already costs nothing in a union. Treating it
        // as satisfied would make the OR match everything.
        let q = or(term("alpha"), term("zzznope"));
        let (t, dropped) = drop_unknown_words(&q, &known);
        assert_eq!(t, q);
        assert!(dropped.is_empty());
    }

    #[test]
    fn the_negated_side_is_never_rewritten() {
        let q = not(term("alpha"), term("zzznope"));
        let (t, dropped) = drop_unknown_words(&q, &known);
        assert_eq!(t, q);
        assert!(dropped.is_empty());

        // And a NOT whose positive side is entirely unknown keeps it, or the
        // query would become "everything except bravo".
        let q = not(term("zzznope"), term("bravo"));
        let (t, dropped) = drop_unknown_words(&q, &known);
        assert_eq!(t, q);
        assert!(dropped.is_empty());
    }

    #[test]
    fn a_marked_word_is_not_an_index_lookup_and_is_kept() {
        let (t, dropped) = drop_unknown_words(&term("alpha zzz*"), &known);
        assert_eq!(t, term("alpha zzz*"));
        assert!(dropped.is_empty());
        let (t, _) = drop_unknown_words(&term("alpha ^zzz"), &known);
        assert_eq!(t, term("alpha ^zzz"));
    }

    #[test]
    fn a_television_search_keeps_its_episode_alternatives() {
        // What aMuTorrent sends, with a typo in the title. The typo goes; the
        // OR group of episode spellings is untouched, unknown members included.
        let episodes = or(or(term("S01E05"), term("1x05")), term("01x05"));
        let q = and(term("show typpo"), episodes.clone());
        let (t, dropped) = drop_unknown_words(&q, &known);
        assert_eq!(t, and(term("show"), episodes));
        assert_eq!(dropped, vec!["typpo"]);
    }

    #[test]
    fn nothing_unknown_means_nothing_changes() {
        let q = and(term("alpha bravo"), or(term("s01e05"), term("1x05")));
        let (t, dropped) = drop_unknown_words(&q, &known);
        assert_eq!(t, q);
        assert!(dropped.is_empty());
    }

    #[test]
    fn the_rewritten_tree_is_what_evaluate_needs() {
        // Why the rewrite exists at all. On the ORIGINAL tree `evaluate` rejects
        // the file, because it demands every word of the term — so dropping the
        // word from the candidate lookup alone would change nothing visible.
        let name = "alpha one.mkv";
        let original = term("alpha zzznope");
        assert!(!evaluate(&original, name, 0));
        let (rewritten, _) = drop_unknown_words(&original, &known);
        assert!(evaluate(&rewritten, name, 0));
    }
}

#[cfg(test)]
mod drop_unknown_classification {
    use super::*;

    fn known(tok: &str) -> bool {
        matches!(tok, "lord" | "of" | "rings" | "rocky" | "alpha")
    }

    #[test]
    fn a_stop_word_is_not_dropped_because_it_was_never_looked_up() {
        // The bug the live counter exposed: "the" is skipped by the tokenizer,
        // so it never emptied a search, and must not be counted as rescued.
        let q = SearchNode::Term("lord of the rings".into());
        let (t, dropped) = drop_unknown_words(&q, &known);
        assert_eq!(t, q);
        assert!(
            dropped.is_empty(),
            "stop-word counted as dropped: {dropped:?}"
        );
    }

    #[test]
    fn a_one_character_word_inside_a_longer_term_is_not_dropped() {
        let q = SearchNode::Term("rocky 2".into());
        let (t, dropped) = drop_unknown_words(&q, &known);
        assert_eq!(t, q);
        assert!(dropped.is_empty());
    }

    #[test]
    fn a_term_with_no_indexable_word_is_dropped_as_a_unit() {
        // eMule's tree form: AND(rocky, 2). "2" alone is looked up whole through
        // the tokenizer's fallback, is unknown, and used to empty the search.
        let q = SearchNode::Bool(
            BoolOp::And,
            Box::new(SearchNode::Term("rocky".into())),
            Box::new(SearchNode::Term("2".into())),
        );
        let (t, dropped) = drop_unknown_words(&q, &known);
        assert_eq!(t, SearchNode::Term("rocky".into()));
        assert_eq!(dropped, vec!["2"]);
    }

    #[test]
    fn a_short_starred_term_is_kept() {
        let q = SearchNode::Bool(
            BoolOp::And,
            Box::new(SearchNode::Term("alpha".into())),
            Box::new(SearchNode::Term("a*".into())),
        );
        let (t, dropped) = drop_unknown_words(&q, &known);
        assert_eq!(t, q);
        assert!(dropped.is_empty());
    }

    #[test]
    fn a_real_unknown_word_is_still_dropped() {
        let (t, dropped) =
            drop_unknown_words(&SearchNode::Term("lord of the zzqtypo".into()), &known);
        assert_eq!(t, SearchNode::Term("lord of the".into()));
        assert_eq!(dropped, vec!["zzqtypo"]);
    }
}

#[cfg(test)]
mod markers_are_per_word {
    //! aMule sends `mark dvdr*` as ONE string. Markers used to be read at the
    //! ends of the whole string, so every multi-word query with a wildcard or
    //! an anchor returned nothing. Found by switching the test probe to the
    //! shape clients actually send.
    use super::*;

    fn t(s: &str) -> SearchNode {
        SearchNode::Term(s.into())
    }

    #[test]
    fn a_starred_word_leaves_the_lookup_but_the_other_words_stay() {
        assert_eq!(
            candidate_groups(&t("mark dvdr*")),
            vec![vec!["mark".to_string()]]
        );
        assert_eq!(
            candidate_groups(&t("mark bundle xvidqual*")),
            vec![vec!["mark".to_string()], vec!["bundle".to_string()]]
        );
    }

    #[test]
    fn an_anchored_word_is_not_forced_as_an_exact_lookup() {
        // Issue #75: `^bra` matches `bravo` via word-prefix, while `"bra"` is
        // not a posting in the keyword index. Leaving it out of candidate
        // constraints keeps `evaluate` enforcing the anchor without losing
        // prefix matches.
        assert_eq!(
            candidate_groups(&t("mark ^dvdrip")),
            vec![vec!["mark".to_string()]]
        );
        assert!(candidate_groups(&t("^bra")).is_empty());
        assert!(candidate_groups(&t("bra*")).is_empty());
    }

    #[test]
    fn or_with_unconstrained_branch_does_not_drop_matches_issue_75() {
        let and = |a, b| SearchNode::Bool(BoolOp::And, Box::new(a), Box::new(b));
        let or = |a, b| SearchNode::Bool(BoolOp::Or, Box::new(a), Box::new(b));
        let size_gt = |v| SearchNode::Numeric {
            tag_name: SearchTag::Id(0x02),
            op: CmpOp::Gt,
            value: v,
        };

        // Exact OR still produces one OR group.
        assert_eq!(
            candidate_groups(&and(t("alpha"), or(t("delta"), t("bravo")))),
            vec![
                vec!["alpha".to_string()],
                vec!["delta".to_string(), "bravo".to_string()]
            ]
        );
        // Starred, anchored, or metadata-only OR branch leaves the OR
        // unconstrained so `alpha` seeds the candidates (both branch orders).
        for q in [
            and(t("alpha"), or(t("delta"), t("bra*"))),
            and(t("alpha"), or(t("bra*"), t("delta"))),
            and(t("alpha"), or(t("delta"), t("^bra"))),
            and(t("alpha"), or(t("^bra"), t("delta"))),
            and(t("alpha"), or(t("delta"), size_gt(100))),
            and(t("alpha"), or(size_gt(100), t("delta"))),
        ] {
            assert_eq!(candidate_groups(&q), vec![vec!["alpha".to_string()]]);
            assert!(evaluate(&q, "alpha bravo.txt", 12_345));
            assert!(evaluate(&q, "alpha delta.txt", 12_345));
        }
        // Mixed branch (exact term + wildcard) OR exact term stays constrained.
        let mixed = and(t("alpha"), or(and(t("bravo"), t("bra*")), t("delta")));
        assert_eq!(
            candidate_groups(&mixed),
            vec![
                vec!["alpha".to_string()],
                vec!["bravo".to_string(), "delta".to_string()]
            ]
        );
        assert!(evaluate(&mixed, "alpha bravo.txt", 12_345));
        assert!(evaluate(&mixed, "alpha delta.txt", 12_345));
        // Standalone OR with an unconstrained branch returns empty groups
        // (preserving the bounded work policy for unindexed searches).
        assert!(candidate_groups(&or(t("delta"), t("bra*"))).is_empty());
        assert!(candidate_groups(&or(t("delta"), t("^bra"))).is_empty());
    }

    #[test]
    fn stop_words_and_single_chars_do_not_constrain_candidates_issue_88() {
        let and = |a, b| SearchNode::Bool(BoolOp::And, Box::new(a), Box::new(b));
        let or = |a, b| SearchNode::Bool(BoolOp::Or, Box::new(a), Box::new(b));
        assert_eq!(candidate_groups(&t("sample 2")), vec![vec!["sample".to_string()]]);
        assert_eq!(
            candidate_groups(&t("map of the valley")),
            vec![
                vec!["map".to_string()],
                vec!["of".to_string()],
                vec!["valley".to_string()],
            ]
        );
        assert_eq!(candidate_groups(&t("vitamin c")), vec![vec!["vitamin".to_string()]]);
        assert_eq!(candidate_groups(&t(r#"sample "2""#)), vec![vec!["sample".to_string()]]);
        assert_eq!(
            candidate_groups(&and(t("sample"), or(t("delta"), t("2")))),
            vec![vec!["sample".to_string()]]
        );
        assert!(candidate_groups(&t("2")).is_empty());
        assert!(candidate_groups(&t("the")).is_empty());
    }

    #[test]
    fn a_term_of_only_starred_words_contributes_no_group() {
        assert!(candidate_groups(&t("dvdr* xvid*")).is_empty());
    }

    #[test]
    fn evaluate_applies_the_star_to_its_own_word() {
        let name = "mark dvdrip xvidquality bundle";
        assert!(evaluate(&t("mark dvdr*"), name, 0));
        assert!(evaluate(&t("mark bundle xvidqual*"), name, 0));
        assert!(
            !evaluate(&t("mark zzzq*"), name, 0),
            "a star is not match-anything"
        );
    }

    #[test]
    fn evaluate_applies_the_anchor_to_its_own_word() {
        let name = "mark dvdrip xvidquality bundle";
        assert!(evaluate(&t("mark ^dvdrip"), name, 0));
        assert!(
            !evaluate(&t("mark ^vidrip"), name, 0),
            "an anchor rejects an infix"
        );
    }

    #[test]
    fn single_words_behave_exactly_as_before() {
        let name = "mark dvdrip xvidquality bundle";
        assert!(evaluate(&t("dvdr*"), name, 0));
        assert!(evaluate(&t("^dvdrip"), name, 0));
        assert!(!evaluate(&t("^vidrip"), name, 0));
        assert!(evaluate(&t("*"), name, 0));
        assert!(
            evaluate(&t("linux"), "linuxmint 22.iso", 0),
            "plain words still use contains"
        );
    }

    #[test]
    fn ed2k_file_references_are_read_as_lugdunum_reads_them() {
        let h = "193C85BB48D1F49B859BA1D744BD4D46";
        let want: [u8; 16] = [
            0x19, 0x3C, 0x85, 0xBB, 0x48, 0xD1, 0xF4, 0x9B, 0x85, 0x9B, 0xA1, 0xD7, 0x44, 0xBD,
            0x4D, 0x46,
        ];
        assert_eq!(ed2k_file_ref(&format!("ed2k::{h}")), Some((want, 0)));
        assert_eq!(ed2k_file_ref(&format!("ED2K::{}", h.to_lowercase())), Some((want, 0)));
        assert_eq!(ed2k_file_ref(&format!("ed2k:12345:{h}")), Some((want, 12345)));
        assert_eq!(
            ed2k_file_ref(&format!("ed2k://|file|Some name.avi|734003200|{h}|/")),
            Some((want, 734003200))
        );
        assert_eq!(ed2k_file_ref(&format!("magnet:?xt=urn:ed2k:{h}&dn=x")), Some((want, 0)));
        assert_eq!(ed2k_file_ref(&format!("magnet:?xt=urn:ed2khash:{h}")), Some((want, 0)));
        assert_eq!(ed2k_file_ref("ed2k::nothex"), None);
        assert_eq!(ed2k_file_ref(&format!("ed2k::{}", &h[..30])), None);
        assert_eq!(ed2k_file_ref("ed2k donkey"), None);
        assert_eq!(ed2k_file_ref(h), None, "a bare hash is a word, as in Lugdunum");
    }

    #[test]
    fn the_hash_search_service_payload_parses_to_a_file_reference() {
        // OP_GLOB_SEARCHREQ3 body from ed.shortypower.org, after its tag set.
        let mut p = vec![0x01, 0x26, 0x00];
        p.extend_from_slice(b"ed2k::193C85BB48D1F49B859BA1D744BD4D46");
        let tree = parse(&p).unwrap();
        assert!(ed2k_file_search(&tree).is_some());
    }

    fn term(s: &str) -> SearchNode {
        SearchNode::Term(s.to_string())
    }
    fn and(l: SearchNode, r: SearchNode) -> SearchNode {
        SearchNode::Bool(BoolOp::And, Box::new(l), Box::new(r))
    }

    #[test]
    fn a_hash_first_is_a_hash_search_and_the_rest_is_ignored() {
        // Issue #61: "ed2k::HASH" AND type=Video AND size > 1 MB.
        let h = "193C85BB48D1F49B859BA1D744BD4D46";
        let hash = term(&format!("ed2k::{h}"));
        let video = SearchNode::Meta { tag_name: SearchTag::Id(0x03), value: "Video".into() };
        let big = SearchNode::Numeric { tag_name: SearchTag::Id(0x02), op: CmpOp::Gt, value: 1 << 20 };
        let want = ed2k_file_ref(&format!("ed2k::{h}")).unwrap();
        assert_eq!(ed2k_file_search(&and(and(hash.clone(), video.clone()), big.clone())), Some(want));
        assert_eq!(ed2k_file_search(&and(hash.clone(), and(video.clone(), big))), Some(want));
        // Other words after the hash are ignored as well.
        assert_eq!(ed2k_file_search(&and(hash.clone(), term("alpha"))), Some(want));
        assert_eq!(ed2k_file_search(&hash), Some(want));
        // Not first: an ordinary search.
        assert!(ed2k_file_search(&and(term("alpha"), hash.clone())).is_none());
        assert!(ed2k_file_search(&and(video.clone(), hash.clone())).is_none());
        // Under an OR or a NOT: an ordinary search.
        assert!(ed2k_file_search(&SearchNode::Bool(BoolOp::Or, Box::new(hash.clone()), Box::new(video.clone()))).is_none());
        assert!(ed2k_file_search(&SearchNode::Bool(BoolOp::Not, Box::new(hash), Box::new(video.clone()))).is_none());
        assert!(ed2k_file_search(&video).is_none());
        // The size of a link still applies: it is part of the reference.
        assert_eq!(ed2k_file_search(&term(&format!("ed2k:1234:{h}"))).map(|r| r.1), Some(1234));
    }

    #[test]
    fn dropping_every_word_keeps_the_query_even_with_filters() {
        // Issue #58: every word unknown, a type filter beside them. Dropping
        // the words left the filter alone, a whole-index scan.
        let known = |t: &str| t == "alpha";
        let video = SearchNode::Meta { tag_name: SearchTag::Id(0x03), value: "Video".into() };
        let q = and(term("zzznope qqqnope"), video.clone());
        let (t, dropped) = drop_unknown_words(&q, &known);
        assert_eq!(t, q);
        assert!(dropped.is_empty());
        // A hash with a filter is a word too: nothing is dropped.
        let hq = and(term("ed2k::193C85BB48D1F49B859BA1D744BD4D46"), video.clone());
        assert_eq!(drop_unknown_words(&hq, &known).0, hq);
        // One known word left: the unknown one goes, the filter stays.
        let q = and(term("alpha zzznope"), video.clone());
        let (t, dropped) = drop_unknown_words(&q, &known);
        assert_eq!(t, and(term("alpha"), video.clone()));
        assert_eq!(dropped, vec!["zzznope".to_string()]);
        // Only the excluded side of a NOT left: no word to search for.
        let q = and(
            term("zzznope"),
            SearchNode::Bool(BoolOp::Not, Box::new(video.clone()), Box::new(term("alpha"))),
        );
        assert_eq!(drop_unknown_words(&q, &known).0, q);
    }
}

#[cfg(test)]
mod budget_tests {
    use super::*;

    fn term(out: &mut Vec<u8>, t: &[u8]) {
        out.push(NODE_STRING);
        out.extend_from_slice(&(t.len() as u16).to_le_bytes());
        out.extend_from_slice(t);
    }

    /// A balanced AND tree of `leaves` copies of `t` (a power of two).
    fn balanced(out: &mut Vec<u8>, leaves: u32, t: &[u8]) {
        if leaves == 1 {
            term(out, t);
        } else {
            out.extend_from_slice(&[NODE_BOOL, OP_AND]);
            balanced(out, leaves / 2, t);
            balanced(out, leaves / 2, t);
        }
    }

    #[test]
    fn ordinary_query_parses() {
        // "alpha beta" AND type=Video AND size > 1 MB.
        let mut p = vec![NODE_BOOL, OP_AND, NODE_BOOL, OP_AND];
        term(&mut p, b"alpha");
        term(&mut p, b"beta");
        p.extend_from_slice(&[NODE_BOOL, OP_AND, NODE_META]);
        p.extend_from_slice(&5u16.to_le_bytes());
        p.extend_from_slice(b"Video");
        p.extend_from_slice(&[1, 0, 0x03]);
        p.extend_from_slice(&[NODE_NUMERIC32]);
        p.extend_from_slice(&(1u32 << 20).to_le_bytes());
        p.extend_from_slice(&[CMP_GT, 1, 0, 0x02]);
        assert!(parse(&p).is_ok());
    }

    #[test]
    fn shallow_wide_tree_is_refused() {
        // Issue #54's example: 4,096 leaves, depth 12, 8,191 nodes.
        let mut p = Vec::new();
        balanced(&mut p, 4096, b"alpha");
        assert_eq!(p.len(), 40_958);
        let e = parse(&p).unwrap_err();
        assert!(is_over_budget(&e), "{e}");
    }

    #[test]
    fn node_budget_boundary() {
        // A binary tree's node count is odd, so the boundary is 255 / 257.
        // AND(T64, T64) = 1 + 127 + 127 = 255 nodes: accepted.
        let mut ok = vec![NODE_BOOL, OP_AND];
        balanced(&mut ok, 64, b"a");
        balanced(&mut ok, 64, b"a");
        assert!(parse(&ok).is_ok());
        // AND(that, a) = 257 nodes: refused.
        let mut over = vec![NODE_BOOL, OP_AND];
        over.extend_from_slice(&ok);
        term(&mut over, b"a");
        assert!(is_over_budget(&parse(&over).unwrap_err()));
    }

    #[test]
    fn string_byte_budget_boundary() {
        let at = vec![b'x'; MAX_STRING_BYTES];
        let mut p = Vec::new();
        term(&mut p, &at);
        assert!(parse(&p).is_ok());
        let over = vec![b'x'; MAX_STRING_BYTES + 1];
        let mut p = Vec::new();
        term(&mut p, &over);
        assert!(is_over_budget(&parse(&p).unwrap_err()));
        // Shared across the tree, tag names included.
        let half = vec![b'x'; MAX_STRING_BYTES / 2];
        let mut p = vec![NODE_BOOL, OP_AND];
        term(&mut p, &half);
        p.push(NODE_META);
        p.extend_from_slice(&(half.len() as u16).to_le_bytes());
        p.extend_from_slice(&half);
        p.extend_from_slice(&1u16.to_le_bytes());
        p.push(0x03);
        assert!(is_over_budget(&parse(&p).unwrap_err()));
    }

    #[test]
    fn malformed_is_not_over_budget() {
        let e = parse(&[NODE_BOOL, 0x09]).unwrap_err();
        assert!(!is_over_budget(&e));
    }
}

#[cfg(test)]
mod phrase_tests {
    use super::*;

    fn m(term: &str, name: &str) -> bool {
        term_matches(&crate::state::keyword_index::fold_for_match(term), &crate::state::keyword_index::fold_for_match(name))
    }

    #[test]
    fn quoted_words_are_one_part() {
        assert_eq!(
            term_parts(r#"alpha "word1 word2" beta"#),
            vec![
                TermPart::Word("alpha"),
                TermPart::Phrase("word1 word2"),
                TermPart::Word("beta")
            ]
        );
        // A quote without a partner is dropped; the rest are words.
        assert_eq!(term_parts(r#"alpha "beta"#), vec![TermPart::Word("alpha"), TermPart::Word("beta")]);
        assert_eq!(term_parts(r#""""#), vec![]);
    }

    #[test]
    fn a_quoted_phrase_matches_its_words_together_in_order() {
        // Issue #59: this returned nothing.
        assert!(m(r#""word1 word2 wordN""#, "Word1 Word2 WordN.avi"));
        assert!(m(r#""word1 word2""#, "Word1.Word2.2019.mkv"));
        assert!(m(r#""word1 word2""#, "word1_-_word2.mp3"));
        assert!(m(r#"extra "word1 word2""#, "Extra - Word1 Word2.avi"));
        // Not together, not in order, or a word missing: no.
        assert!(!m(r#""word1 word2""#, "Word2 Word1.avi"));
        assert!(!m(r#""word1 word2""#, "Word1 other Word2.avi"));
        assert!(!m(r#"extra "word1 word2""#, "Word1 Word2.avi"));
        // The ends may be part of longer words, as a single word may.
        assert!(m(r#""linux mint""#, "OpenLinux Mintcinnamon.iso"));
        assert!(!m(r#""linux mint""#, "Linux Xmint.iso"));
        // One quoted word is a word.
        assert!(m(r#""linux""#, "linuxmint.iso"));
        // Unquoted words keep any order, as before.
        assert!(m("word2 word1", "Word1 Word2.avi"));
    }

    #[test]
    fn an_unknown_word_takes_its_whole_phrase_with_it() {
        let known = |t: &str| t == "alpha" || t == "word1" || t == "word2";
        let q = SearchNode::Term(r#"alpha "word1 zzznope""#.into());
        let (t, dropped) = drop_unknown_words(&q, &known);
        assert_eq!(t, SearchNode::Term("alpha".into()));
        assert_eq!(dropped, vec![r#""word1 zzznope""#.to_string()]);
        // A phrase of known words stays as it was sent, quotes and all.
        let q = SearchNode::Term(r#"zzznope "word1 word2""#.into());
        let (t, _) = drop_unknown_words(&q, &known);
        assert_eq!(t, SearchNode::Term(r#""word1 word2""#.into()));
    }

    #[test]
    fn the_phrase_words_are_candidates() {
        assert_eq!(
            candidate_groups(&SearchNode::Term(r#"alpha "word1 word2""#.into())),
            vec![vec!["alpha".to_string()], vec!["word1".to_string()], vec!["word2".to_string()]]
        );
    }
}
