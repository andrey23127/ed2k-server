use anyhow::{Context, Result};
use clap::Parser;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use ed2k_server::config::Config;
use ed2k_server::filter::ContentFilter;
use ed2k_server::server::connection::handle_admitted_connection;
use ed2k_server::server::gossip::parse_seed;
use ed2k_server::server::keepalive::spawn_keepalive;
use ed2k_server::server::obfuscated_conn::make_stream;
use ed2k_server::server::udp::UdpServer;
use ed2k_server::state::ServerState;

// Stage 4 (memory): use jemalloc instead of the system (glibc) allocator.
// The index workload is still many small allocations — one Vec<FileId> per
// keyword posting and one hash_to_id entry per file (the per-file Vec<Source>
// was inlined into FileRecord via SmallVec in Stage 2). glibc malloc fragments
// badly on this pattern and is slow to return freed pages to the OS, so RSS
// sits above the live data; jemalloc's per-thread arenas cut that fragmentation
// and reclaim memory more aggressively, typically without costing CPU (its
// multithreaded alloc path is faster, not slower). Guarded off MSVC/Windows,
// which jemalloc does not support — there it falls back to the system allocator.
#[cfg(not(target_env = "msvc"))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Parser, Debug)]
#[command(name = "ed2k-server", about = "Modern eDonkey index server (MVP)")]
struct Args {
    /// Path to config file
    #[arg(short, long, default_value = "config/config.toml")]
    config: PathBuf,
    /// Ask for a password, print the admin.password_hash line for it, and exit.
    /// Reads one line from stdin when it is not a terminal.
    #[arg(long)]
    hash_password: bool,
    /// Make a CA for the admin panel's HTTPS certificates in DIR
    /// (admin-ca-cert.pem, admin-ca-key.pem), print its fingerprint, and exit.
    #[arg(long, value_name = "DIR")]
    make_admin_ca: Option<PathBuf>,
    /// With --make-admin-ca: the server addresses, networks (CIDR) and DNS
    /// names the CA may sign for, comma-separated. Loopback is always included.
    #[arg(long, value_name = "LIST", value_delimiter = ',')]
    admin_ca_names: Vec<String>,
    /// Judge every name in the name history again with the term lists of
    /// the config (hash lists set aside), print what changed, and exit.
    /// Takes the database from [name_db] path, or --namedb-file. Safe on
    /// the live file while the server runs.
    #[arg(long)]
    namedb_recheck: bool,
    /// With --namedb-recheck: this database instead of [name_db] path (a copy).
    #[arg(long, value_name = "DB")]
    namedb_file: Option<PathBuf>,
}

/// Read a line from the terminal without echoing it.
fn read_secret(prompt: &str) -> Result<String> {
    use std::io::{BufRead, IsTerminal, Write};
    let stdin = std::io::stdin();
    let tty = stdin.is_terminal();
    let mut saved: Option<libc::termios> = None;
    if tty {
        eprint!("{prompt}");
        std::io::stderr().flush().ok();
        // SAFETY: plain termios calls on fd 0, restored below.
        unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(0, &mut t) == 0 {
                saved = Some(t);
                t.c_lflag &= !libc::ECHO;
                libc::tcsetattr(0, libc::TCSANOW, &t);
            }
        }
    }
    let mut line = String::new();
    let r = stdin.lock().read_line(&mut line);
    if let Some(t) = saved {
        // SAFETY: restoring the attributes read above.
        unsafe {
            libc::tcsetattr(0, libc::TCSANOW, &t);
        }
        eprintln!();
    }
    r.context("reading the password")?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

/// `--namedb-recheck`: the term layers of `config`, every list loaded or
/// the run refused. A recheck with a dictionary missing would mark every
/// name it holds clean.
fn namedb_recheck_command(config: &std::path::Path, db: Option<&std::path::Path>) -> Result<()> {
    use ed2k_server::filter::ContentFilter;
    let cfg = Config::load_from_file(config).with_context(|| format!("loading {}", config.display()))?;
    let db = match db {
        Some(db) => db.to_path_buf(),
        None => {
            let p = cfg.name_db.path.trim();
            if p.is_empty() {
                anyhow::bail!("no [name_db] path in {}; give the database with --namedb-file", config.display());
            }
            PathBuf::from(p)
        }
    };
    if !db.exists() {
        anyhow::bail!("{} does not exist", db.display());
    }
    let cf = &cfg.content_filter;
    let mut filter = ContentFilter::new();
    let mut lists = Vec::new();
    for (what, path) in [("extra_terms_file", &cf.extra_terms_file), ("jargon_terms_file", &cf.jargon_terms_file)] {
        let Some(path) = path.as_deref().map(str::trim).filter(|p| !p.is_empty()) else { continue };
        let terms = ContentFilter::load_terms_file(std::path::Path::new(path))
            .with_context(|| format!("{what} {path}: needed for the recheck"))?;
        lists.push(format!("{what}: {} terms", terms.len()));
        filter = if what == "extra_terms_file" {
            filter.with_extra_terms(terms)
        } else {
            filter.with_jargon_terms(terms)
        };
    }
    if let Some(path) = cf.layer2_terms_file.as_deref().map(str::trim).filter(|p| !p.is_empty()) {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("layer2_terms_file {path}: needed for the recheck"))?;
        let terms = ed2k_server::filter::layer2_terms::Layer2Terms::parse(&text)
            .map_err(|e| anyhow::anyhow!("layer2_terms_file {path}: {e}"))?;
        lists.push(format!("layer2_terms_file: {} entries", terms.len()));
        filter = filter.with_layer2_terms(terms);
    } else {
        lists.push("layer2: built-in lists".to_string());
    }
    eprintln!("Rechecking {} with {}", db.display(), lists.join(", "));
    let total: i64 = ed2k_server::name_db::open_ro(&db)
        .and_then(|c| c.query_row("SELECT max(id) FROM names", [], |r| r.get::<_, Option<i64>>(0)))
        .ok()
        .flatten()
        .unwrap_or(0);
    let started = std::time::Instant::now();
    let mut last = std::time::Instant::now();
    let rep = ed2k_server::name_db::recheck(&db, &filter, 20_000, |n| {
        if last.elapsed() >= std::time::Duration::from_secs(10) {
            last = std::time::Instant::now();
            eprintln!("  {n} of ~{total} names");
        }
    })
    .with_context(|| format!("rechecking {}", db.display()))?;
    println!("names checked:        {}", rep.rows);
    println!("rows changed:         {}", rep.changed);
    println!("hash-list rows judged by name: {} ({} blocked by a term)", rep.legacy, rep.legacy_flagged);
    println!("clean -> blocked:     {}", rep.now_flagged);
    println!("blocked -> clean:     {}", rep.now_clean);
    println!("took {:.0} s", started.elapsed().as_secs_f64());
    Ok(())
}

fn hash_password_command() -> Result<()> {
    use std::io::IsTerminal;
    let pw = read_secret("New admin password: ")?;
    if std::io::stdin().is_terminal() {
        let again = read_secret("Repeat: ")?;
        if again != pw {
            anyhow::bail!("the two passwords differ; nothing printed");
        }
    }
    if pw.chars().count() < 10 {
        anyhow::bail!("use at least 10 characters: the panel may face the network");
    }
    let h = ed2k_server::admin_auth::PasswordHash::new(
        &pw,
        ed2k_server::admin_auth::DEFAULT_ITERATIONS,
    );
    println!("password_hash = \"{h}\"");
    eprintln!("Put that line under [admin] in config.toml and restart the server.");
    Ok(())
}

fn main() -> Result<()> {
    let args = Args::parse();
    if args.hash_password {
        return hash_password_command();
    }
    if let Some(dir) = &args.make_admin_ca {
        let (cert, key, fp) = ed2k_server::admin_tls::make_ca(dir, &args.admin_ca_names)?;
        println!("CA certificate: {}", cert.display());
        println!("CA key:         {}  (keep it private)", key.display());
        println!("Limited to:     {} and loopback", args.admin_ca_names.join(", "));
        println!("SHA-256:        {fp}");
        eprintln!(
            "Import the certificate into your PC's trusted roots once. On each server set\n\
             [admin] tls = \"self-signed\", tls_ca_cert and tls_ca_key to these files."
        );
        return Ok(());
    }
    if args.namedb_recheck {
        return namedb_recheck_command(&args.config, args.namedb_file.as_deref());
    }
    // Read config synchronously BEFORE starting the runtime so we can choose
    // single-threaded vs multi-threaded based on cfg.log.worker_threads.
    let cfg_preview = Config::load_from_file(&args.config)
        .with_context(|| format!("loading {}", args.config.display()))?;
    let worker_threads = cfg_preview.log.worker_threads.max(1);

    let rt = if worker_threads == 1 {
        // Single-threaded runtime: one OS thread, no work-stealing, no DashMap
        // shard contention. Closer to Lugdunum's single-thread + epoll model.
        // For ed2k workloads this is typically the cheapest config.
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("building single-threaded tokio runtime")?
    } else {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(worker_threads)
            .enable_all()
            .build()
            .context("building multi-threaded tokio runtime")?
    };
    rt.block_on(async_main(args, cfg_preview))
}

/// The periodic index sweep: evict files that lost their last source, drain the
/// keyword index's hot tier into the compressed cold tier, and free interned
/// names nobody references any more.
///
/// Entirely synchronous and unbounded in the index size, which is why the caller
/// Bind a TCP listener that serves IPv6 **only**.
///
/// ⚠ `IPV6_V6ONLY` MUST BE SET, and the failure without it is not obvious. On
///   Linux `net.ipv6.bindv6only` defaults to 0, which means a socket bound to
///   `[::]` also claims the IPv4 wildcard on that port. We already hold
///   `0.0.0.0:6082`, so the v6 bind fails with EADDRINUSE — and because the
///   failure is deliberately non-fatal, the server comes up looking healthy,
///   logs one warning, and serves no IPv6 at all. That is exactly what happened
///   the first time this ran.
///
///   Setting the flag also keeps the promise made elsewhere in this file: IPv4
///   peers arrive on the IPv4 listener and are never seen as `::ffff:a.b.c.d`
///   by anything downstream.
fn bind_v6_only(addr: &str, backlog: u32) -> std::io::Result<TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let sa: std::net::SocketAddr = addr
        .parse()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("{e}")))?;
    let sock = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_only_v6(true)?;
    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;
    sock.bind(&sa.into())?;
    sock.listen(backlog_or_default(backlog))?;
    TcpListener::from_std(std::net::TcpListener::from(sock))
}

/// `network.listen_backlog`, with 0 meaning the previous fixed value (1024,
/// which is also what tokio's `TcpListener::bind` uses). The kernel still caps
/// it at `net.core.somaxconn`.
fn backlog_or_default(backlog: u32) -> i32 {
    if backlog == 0 {
        1024
    } else {
        backlog.min(i32::MAX as u32) as i32
    }
}

/// The IPv4 listener, with `network.listen_backlog` applied. Same options as
/// `TcpListener::bind` set (SO_REUSEADDR, non-blocking); only the backlog is
/// now the configured one rather than tokio's fixed 1024.
fn bind_v4(addr: &str, backlog: u32) -> std::io::Result<TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    use std::net::ToSocketAddrs;
    // Resolved the way TcpListener::bind resolved it, so a host name in
    // listen_ip keeps working.
    let sa = addr.to_socket_addrs()?.next().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "listen address resolved to nothing",
        )
    })?;
    let domain = if sa.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    #[cfg(not(windows))]
    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;
    sock.bind(&sa.into())?;
    sock.listen(backlog_or_default(backlog))?;
    TcpListener::from_std(std::net::TcpListener::from(sock))
}

/// Collapse an IPv4-mapped IPv6 peer address to plain IPv4.
///
/// `::ffff:203.0.113.7` and `203.0.113.7` are the same host, and the rest of the
/// server must never see them as two. Returns everything else untouched — a
/// genuine IPv6 address stays IPv6.
fn normalize_peer(peer: std::net::SocketAddr) -> std::net::SocketAddr {
    match peer {
        std::net::SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => std::net::SocketAddr::new(std::net::IpAddr::V4(v4), v6.port()),
            None => peer,
        },
        v4 => v4,
    }
}

/// runs it via `spawn_blocking` rather than on a runtime worker.
///
/// Each phase is timed separately. The three have very different shapes — the
/// scan is linear in live files, compact() is linear in keywords touched since
/// the last cycle, the name sweep is linear in interned names — so a single
/// total would not say which one to worry about as the index grows.
fn orphan_sweep(state: &ed2k_server::state::ServerState) {
    use ed2k_server::state::file_id::FileId;

    let t0 = std::time::Instant::now();
    let mut removed = 0usize;
    // Collect orphan FileIds (no sources) via the slab. We collect first, then
    // evict, so we never hold a shard read lock while taking the write locks
    // tombstone/remove_file need.
    // Only the ids are collected: the name needed for the keyword removal is
    // returned by the tombstone itself, so nothing is cloned here.
    let mut to_evict: Vec<FileId> = Vec::new();
    state.file_slab.for_each_live(|id, r| {
        if r.sources.is_empty() {
            to_evict.push(id);
        }
    });
    let scanned_ms = t0.elapsed().as_millis();

    let t1 = std::time::Instant::now();
    let mut evicted_ids: Vec<FileId> = Vec::with_capacity(to_evict.len());
    for fid in to_evict {
        // Tombstone only if still sourceless — a publisher may have added a
        // source since the scan — then remove the keyword postings of what was
        // actually tombstoned. Searches skip a tombstoned id, so the short gap
        // before the postings go is harmless.
        if let Some(name) = state.file_slab.tombstone_if_sourceless(fid) {
            state.keyword_index.remove_file(fid, &name);
            evicted_ids.push(fid);
            removed += 1;
        }
    }
    if removed > 0 {
        let remaining = state.file_slab.live_count();
        // CRITICAL: purge the evicted hashes from the `user_files` reverse index.
        // Orphan-cleanup bypasses remove_sources_of (the only other place that
        // touches user_files), so without this the reverse index retains dead
        // FileHash entries forever — the real RSS leak.
        state.purge_ids_from_user_files(&evicted_ids);
        // Note: slab slots are tombstoned (not freed) by design — ids must never
        // be reused. Heavy fields (name/sources) are already cleared on
        // tombstone, so the per-record residue is just the small packed header.
        state.user_files.shrink_to_fit();
        info!(
            removed,
            remaining,
            evict_ms = t1.elapsed().as_millis(),
            "orphan file cleanup: evicted files with no sources, purged reverse index"
        );
    }

    // Drain the keyword-index hot tier into the compressed cold store.
    //
    // This MUST run every cycle, not only when files were evicted. add_file only
    // ever writes to the hot Vec tier; compact() is the ONLY thing that merges
    // hot into the delta-varint cold blobs. On a healthy server files are mostly
    // ADDED, not evicted, so orphan removals are rare — gating compact on
    // `removed > 0` meant hot never drained and cold stayed empty (observed live:
    // cold_keys=0, hot_keys=513k after an hour), losing the entire varint memory
    // win and bloating the uncompressed hot tier.
    let t2 = std::time::Instant::now();
    let dropped_kw = state.keyword_index.compact();
    let compact_ms = t2.elapsed().as_millis();

    // Free interned names that no live record references any more.
    //
    // This MUST run every cycle, not only when files were evicted. Names are
    // interned on paths that may not end in a stored record (a re-published hash
    // whose name changed drops the old Arc; a file rejected by the content filter
    // after interning; a tombstoned record clearing its name), so unreferenced
    // names accumulate even in cycles with zero evictions. Keeping the sweep
    // under `if removed > 0` let that garbage pile up between evictions —
    // observed live as 449k interned names against 327k live files (~37% dead),
    // growing with uptime and inflating bytes-per-file.
    let t3 = std::time::Instant::now();
    let dropped_names = state.name_interner.sweep_unused();
    let sweep_ms = t3.elapsed().as_millis();

    // One line per cycle, always — the timings are the point. This is how an
    // operator sees the sweep growing with the index before it becomes a stall,
    // and which of the three phases is responsible.
    info!(
        scanned_ms,
        compact_ms,
        sweep_ms,
        total_ms = t0.elapsed().as_millis(),
        dropped_kw,
        dropped_names,
        interned = state.name_interner.len(),
        "index sweep complete"
    );
}

async fn async_main(args: Args, cfg: Config) -> Result<()> {
    // Set up tracing per config.log.level (env RUST_LOG overrides if set).
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&cfg.log.level));
    // Per-layer filters, deliberately: the console layer honours log.level (or
    // RUST_LOG), while the in-memory ring keeps WARN+ regardless. Operators run
    // with logging turned down or off to save disk, and the health panel must
    // still be able to show what went wrong — a global filter would silence the
    // ring too, exactly when it matters.
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    use tracing_subscriber::Layer;
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_target(false)
                .compact()
                .with_filter(filter),
        )
        .with(
            ed2k_server::health::RingLayer
                .with_filter(tracing_subscriber::filter::LevelFilter::WARN),
        )
        .init();

    info!(version = env!("CARGO_PKG_VERSION"), "ed2k-server starting");

    // Build content filter (always-on per §7.6)
    let mut filter = ContentFilter::new();

    // Load operator-supplied extra terms file, if present
    if let Some(path) = &cfg.content_filter.extra_terms_file {
        let path = PathBuf::from(path);
        if path.exists() {
            match ContentFilter::load_terms_file(&path) {
                Ok(terms) => {
                    info!(
                        count = terms.len(),
                        path = %path.display(),
                        "extra CSAM terms loaded"
                    );
                    filter = filter.with_extra_terms(terms);
                }
                Err(e) => error!(error = %e, "failed to load extra terms"),
            }
        }
    }

    // Load operator-supplied Layer 1 jargon list, if present. Absent ⇒ L1 off.
    if let Some(path) = &cfg.content_filter.jargon_terms_file {
        let path = PathBuf::from(path);
        if path.exists() {
            match ContentFilter::load_terms_file(&path) {
                Ok(terms) => {
                    info!(
                        count = terms.len(),
                        path = %path.display(),
                        "L1 jargon terms loaded"
                    );
                    filter = filter.with_jargon_terms(terms);
                }
                Err(e) => error!(error = %e, "failed to load jargon terms"),
            }
        }
    }

    // Load the Layer 2 vocabulary, if the operator supplies one.
    //
    // On ANY failure — missing, unreadable, malformed — the compiled-in
    // vocabulary stays. Layer 2 must never come up half-populated: a file with a
    // typo'd section header would otherwise silently disable a whole category
    // while the layer kept running and reporting nothing wrong.
    if let Some(path) = &cfg.content_filter.layer2_terms_file {
        let path = PathBuf::from(path);
        if path.exists() {
            match std::fs::read_to_string(&path) {
                Ok(text) => match ed2k_server::filter::layer2_terms::Layer2Terms::parse(&text) {
                    Ok(terms) => {
                        info!(
                            count = terms.len(),
                            path = %path.display(),
                            "L2 vocabulary loaded"
                        );
                        filter = filter.with_layer2_terms(terms);
                    }
                    Err(e) => error!(
                        error = %e,
                        path = %path.display(),
                        "L2 vocabulary rejected — keeping the built-in lists"
                    ),
                },
                Err(e) => error!(error = %e, "failed to read L2 vocabulary file"),
            }
        } else {
            warn!(path = %path.display(), "L2 vocabulary file not found — using built-in lists");
        }
    }

    // Load hash blocklists
    let mut total_blocked = 0;
    for path in &cfg.content_filter.hash_banlist {
        let path = PathBuf::from(path);
        match ContentFilter::load_hash_file(&path) {
            Ok(hashes) => {
                let n = hashes.len();
                total_blocked += n;
                info!(
                    count = n,
                    path = %path.display(),
                    "hash blocklist loaded"
                );
                filter = filter.with_hash_blocklist(hashes);
            }
            Err(e) => error!(path = %path.display(), error = %e, "blocklist load failed"),
        }
    }

    // Load the poisoned-index lists (Layer 5). Kept apart from the blocklist on
    // purpose — see filter::Layer::L5Poison.
    let mut total_hash_filter = 0;
    for path in &cfg.content_filter.hash_filter {
        let path = PathBuf::from(path);
        match ContentFilter::load_hash_file(&path) {
            Ok(hashes) => {
                let n = hashes.len();
                total_hash_filter += n;
                info!(count = n, path = %path.display(), "filter-only hash list loaded");
                filter = filter.with_hash_filter(hashes);
            }
            Err(e) => error!(path = %path.display(), error = %e, "hash_filter load failed"),
        }
    }

    // Load whitelist
    if let Some(path) = &cfg.content_filter.whitelist_hashes_file {
        let path = PathBuf::from(path);
        if path.exists() {
            match ContentFilter::load_hash_file(&path) {
                Ok(hashes) => {
                    info!(count = hashes.len(), "hash whitelist loaded");
                    filter = filter.with_hash_whitelist(hashes);
                }
                Err(e) => error!(error = %e, "whitelist load failed"),
            }
        }
    }

    info!(
        public = cfg.server.public,
        blocklist_size = total_blocked,
        hash_filter_size = total_hash_filter,
        extra_terms = filter.extra_terms_count(),
        jargon_terms = filter.jargon_terms_count(),
        "content filter configured"
    );

    let cfg = Arc::new(cfg);
    let state = Arc::new(ServerState::new(Arc::new(filter), Arc::clone(&cfg)));
    // Name history on disk ([name_db]).
    if !cfg.name_db.path.trim().is_empty() {
        let n = &cfg.name_db;
        let settings = ed2k_server::name_db::Settings {
            flush_secs: n.flush_secs,
            max_pending: n.max_pending.max(1000),
            queue: n.queue,
            cache_mb: n.cache_mb,
            names_per_hash: n.names_per_hash.max(1),
            publishers_per_name: n.publishers_per_name.max(1),
        };
        let path = std::path::PathBuf::from(n.path.trim());
        match ed2k_server::name_db::NameDb::open(&path, settings) {
            Ok(db) => {
                tracing::info!(
                    path = %path.display(),
                    files = db.stats.files.load(std::sync::atomic::Ordering::Relaxed),
                    names = db.stats.names.load(std::sync::atomic::Ordering::Relaxed),
                    flush_secs = n.flush_secs,
                    "name history open"
                );
                let _ = state.name_db.set(db);
            }
            Err(e) => tracing::warn!(path = %path.display(), error = %e,
                "name history: cannot open the database; running without it"),
        }
        // What has gathered since the last write is written on SIGTERM or
        // SIGINT before the process ends (at most 20 s).
        let state_sig = Arc::clone(&state);
        tokio::spawn(async move {
            use tokio::signal::unix::{signal, SignalKind};
            let (Ok(mut term), Ok(mut int)) =
                (signal(SignalKind::terminate()), signal(SignalKind::interrupt()))
            else {
                return;
            };
            tokio::select! {
                _ = term.recv() => {}
                _ = int.recv() => {}
            }
            if state_sig.name_db.get().is_some() {
                tracing::info!("shutting down: writing the name history");
                let _ = tokio::task::spawn_blocking(move || {
                    if let Some(db) = state_sig.name_db.get() {
                        db.flush_and_wait(std::time::Duration::from_secs(20));
                    }
                })
                .await;
            }
            std::process::exit(0);
        });
    }
    // The IPv6 dial-back (#43) needs a route to dial with.
    let v6_route = ed2k_server::server::ipv6_probe::detect_route();
    state.ipv6_route.store(v6_route, std::sync::atomic::Ordering::Relaxed);
    tracing::info!(ipv6_route = v6_route, "IPv6 dial-back route");
    let _ = state.bot_log_path.set(ed2k_server::server::bot_detector::ledger_path(
        &cfg.storage.bot_log_path,
        &args.config,
    ));
    if let Some(Some(p)) = state.bot_log_path.get() {
        tracing::info!(path = %p.display(), "bot ledger");
    }
    let _ = state
        .bot_ipfilter_list
        .set(Some(ed2k_server::server::bot_ipfilter::list_path(&args.config)));
    // OFFERFILES v1 (issue #19): say at startup what new logins will be told,
    // or why nothing (the same check logs the error again only if the values
    // change). An unusable configuration is not fatal: the server is a legacy
    // one until it is fixed.
    if let Some(p) = ed2k_server::server::offer_pacing::policy_for_login(&cfg.limits) {
        info!(
            batch_max = p.batch_max,
            min_interval_ms = p.min_interval_ms,
            soft = p.soft,
            hard = p.hard,
            global_records_per_sec = cfg.limits.offerfiles_global_records_per_sec,
            "OFFERFILES v1 advertised to new logins"
        );
    }
    // Raise the descriptor limit to what the system allows before anything
    // checks it. See raise_fd_limit.
    raise_fd_limit();

    // admission (issue #25): the open-socket ceiling is only a ceiling if the
    // process can actually hold that many descriptors.
    {
        let open_tcp = state.admission.open_tcp.cap() as u64;
        // Each HighID probe is an outbound socket on top of the inbound ones;
        // in a reconnect storm every pending login may hold one.
        let probes = state.admission.probes.cap() as u64;
        let mut rl = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: getrlimit writes into the struct we pass and nothing else.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } == 0 {
            #[allow(clippy::unnecessary_cast)] // rlim_t's width differs by platform
            let fds = rl.rlim_cur as u64;
            if open_tcp + probes + 1024 > fds {
                warn!(
                    open_tcp_ceiling = open_tcp,
                    probe_ceiling = probes,
                    fd_limit = fds,
                    "admission: open sockets plus HighID probes can exceed the file-descriptor limit; \
                     raise LimitNOFILE (see README) or lower the ceilings, or accept() and probes \
                     will fail before admission refuses"
                );
            }
        }
        info!(
            open_tcp = state.admission.open_tcp.cap(),
            pending_logins = state.admission.pending_login.cap(),
            probes = state.admission.probes.cap(),
            search_jobs = state.admission.search_jobs.cap(),
            udp_enforce = state.admission.udp.enforce,
            "admission ceilings"
        );
    }

    // ─── Load auxiliary data files ───────────────────────────────────────────
    // IP filter (guarding.p2p format). Blocks connections from known bad ranges.
    {
        use ed2k_server::filter::ipfilter::IpFilter;
        let ipfilter_path = std::path::Path::new(&cfg.storage.ipfilter_path);
        // Bots added earlier (server::bot_ipfilter) go back in first, in
        // case the file was replaced meanwhile.
        if !cfg.storage.ipfilter_path.is_empty() {
            if let Some(Some(list)) = state.bot_ipfilter_list.get() {
                let on = cfg.bots.ipfilter_min_dropped > 0;
                let (n, _) = ed2k_server::server::bot_ipfilter::sync(ipfilter_path, list, on);
                if n > 0 {
                    info!(n, "bot addresses put back into the IP filter file");
                }
            }
        }
        let f = IpFilter::load(ipfilter_path);
        state.swap_ip_filter(f).await;
    }
    // Country database: the MaxMind DB (IPv4 + IPv6) if present, else
    // ip-to-country.csv (IPv4). Used for display and stats only, not blocking.
    {
        use ed2k_server::filter::geoip::{mmdb_path, CountryDb};
        let mmdb = mmdb_path(&cfg.storage.geoip_mmdb_path, &cfg.storage.country_db_path);
        let csv = cfg.storage.country_db_path.clone();
        let db = tokio::task::spawn_blocking(move || {
            CountryDb::load(mmdb.as_deref(), std::path::Path::new(&csv))
        })
        .await
        .unwrap_or_default();
        *state.country_db.write().await = db;
    }

    // The file index is NOT persisted across restarts (snapshots were removed):
    // it rebuilds naturally from clients' OFFERFILES as they reconnect. Source-
    // less entries are skipped in search responses (see src/server/search.rs),
    // and any orphan a client never republishes within 30 minutes is evicted by
    // the orphan-cleanup task below.

    // Bind TCP listener
    let bind_addr = format!("{}:{}", cfg.network.listen_ip, cfg.network.tcp_port);
    let listener = bind_v4(&bind_addr, cfg.network.listen_backlog)
        .with_context(|| format!("binding {}", bind_addr))?;

    info!(addr = %bind_addr, "TCP listener ready");

    // Optional IPv6 listener, on the SAME port.
    //
    // A separate socket rather than a dual-stack one, deliberately. A dual-stack
    // socket delivers IPv4 peers as ::ffff:a.b.c.d and every one of them then
    // depends on the normalisation below being right; two sockets keep the IPv4
    // path byte-identical to what it was, and IPv6 is additive. It also means a
    // failure to bind v6 cannot take the v4 listener down with it.
    //
    // No new port number: a different address family on the same port is not a
    // conflict, and clients find the server by address, not by port.
    let listener6 = if cfg.network.ipv6_enabled {
        let a6 = format!("[{}]:{}", cfg.network.listen_ip6, cfg.network.tcp_port);
        match bind_v6_only(&a6, cfg.network.listen_backlog) {
            Ok(l) => {
                info!(addr = %a6, "IPv6 TCP listener ready");
                Some(l)
            }
            Err(e) => {
                // Not fatal — a host without IPv6, or one where the address is
                // not yet configured, must still serve IPv4.
                //
                // But loud. The first time this failed it produced one warning
                // among thousands of startup lines while the admin UI happily
                // reported IPv6-capable clients (counted from a login tag, not
                // from any v6 session), so everything looked configured and
                // nothing was listening. `error!` puts it in the Health panel's
                // recent-errors list where it will actually be seen.
                error!(addr = %a6, error = %e,
                       "IPv6 listener could NOT bind — the server is serving IPv4 only");
                None
            }
        }
    } else {
        None
    };

    // Start UDP listener (SPEC.md §3.8, §3.10)
    // Bind first so we can share the socket with gossip (must come from port 4665).
    // Resolve the server-to-server obfuscation secret ONCE — all UDP
    // listeners must share it so they derive identical per-peer keys.
    // Derived purely from server IP + TCP port; not stored in config. It
    // rotates automatically if the IP or port changes (a different network
    // identity = a different server), and is shown in the web UI.
    let seckey = ed2k_server::server::udp::resolve_seckey(&cfg);
    info!(
        seckey_hex = hex::encode(seckey),
        this_ip = %cfg.server.this_ip.trim(),
        tcp_port = cfg.network.tcp_port,
        "obfuscation seckey (derived from server IP + TCP port; view in web UI)"
    );

    // Admin web UI (localhost-only). Spawned early so it's ready when the
    // operator opens it via SSH tunnel. Includes Metrics counters that
    // hot paths increment; the UI polls every 5s for live stats.
    let metrics = Arc::new(ed2k_server::web::Metrics::new());
    let admin_reload_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    if cfg.admin.enabled {
        // Compute public IP ONCE at startup, not on every /api/status call.
        // /proc/net/fib_trie is large; parsing it 12 times/minute is wasteful.
        let cached_public_ip = {
            let cfg_ip = cfg.server.this_ip.trim().to_string();
            if !cfg_ip.is_empty() && cfg_ip != "0.0.0.0" {
                cfg_ip
            } else {
                std::fs::read_to_string("/proc/net/fib_trie")
                    .ok()
                    .and_then(|s| {
                        let lines: Vec<&str> = s.lines().collect();
                        for i in 1..lines.len() {
                            if lines[i].contains("LOCAL") || lines[i].contains("32 HOST") {
                                if let Some(prev) = lines.get(i.saturating_sub(1)) {
                                    let ip_str = prev.split_whitespace().next().unwrap_or("");
                                    if let Ok(ip) = ip_str.parse::<std::net::Ipv4Addr>() {
                                        if !ip.is_loopback()
                                            && !ip.is_private()
                                            && !ip.is_unspecified()
                                            && !ip.is_multicast()
                                        {
                                            return Some(ip.to_string());
                                        }
                                    }
                                }
                            }
                        }
                        None
                    })
                    .unwrap_or_else(|| "(auto)".to_string())
            }
        };
        // HTTPS for the panel, if asked for. A failure here is fatal: falling
        // back to plain HTTP would send the password in clear on an address
        // the operator meant to protect.
        let admin_tls = ed2k_server::admin_tls::AdminTls::setup(
            &cfg.admin,
            &args.config,
            // server.this_ip, or the detected address when it is empty.
            &cached_public_ip,
        )
        .context("admin.tls")?;
        if let Some(tls) = admin_tls.clone() {
            // Renew a server-made certificate in time and pick up replaced
            // files (certbot), without a restart.
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(6 * 3600));
                tick.tick().await;
                loop {
                    tick.tick().await;
                    let t = Arc::clone(&tls);
                    match tokio::task::spawn_blocking(move || t.refresh()).await {
                        Ok(Ok(Some(fp))) => info!(fingerprint = %fp,
                            "admin HTTPS certificate replaced; new SHA-256 fingerprint"),
                        Ok(Ok(None)) => {}
                        Ok(Err(e)) => warn!(error = %e, "admin HTTPS certificate check failed; keeping the current one"),
                        Err(_) => {}
                    }
                }
            });
        }
        let web_state = ed2k_server::web::WebState {
            server: Arc::clone(&state),
            config: Arc::clone(&cfg),
            metrics: Arc::clone(&metrics),
            seckey_hex: hex::encode(seckey),
            config_path: args.config.to_string_lossy().to_string(),
            reload_flag: Arc::clone(&admin_reload_flag),
            cached_public_ip,
            auth: (!cfg.admin.password_hash.trim().is_empty()).then(|| {
                let h = ed2k_server::admin_auth::PasswordHash::parse(&cfg.admin.password_hash)
                    .expect("checked by Config::validate");
                Arc::new(ed2k_server::admin_auth::Auth::new(h))
            }),
            tls: admin_tls,
        };
        ed2k_server::web::spawn_admin(web_state, cfg.admin.clone());
    }

    // Main UDP listener (TCP+4 = 4665) — primary GLOBSERVSTATREQ/GETSOURCES channel
    let udp = UdpServer::bind(Arc::clone(&cfg), Arc::clone(&state), seckey).await?;
    let udp_socket = udp.socket();
    tokio::spawn(async move { udp.run().await });

    // Additional UDP listeners — Lugdunum binds these too (eserver.c default ports):
    //   TCP+8  (port_4669)  — secondary plain server-to-server channel
    //   TCP+12 (4673)       — OBFUSCATED server-to-server channel (THE important one)
    //                         — eserver.c servgetrandkey: this port uses s->random_part
    //                         — seed servers send obfuscated probes here, NOT to +14
    //                         — captured: 45.82.80.155 sends to our 4673
    //   TCP+14 (4675)       — portUDPobf — obfuscated channel for CLIENT queries
    // All share the same dispatch logic; our obfuscated-decode path triggers on
    // any non-0xE3 first byte and tries IPObfuscate(seckey, sender_ip).
    {
        let port_4669 = cfg.network.tcp_port.wrapping_add(8);
        match UdpServer::bind_on_port(Arc::clone(&cfg), Arc::clone(&state), port_4669, seckey).await
        {
            Ok(srv) => {
                tokio::spawn(async move { srv.run().await });
            }
            Err(e) => warn!(port = port_4669, error = %e, "could not bind port_4669"),
        }

        // TCP+12 — the s2s obfuscated channel. WITHOUT THIS, real eD2k servers
        // send obfuscated probes to a port we don't listen on, the kernel drops
        // them, and we never appear in server.met. This is the single most
        // important port for server discovery.
        let port_s2s_obf = cfg.network.tcp_port.wrapping_add(12);
        match UdpServer::bind_on_port(Arc::clone(&cfg), Arc::clone(&state), port_s2s_obf, seckey)
            .await
        {
            Ok(srv) => {
                tokio::spawn(async move { srv.run().await });
            }
            Err(e) => {
                warn!(port = port_s2s_obf, error = %e, "could not bind server-to-server obf port")
            }
        }

        let port_obf = cfg.network.tcp_port.wrapping_add(14);
        match UdpServer::bind_on_port(Arc::clone(&cfg), Arc::clone(&state), port_obf, seckey).await
        {
            Ok(srv) => {
                tokio::spawn(async move { srv.run().await });
            }
            Err(e) => warn!(port = port_obf, error = %e, "could not bind portUDPobf"),
        }
    }

    // IPv6 UDP listeners, on the main UDP port (TCP+4) plus TCP+12
    // (crypt ping) and TCP+14 (portUDPobf) for clients that require UDP
    // obfuscation (issue #69).
    //
    // Without the main port the IPv6 story is half a story: a client reaches
    // the server over TCP but its searches, source queries and plain
    // keepalives are UDP, and those would arrive nowhere. It is also what
    // makes the sentinel gate on that path reachable at all — that gate keys
    // on the query's address family, and with no v6 socket no query ever has
    // one. TCP+8 stays IPv4-only (server-to-server traffic).
    if cfg.network.ipv6_enabled {
        let p6 = cfg.network.udp_port();
        match UdpServer::bind_v6(Arc::clone(&cfg), Arc::clone(&state), p6, seckey).await {
            Ok(srv) => {
                tokio::spawn(async move { srv.run().await });
            }
            Err(e) => warn!(port = p6, error = %e,
                            "IPv6 UDP listener could not bind — continuing with IPv4 only"),
        }

        let mut v6_obf_ping_bound = false;
        let p6_s2s_obf = cfg.network.tcp_port.wrapping_add(12);
        match UdpServer::bind_v6(Arc::clone(&cfg), Arc::clone(&state), p6_s2s_obf, seckey).await {
            Ok(srv) => {
                v6_obf_ping_bound = true;
                tokio::spawn(async move { srv.run().await });
            }
            Err(e) => warn!(port = p6_s2s_obf, error = %e,
                            "IPv6 UDP obfping listener (TCP+12) could not bind"),
        }

        let mut v6_obf_port_bound = false;
        let p6_obf = cfg.network.tcp_port.wrapping_add(14);
        match UdpServer::bind_v6(Arc::clone(&cfg), Arc::clone(&state), p6_obf, seckey).await {
            Ok(srv) => {
                v6_obf_port_bound = true;
                tokio::spawn(async move { srv.run().await });
            }
            Err(e) => warn!(port = p6_obf, error = %e,
                            "IPv6 portUDPobf listener (TCP+14) could not bind"),
        }

        if v6_obf_ping_bound && v6_obf_port_bound {
            state
                .ipv6_udp_obf_bound
                .store(true, std::sync::atomic::Ordering::Release);
        }
    }

    // Keepalive: ping all clients every ping_delay_seconds (SPEC.md §3.7)
    spawn_keepalive(Arc::clone(&state), cfg.limits.ping_delay_seconds);
    info!(
        interval_s = cfg.limits.ping_delay_seconds,
        "keepalive started"
    );

    // Periodic server_list cleanup. Three filters applied every 60 seconds:
    //  1. Remove IPs that are currently connected as clients.
    //  2. Remove IPs that recently connected as clients (within 30 min TTL).
    //  3. Remove IPs that have been in server_list > 10 min without ever sending
    //     us a 0x97 GLOBSERVSTATRES reply (so they never proved they're servers).
    //     This catches mldonkey CLIENTS that other seeds wrongly include in their
    //     0xA1 server lists — they're real IPs of real eD2k peers, but eD2k
    //     clients, not servers, and they will never answer 0x96 ping.
    {
        let state_clean = Arc::clone(&state);
        tokio::spawn(async move {
            const CLIENT_BLOCK_TTL: std::time::Duration = std::time::Duration::from_secs(30 * 60);
            const VERIFY_GRACE: std::time::Duration = std::time::Duration::from_secs(10 * 60);
            const VERIFIED_TTL: std::time::Duration = std::time::Duration::from_secs(60 * 60);
            // Peer state keyed by arbitrary remote IPv4s. Under internet-wide UDP
            // churn the key space is unbounded, so anything keyed this way needs
            // an expiry or it grows for the life of the process. A day is
            // generous — the value is re-established by the next OBF ping to that
            // peer, so expiring one costs a single extra handshake.
            const PEER_STATE_TTL: std::time::Duration = std::time::Duration::from_secs(24 * 3600);
            // Alias-table entries. The table is capped at ALIAS_MAX_FILES, but a
            // cap without an expiry means it freezes once full: every slot held
            // forever and no newly-seen file admitted. Ageing keeps the cap
            // meaning "the most recent N candidates" rather than "the first N
            // ever seen". Longer than the review window so an operator still
            // sees what /api/review reported.
            const ALIAS_TTL: std::time::Duration = std::time::Duration::from_secs(7 * 24 * 3600);
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
            tick.tick().await;
            loop {
                tick.tick().await;
                state_clean
                    .recent_client_ips
                    .retain(|_, ts| ts.elapsed() < CLIENT_BLOCK_TTL);

                // Maps that had no eviction at all until 0.9.71.
                //
                // `csam_blocked_hashes` is the dedup set behind block_stats: one
                // entry per distinct blocked file ever seen (20k in the first 13
                // hours of a live deployment), and nothing removed from it. It
                // is aged with the publisher records so the two agree on what
                // "recent" means — re-counting a file after that is correct, not
                // a leak, since the stats are about activity in the window.
                let pub_ttl = std::time::Duration::from_secs(
                    state_clean
                        .live_cfg
                        .load()
                        .content_filter
                        .publisher_blacklist_seconds,
                );
                state_clean
                    .csam_blocked_hashes
                    .retain(|_, first_seen| first_seen.elapsed() < pub_ttl);
                // Age csam_unique_ips on the same publisher_blacklist_seconds window
                // as csam_blocked_hashes (display stat only; publisher bans use
                // csam_files_by_user / banned_publishers). Hard cap bounds memory under
                // extreme IP rotation.
                const CSAM_UNIQUE_IPS_CAP: usize = 65_536;
                state_clean
                    .csam_unique_ips
                    .retain(|_, (_, last_seen)| last_seen.elapsed() < pub_ttl);
                if state_clean.csam_unique_ips.len() > CSAM_UNIQUE_IPS_CAP {
                    state_clean
                        .csam_unique_ips
                        .retain(|_, (_, last_seen)| last_seen.elapsed() < std::time::Duration::from_secs(24 * 3600));
                }
                if state_clean.csam_unique_ips.len() > CSAM_UNIQUE_IPS_CAP {
                    let n = state_clean.csam_unique_ips.len();
                    state_clean.csam_unique_ips.clear();
                    info!(cleared = n, "csam_unique_ips over cap, cleared");
                }
                // Safety cap for client_type_stats (currently unpopulated, guarded
                // against unbounded arbitrary software strings).
                const CLIENT_TYPE_STATS_CAP: usize = 4_096;
                if state_clean.client_type_stats.len() > CLIENT_TYPE_STATS_CAP {
                    let n = state_clean.client_type_stats.len();
                    state_clean.client_type_stats.clear();
                    info!(cleared = n, "client_type_stats over cap, cleared");
                }
                state_clean
                    .file_aliases
                    .retain(|_, a| a.last_seen.elapsed() < ALIAS_TTL);
                // NB: observed_udp_ports already has its own, shorter TTL a few
                // lines below (30 min — a UDP-silent client's port is re-observed
                // on its next packet). Not duplicated here.
                state_clean
                    .our_sent_random_parts
                    .retain(|_, (_, sent)| sent.elapsed() < PEER_STATE_TTL);
                state_clean
                    .verified_servers
                    .retain(|_, ts| ts.elapsed() < VERIFIED_TTL);
                // Same TTL for the ip:port-keyed set that gates hand-out, so a server
                // that stops answering pings stops being advertised (and a phantom
                // port, which never answers, is never verified in the first place).
                state_clean
                    .verified_sockets
                    .retain(|_, ts| ts.elapsed() < VERIFIED_TTL);
                // Drop log-throttle entries for peers that have gone quiet, so the
                // map tracks only currently-noisy addresses rather than every IP
                // ever seen.
                ed2k_server::health::throttle().sweep(std::time::Duration::from_secs(3600));
                // observed_udp_ports remembers each client's externally-seen UDP port
                // for NAT-T coordination. It is re-inserted with a fresh timestamp on
                // every UDP packet from that IP, so an entry older than 30 min means
                // the client has been UDP-silent that long — drop it; if it comes back
                // the very next packet re-observes the port. Without this the map grew
                // by every distinct IP ever seen and never shrank.
                const OBSERVED_PORT_TTL: std::time::Duration =
                    std::time::Duration::from_secs(30 * 60);
                state_clean
                    .observed_udp_ports
                    .retain(|_, (_, ts)| ts.elapsed() < OBSERVED_PORT_TTL);
                state_clean
                    .natt_udp_ports
                    .retain(|_, (_, ts)| ts.elapsed() < OBSERVED_PORT_TTL);
                state_clean
                    .natt_udp6
                    .retain(|_, (_, _, ts)| ts.elapsed() < OBSERVED_PORT_TTL);
                // Entries of sessions that ended without the normal logout
                // path, and waiters whose coordination timed out.
                state_clean
                    .natt_keepalive_seen
                    .retain(|h, _| state_clean.clients.contains_key(h));
                state_clean
                    .natt_keepalive_waiters
                    .retain(|_, v| {
                        v.retain(|s| !s.is_closed());
                        !v.is_empty()
                    });
                state_clean
                    .natcb_foreign_sources
                    .retain(|_, s| !s.idle());
                state_clean
                    .natcb_foreign_targets_v6
                    .retain(|_, s| !s.idle());
                state_clean.smart_sources.sweep_expired();
                ed2k_server::server::ipv6_probe::sweep(&state_clean);
                state_clean
                    .pending_registrations
                    .retain(|_, p| p.2.elapsed() < std::time::Duration::from_secs(600));
                state_clean
                    .undecodable_from_session_seen
                    .retain(|_, t| t.elapsed() < std::time::Duration::from_secs(3600));
                state_clean
                    .wrong_ip_9f_seen
                    .retain(|_, t| t.elapsed() < std::time::Duration::from_secs(3600));
                state_clean
                    .takeover_lost
                    .retain(|_, e| e.0.elapsed() < std::time::Duration::from_secs(3600));
                state_clean
                    .holepunch_recent
                    .retain(|_, t| t.elapsed() < std::time::Duration::from_secs(600));
                state_clean
                    .ext_timed_out
                    .retain(|_, t| t.elapsed() < std::time::Duration::from_secs(60));
                state_clean
                    .takeover_probes
                    .retain(|_, t| t.is_some_and(|t| t.elapsed() < std::time::Duration::from_secs(60)));
                state_clean
                    .natcb_foreign_wakes
                    .retain(|_, w| w.back().is_some_and(|t| t.elapsed() < std::time::Duration::from_secs(60)));
                state_clean
                    .lugdunum_natt_seen
                    .retain(|_, s| s.at.elapsed() < ed2k_server::server::lugdunum_natt::SEEN_TTL);
                // Bot detector keeps per-IP sliding windows. IPs that haven't
                // queried in 5 minutes can be dropped — their window is empty
                // and re-creating it on next query is cheap. Without this
                // cleanup, bot_query_log grew unbounded (memory leak under load).
                state_clean.scan_windows.retain(|_, w| !w.expired());
                state_clean.bot_query_log.retain(|_, tracker| {
                    let times = tracker.query_times.lock().unwrap();
                    times.back().is_some_and(|t| t.elapsed().as_secs() < 300)
                });

                // Sweep expired flood-bot bans (24h TTL). Keeps banned_bots
                // bounded by the number of bots seen in a rolling 24h window.
                let mut ended = Vec::new();
                state_clean.banned_bots.retain(|ip, since| {
                    let keep = since.elapsed() < ServerState::BOT_BAN_TTL;
                    if !keep {
                        ended.push(*ip);
                    }
                    keep
                });
                state_clean.throttled_bots.retain(|ip, e| {
                    let keep = e.0.elapsed() < ServerState::BOT_BAN_TTL;
                    if !keep {
                        ended.push(*ip);
                    }
                    keep
                });
                for ip in ended {
                    ed2k_server::server::bot_detector::ban_ended(&state_clean, ip);
                }
                // Detections a day past their ban, and the search activity
                // table once it is switched off.
                let n = ed2k_server::server::bot_detector::sweep_detections(&state_clean);
                if n > 0 {
                    info!(dropped = n, "bot detections past their ban dropped from memory");
                }
                if !state_clean.live_cfg.load().bots.activity_stats && !state_clean.activity.is_empty() {
                    state_clean.activity.reset();
                    info!("bots.activity_stats is off: search activity table cleared");
                }

                // Q1: sweep expired CSAM-publisher bans and stale per-user
                // distinct-file sets. Both use publisher_blacklist_seconds — for
                // the bans that is the ban length, for the per-user sets it is the
                // RETENTION window. Retention is deliberately not shortened to
                // publisher_count_window_seconds: the counting window decides who
                // gets banned, but /api/review and /api/publishers read these same
                // records and would lose their history. Without this both maps only
                // grow.
                {
                    let pub_ttl = std::time::Duration::from_secs(
                        state_clean
                            .live_cfg
                            .load()
                            .content_filter
                            .publisher_blacklist_seconds,
                    );
                    state_clean
                        .banned_publishers
                        .retain(|_, since| since.elapsed() < pub_ttl);
                    state_clean
                        .csam_files_by_user
                        .retain(|_, (_, last)| last.elapsed() < pub_ttl);
                }

                // obf_decode_cache (re-derivable RC4-key cache) and
                // incoming_seed_challenges (only needed during an active gossip
                // handshake) are keyed by arbitrary remote IPs and have no
                // natural eviction — under internet-wide UDP churn they grow
                // unbounded (observed RSS climbing linearly with uptime). Both
                // are caches: drop them when oversized. obf_decode_cache just
                // re-derives the key on the next packet; incoming_seed_challenges
                // re-handshakes on the next 60s probe. Real seeds (a few dozen)
                // never reach the cap, so only scanner/churn noise is swept.
                // obf_decode_cache: aged, not cleared wholesale. An entry is
                // ~40 bytes, so the cap is ~10 MB; a sender seen within the
                // TTL keeps its entry, so a client pays the cold path once
                // per half hour instead of once per sweep.
                const OBF_CACHE_CAP: usize = 262_144;
                const OBF_CACHE_TTL_SECS: u32 = 1800;
                const SEED_CHAL_CAP: usize = 2048;
                {
                    let now = state_clean.file_slab.now_secs();
                    state_clean
                        .obf_decode_cache
                        .retain(|_, e| now.saturating_sub(e.2) < OBF_CACHE_TTL_SECS);
                    if state_clean.obf_decode_cache.len() > OBF_CACHE_CAP {
                        state_clean
                            .obf_decode_cache
                            .retain(|_, e| now.saturating_sub(e.2) < 300);
                    }
                    if state_clean.obf_decode_cache.len() > OBF_CACHE_CAP {
                        let n = state_clean.obf_decode_cache.len();
                        state_clean.obf_decode_cache.clear();
                        info!(cleared = n, "obf_decode_cache over cap, cleared");
                    }
                    state_clean
                        .rescued_obf_keys
                        .retain(|_, e| e.1.elapsed() < std::time::Duration::from_secs(1800));
                }
                if state_clean.incoming_seed_challenges.len() > SEED_CHAL_CAP {
                    let n = state_clean.incoming_seed_challenges.len();
                    state_clean.incoming_seed_challenges.clear();
                    info!(cleared = n, "incoming_seed_challenges over cap, swept");
                }

                let blocked: std::collections::HashSet<std::net::Ipv4Addr> = {
                    let mut set = std::collections::HashSet::new();
                    for e in state_clean.clients.iter() {
                        if let std::net::IpAddr::V4(v4) = e.ip {
                            set.insert(v4);
                        }
                    }
                    for e in state_clean.recent_client_ips.iter() {
                        set.insert(*e.key());
                    }
                    set
                };
                let now = std::time::Instant::now();
                let mut list = state_clean.server_list.write().await;
                let before = list.len();
                list.retain(|s| {
                    let ip = *s.ip();
                    // By server (ip:port) where we can tell: an IP with one
                    // verified server must not vouch for a dead port next to it.
                    // The IP-level plain verification stays as the fallback for
                    // the client-IP filter below, as before.
                    let verified = state_clean.verified_sockets.contains_key(s)
                        || state_clean.seed_server_keys.contains_key(s)
                        || state_clean.verified_servers.contains_key(&ip);
                    // Filter 1+2: known client IPs (current or recent) — but a
                    // VERIFIED server is kept even if it also shows up as a
                    // client. A server can legitimately send us UDP (gossip,
                    // pings) and thereby land in recent_client_ips; without this
                    // exemption it flaps out of server_list every cleanup and is
                    // re-added every gossip cycle (observed: 91.119.202.44 added
                    // 52×). An mldonkey client cannot fake plain 0x97 or the obf
                    // handshake, so the leak stays closed: unverified client IPs
                    // are still dropped here, unverified non-clients fall to
                    // filter 3.
                    if !verified && blocked.contains(&ip) {
                        return false;
                    }
                    // Filter 3: unverified entries past their grace period.
                    let added = state_clean
                        .server_list_added_at
                        .get(&ip)
                        .map(|e| *e.value())
                        .unwrap_or(now);
                    let in_list_for = now.duration_since(added);
                    if in_list_for > VERIFY_GRACE && !verified {
                        return false;
                    }
                    true
                });
                let purged = before - list.len();
                if purged > 0 {
                    info!(
                        purged,
                        total = list.len(),
                        "periodic cleanup: removed IPs (clients or unverified)"
                    );
                }
            }
        });
        info!("periodic server_list cleanup started (60s interval)");
    }

    // Periodic ORPHAN FILE cleanup. Every 10 minutes, remove files from the
    // index that have no sources. Orphans arise from a rare race in
    // remove_sources_of where a source removal races a concurrent re-publish,
    // leaving a hash in the index with an empty sources Vec. If no client
    // re-publishes that hash, the file would otherwise stay as a dead entry
    // forever, so the cleanup task reaps it.
    //
    // 30-minute grace period: gives clients enough time to reconnect and
    // re-publish after a server restart before we drop their files. Most
    // eMule clients send OFFERFILES within a few minutes of login.
    {
        let state_orphan = Arc::clone(&state);
        tokio::spawn(async move {
            const GRACE: std::time::Duration = std::time::Duration::from_secs(30 * 60);
            // First sweep after the grace period so we don't immediately drop
            // freshly restored files before any client has a chance to log in.
            tokio::time::sleep(GRACE).await;
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(10 * 60));
            loop {
                tick.tick().await;
                // Run the sweep on the BLOCKING pool, not on the runtime.
                //
                // Everything `orphan_sweep` does is synchronous and unbounded in
                // the index size: a full scan of the slab, a keyword removal per
                // evicted file, then compact() and sweep_unused(). There is no
                // await inside it, so a task holding a runtime worker would hold
                // it start to finish.
                //
                // That matters more here than it looks. `log.worker_threads`
                // defaults to 1, which builds a CURRENT-THREAD runtime — one
                // worker, no work stealing. A sweep on that worker stops the
                // whole server: no accepts, no UDP reads, no keepalives, no
                // timers, once every ten minutes. spawn_blocking hands the work
                // to a separate pool that exists on the current-thread runtime
                // too, leaving the worker free to keep serving clients.
                //
                // What this does NOT fix: the sweep still takes a shard read
                // lock while iterating, so publishes into that shard still wait.
                // That contention is inherent; the point is that it no longer
                // compounds with starving the runtime itself.
                let st = Arc::clone(&state_orphan);
                if let Err(e) = tokio::task::spawn_blocking(move || orphan_sweep(&st)).await {
                    warn!(error = %e, "orphan cleanup sweep failed to join");
                }
            }
        });
        info!("orphan-file cleanup started (10min interval after 30min grace, off-runtime)");
    }

    // Hot-reload of the Layer 4 CSAM extra-terms file. The operator edits the
    // file (e.g. /etc/ed2k-server/csam_terms_extra.txt) and the new terms take
    // effect within the poll interval — NO restart. L1 and L4 reload from their
    // files (see watchers below/above); L2 is compiled-in logic and L3 hashes
    // Layer 2 vocabulary watcher.
    //
    // Same 30 s mtime poll as the term files. The reason this one exists is the
    // reason the file exists at all: these lists were changing daily, and each
    // change meant a rebuild plus a restart that dropped every connected client.
    //
    // On a failed read or a parse error the CURRENT vocabulary stays in force
    // and `last_mtime` is NOT advanced, so the next tick retries. That matters
    // for the common case of an editor writing the file in two steps: the poll
    // can land on a truncated file, and it must not leave Layer 2 running on
    // half a list until the next edit.
    {
        let state_l2 = Arc::clone(&state);
        if let Some(path) = state_l2
            .live_cfg
            .load()
            .content_filter
            .layer2_terms_file
            .clone()
        {
            let path = std::path::PathBuf::from(path);
            tokio::spawn(async move {
                let mut last_mtime = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
                tick.tick().await;
                loop {
                    tick.tick().await;
                    let mtime = match std::fs::metadata(&path).and_then(|m| m.modified()) {
                        Ok(t) => t,
                        Err(_) => continue,
                    };
                    if Some(mtime) == last_mtime {
                        continue;
                    }
                    let text = match read_to_string_off(&path).await {
                        Ok(t) => t,
                        Err(e) => {
                            warn!(error = %e, "L2 vocabulary read failed; keeping current lists");
                            continue;
                        }
                    };
                    match ed2k_server::filter::layer2_terms::Layer2Terms::parse(&text) {
                        Ok(terms) => {
                            let n = terms.len();
                            state_l2.filter.reload_layer2_terms(terms);
                            last_mtime = Some(mtime);
                            info!(count = n, path = %path.display(),
                                  "L2 vocabulary hot-reloaded");
                        }
                        // Advance last_mtime on a parse error too: the file IS
                        // what the operator wrote, retrying it every 30 s would
                        // just repeat the same error into the log until they fix
                        // it. The error names the line.
                        Err(e) => {
                            last_mtime = Some(mtime);
                            error!(error = %e, path = %path.display(),
                                   "L2 vocabulary rejected; keeping current lists");
                        }
                    }
                }
            });
            info!("L2 vocabulary hot-reload watcher started (30s mtime poll)");
        }
    }

    // IP filter file (guarding.p2p) watcher: a change on disk is applied
    // within 30 s, like the term lists. Before only SIGHUP or /api/reload
    // picked it up. Parsed off the runtime; the bots added earlier are put
    // back first (see server::bot_ipfilter).
    {
        let state_ipf = Arc::clone(&state);
        let ipf = state_ipf.live_cfg.load().storage.ipfilter_path.clone();
        if !ipf.is_empty() {
            let path = std::path::PathBuf::from(ipf);
            tokio::spawn(async move {
                let mut last_mtime = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
                tick.tick().await;
                loop {
                    tick.tick().await;
                    let Ok(mtime) = std::fs::metadata(&path).and_then(|m| m.modified()) else {
                        continue;
                    };
                    if Some(mtime) == last_mtime {
                        continue;
                    }
                    let p = path.clone();
                    let list = state_ipf.bot_ipfilter_list.get().cloned().flatten();
                    let on = state_ipf.live_cfg.load().bots.ipfilter_min_dropped > 0;
                    let loaded = tokio::task::spawn_blocking(move || {
                        if let Some(l) = &list {
                            ed2k_server::server::bot_ipfilter::sync(&p, l, on);
                        }
                        let m = std::fs::metadata(&p).and_then(|m| m.modified()).ok();
                        (ed2k_server::filter::ipfilter::IpFilter::load(&p), m)
                    })
                    .await;
                    if let Ok((f, m)) = loaded {
                        let ranges = f.len();
                        state_ipf.swap_ip_filter(f).await;
                        // The mtime after a possible re-append, so our own
                        // write does not trigger a second reload.
                        last_mtime = m.or(Some(mtime));
                        info!(ranges, path = %path.display(), "IP filter changed on disk, reloaded");
                    }
                }
            });
            info!("IP filter hot-reload watcher started (30s mtime poll)");
        }
    }

    // load at startup. We watch the file mtime;
    // on change we re-read and atomically swap the term list via ArcSwap.
    {
        let state_terms = Arc::clone(&state);
        if let Some(path) = state_terms
            .live_cfg
            .load()
            .content_filter
            .extra_terms_file
            .clone()
        {
            let path = std::path::PathBuf::from(path);
            tokio::spawn(async move {
                let mut last_mtime = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
                tick.tick().await;
                loop {
                    tick.tick().await;
                    let mtime = match std::fs::metadata(&path).and_then(|m| m.modified()) {
                        Ok(t) => t,
                        // File missing/unreadable (e.g. mid atomic-rename) —
                        // keep the current term list, retry next tick.
                        Err(_) => continue,
                    };
                    if Some(mtime) != last_mtime {
                        match load_terms_file_off(&path).await {
                            Ok(terms) => {
                                let n = terms.len();
                                state_terms.filter.reload_extra_terms(terms);
                                last_mtime = Some(mtime);
                                info!(count = n, path = %path.display(),
                                      "L4 CSAM extra terms hot-reloaded");
                            }
                            Err(e) => warn!(error = %e,
                                "L4 terms reload failed; keeping current list"),
                        }
                    }
                }
            });
            info!("L4 extra-terms hot-reload watcher started (30s mtime poll)");
        }
    }

    // Hot-reload of the Layer 1 jargon file — same mechanism as L4. Operator
    // edits the jargon list and it takes effect within the poll interval, no
    // restart. Absent file ⇒ no watcher (L1 stays inactive).
    {
        let state_jargon = Arc::clone(&state);
        if let Some(path) = state_jargon
            .live_cfg
            .load()
            .content_filter
            .jargon_terms_file
            .clone()
        {
            let path = std::path::PathBuf::from(path);
            tokio::spawn(async move {
                let mut last_mtime = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
                tick.tick().await;
                loop {
                    tick.tick().await;
                    let mtime = match std::fs::metadata(&path).and_then(|m| m.modified()) {
                        Ok(t) => t,
                        Err(_) => continue,
                    };
                    if Some(mtime) != last_mtime {
                        match load_terms_file_off(&path).await {
                            Ok(terms) => {
                                let n = terms.len();
                                state_jargon.filter.reload_jargon_terms(terms);
                                last_mtime = Some(mtime);
                                info!(count = n, path = %path.display(),
                                      "L1 jargon terms hot-reloaded");
                            }
                            Err(e) => warn!(error = %e,
                                "L1 jargon reload failed; keeping current list"),
                        }
                    }
                }
            });
            info!("L1 jargon hot-reload watcher started (30s mtime poll)");
        }
    }

    // Hot-reload of the Layer 3 hash blocklist(s). The operator edits any file
    // in `hash_banlist` (e.g. /etc/ed2k-server/hash_banlist.txt) and the new
    // hashes take effect within the poll interval — NO restart (v0.9.46+).
    // We watch the max mtime across all configured files; on change we re-read
    // ALL of them, union, and atomically swap via ArcSwap. (Whitelist is still
    // load-at-startup — it changes rarely and is an FP-override, not a leak.)
    {
        let state_bl = Arc::clone(&state);
        let paths: Vec<std::path::PathBuf> = state_bl
            .live_cfg
            .load()
            .content_filter
            .hash_banlist
            .iter()
            .map(std::path::PathBuf::from)
            .collect();
        if !paths.is_empty() {
            tokio::spawn(async move {
                let max_mtime = |ps: &[std::path::PathBuf]| -> Option<std::time::SystemTime> {
                    ps.iter()
                        .filter_map(|p| std::fs::metadata(p).and_then(|m| m.modified()).ok())
                        .max()
                };
                let mut last_mtime = max_mtime(&paths);
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
                tick.tick().await;
                loop {
                    tick.tick().await;
                    let mtime = match max_mtime(&paths) {
                        Some(t) => t,
                        None => continue, // all files unreadable right now; retry
                    };
                    if Some(mtime) != last_mtime {
                        // Re-read and union every configured blocklist file.
                        let mut all: Vec<[u8; 16]> = Vec::new();
                        let mut ok = true;
                        for p in &paths {
                            match load_hash_file_off(p).await {
                                Ok(h) => all.extend(h),
                                Err(e) => {
                                    warn!(path = %p.display(), error = %e,
                                        "L3 blocklist reload: file read failed; keeping current list");
                                    ok = false;
                                    break;
                                }
                            }
                        }
                        if ok {
                            let n = all.len();
                            state_bl.filter.reload_hash_blocklist(all);
                            last_mtime = Some(mtime);
                            info!(count = n, "L3 hash blocklist hot-reloaded");
                        }
                    }
                }
            });
            info!("L3 hash-blocklist hot-reload watcher started (30s mtime poll)");
        }
    }

    // Same mtime watcher for the Layer 5 poisoned-index lists. A separate task
    // rather than a second path set inside the block above: the two lists are
    // curated on different rhythms (the poison list grows whenever a decoy swarm
    // is spotted), and one file's mtime must not force a re-read of the other —
    // hash_banlist.txt is the far larger file.
    {
        let state_pz = Arc::clone(&state);
        let paths: Vec<std::path::PathBuf> = state_pz
            .live_cfg
            .load()
            .content_filter
            .hash_filter
            .iter()
            .map(std::path::PathBuf::from)
            .collect();
        if !paths.is_empty() {
            tokio::spawn(async move {
                let max_mtime = |ps: &[std::path::PathBuf]| -> Option<std::time::SystemTime> {
                    ps.iter()
                        .filter_map(|p| std::fs::metadata(p).and_then(|m| m.modified()).ok())
                        .max()
                };
                let mut last_mtime = max_mtime(&paths);
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
                tick.tick().await;
                loop {
                    tick.tick().await;
                    let mtime = match max_mtime(&paths) {
                        Some(t) => t,
                        None => continue, // all files unreadable right now; retry
                    };
                    if Some(mtime) != last_mtime {
                        let mut all: Vec<[u8; 16]> = Vec::new();
                        let mut ok = true;
                        for p in &paths {
                            match load_hash_file_off(p).await {
                                Ok(h) => all.extend(h),
                                Err(e) => {
                                    warn!(path = %p.display(), error = %e,
                                        "L5 hash_filter reload: file read failed; keeping current list");
                                    ok = false;
                                    break;
                                }
                            }
                        }
                        if ok {
                            let n = all.len();
                            state_pz.filter.reload_hash_filter(all);
                            last_mtime = Some(mtime);
                            info!(count = n, "L5 hash_filter list hot-reloaded");
                        }
                    }
                }
            });
            info!("L5 hash_filter hot-reload watcher started (30s mtime poll)");
        }
    }

    // Same mtime watcher for the false-positive whitelist.
    //
    // Its own task rather than a branch in the blocklist watcher: the whitelist
    // is a single optional file on a different edit rhythm, and it is the list an
    // operator touches when something legal is being blocked right now — it must
    // not wait on the mtime of a file with hundreds of thousands of lines.
    {
        let state_wl = Arc::clone(&state);
        let path = state_wl
            .live_cfg
            .load()
            .content_filter
            .whitelist_hashes_file
            .as_ref()
            .map(std::path::PathBuf::from);
        if let Some(path) = path {
            tokio::spawn(async move {
                let mtime =
                    |p: &std::path::Path| std::fs::metadata(p).and_then(|m| m.modified()).ok();
                let mut last_mtime = mtime(&path);
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
                tick.tick().await;
                loop {
                    tick.tick().await;
                    let now = match mtime(&path) {
                        Some(t) => t,
                        None => continue, // unreadable right now; retry next tick
                    };
                    if Some(now) != last_mtime {
                        match load_hash_file_off(&path).await {
                            Ok(h) => {
                                let n = h.len();
                                // An empty file is applied as written: clearing the
                                // list is how an override gets retracted. A failed
                                // READ is different and keeps the current list —
                                // hence the match rather than unwrap_or_default.
                                state_wl.filter.reload_hash_whitelist(h);
                                last_mtime = Some(now);
                                info!(count = n, "hash whitelist hot-reloaded");
                            }
                            Err(e) => warn!(path = %path.display(), error = %e,
                                "whitelist reload: file read failed; keeping current list"),
                        }
                    }
                }
            });
            info!("hash-whitelist hot-reload watcher started (30s mtime poll)");
        }
    }

    // Periodic server_list verification probe. Every 60 seconds, pick up to N
    // entries that haven't been verified yet and send them a plain 0x96
    // GLOBSERVSTATREQ. Real eD2k servers reply with 0x97 (handle_pingreply
    // marks them verified). Clients ignore — they will be evicted by the
    // cleanup task after the 10-minute grace period.
    {
        let state_probe = Arc::clone(&state);
        let udp_sock_probe = Arc::clone(&udp_socket);
        tokio::spawn(async move {
            const PROBE_BATCH: usize = 50; // probe up to 50 unverified entries per minute
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
            tick.tick().await;
            loop {
                tick.tick().await;
                let list_snapshot: Vec<std::net::SocketAddrV4> = {
                    let list = state_probe.server_list.read().await;
                    list.iter().copied().collect()
                };
                let mut probed = 0usize;
                for addr in list_snapshot {
                    if probed >= PROBE_BATCH {
                        break;
                    }
                    // Skip a server already verified, by ip:port: a second
                    // server on an already-verified IP still needs its own probe,
                    // or it is never verified (and never handed out) at all.
                    if state_probe.verified_sockets.contains_key(&addr)
                        || state_probe.seed_server_keys.contains_key(&addr)
                    {
                        continue;
                    }
                    let ip = *addr.ip();
                    // Build a plain 0x96 GLOBSERVSTATREQ: e3 96 + 4-byte random challenge
                    // (using 0x55AA prefix as eMule does — but we don't actually need
                    // server-probe semantics here, just any valid 0x96).
                    let challenge: u32 = 0x55AA_0000 | (rand_u16_simple() as u32);
                    let mut pkt = vec![0xE3u8, 0x96];
                    pkt.extend_from_slice(&challenge.to_le_bytes());
                    // UDP port for eD2k server probes is TCP+4. We have the addr's TCP
                    // port; send to TCP+4. But we don't know seed's UDP port from just
                    // the server_list entry — try addr.port()+4 (Lugdunum/eMule convention).
                    let udp_port = addr.port().wrapping_add(4);
                    let dst = std::net::SocketAddr::V4(std::net::SocketAddrV4::new(ip, udp_port));
                    if udp_sock_probe.send_to(&pkt, dst).await.is_ok() {
                        probed += 1;
                    }
                }
                if probed > 0 {
                    info!(
                        probed,
                        "verification probe: sent 0x96 to unverified server_list entries"
                    );
                }
            }
        });
        info!("server_list verification probe started (60s interval, 50/batch)");
    }

    // Peer self-descriptions for the admin Peers tab. Each listed server is
    // asked, at most once an hour, for its name and description (UDP 0xA2)
    // and its user/file counts (0x96), on UDP TCP+4 from the main socket; the
    // replies (0xA3, 0x97) are recorded by the UDP handlers into
    // state.peer_info. A short challenge without the 0x55AA marker asks for
    // the plain 0x97 only, so this never touches the gossip ServerKeys.
    // Cost: two small datagrams per peer per hour.
    {
        let state_pi = Arc::clone(&state);
        let sock_pi = Arc::clone(&udp_socket);
        tokio::spawn(async move {
            const BATCH: usize = 50;
            const REASK: std::time::Duration = std::time::Duration::from_secs(3600);
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
            tick.tick().await;
            tokio::time::sleep(std::time::Duration::from_secs(20)).await;
            loop {
                let list: Vec<std::net::SocketAddrV4> =
                    state_pi.server_list.read().await.iter().copied().collect();
                let listed: std::collections::HashSet<_> = list.iter().copied().collect();
                // Peers that left the list take their entry with them.
                state_pi.peer_info.retain(|k, _| listed.contains(k));
                let now = std::time::Instant::now();
                let mut due: Vec<(Option<std::time::Instant>, std::net::SocketAddrV4)> = list
                    .iter()
                    .map(|a| (state_pi.peer_info.get(a).and_then(|e| e.asked_at), *a))
                    .filter(|(at, _)| at.map_or(true, |t| now.duration_since(t) >= REASK))
                    .collect();
                // Never asked first, then the longest ago.
                due.sort_by_key(|(at, _)| *at);
                for (_, addr) in due.into_iter().take(BATCH) {
                    let r = rand_u16_simple() as u32;
                    let desc_challenge = (r << 16) | 0xF0FF;
                    state_pi.peer_info.entry(addr).or_default().desc_challenge = desc_challenge;
                    if let Some(mut e) = state_pi.peer_info.get_mut(&addr) {
                        e.asked_at = Some(now);
                    }
                    let dst = std::net::SocketAddr::V4(std::net::SocketAddrV4::new(
                        *addr.ip(),
                        addr.port().wrapping_add(4),
                    ));
                    let mut a2 = vec![0xE3u8, 0xA2];
                    a2.extend_from_slice(&desc_challenge.to_le_bytes());
                    let mut ping = vec![0xE3u8, 0x96];
                    ping.extend_from_slice(&(0x1234_0000 | r).to_le_bytes());
                    let _ = sock_pi.send_to(&a2, dst).await;
                    let _ = sock_pi.send_to(&ping, dst).await;
                }
                tick.tick().await;
            }
        });
    }

    // ServerKey for every listed peer, not only the seeds. The gossip
    // handshake runs with the configured seeds; any other peer's key used to
    // arrive only when that peer gossiped with us on its own schedule, so
    // after a restart many stayed "pending" (and without max users) for
    // hours. Each minute, up to 16 listed peers without a key get the same
    // OBF ping the seeds get (to TCP+12, from an ephemeral port); one that
    // does not answer is tried again after 10 minutes. The reply carries the
    // key and the peer's limits; the round trip is its ping.
    {
        let state_k = Arc::clone(&state);
        tokio::spawn(async move {
            const BATCH: usize = 16;
            const RETRY: std::time::Duration = std::time::Duration::from_secs(600);
            let mut tried: std::collections::HashMap<std::net::SocketAddrV4, std::time::Instant> =
                std::collections::HashMap::new();
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
            loop {
                tick.tick().await;
                let list: Vec<std::net::SocketAddrV4> =
                    state_k.server_list.read().await.iter().copied().collect();
                tried.retain(|a, t| t.elapsed() < RETRY && list.contains(a));
                let due: Vec<std::net::SocketAddrV4> = list
                    .into_iter()
                    .filter(|a| !state_k.seed_server_keys.contains_key(a) && !tried.contains_key(a))
                    .take(BATCH)
                    .collect();
                let mut jobs = tokio::task::JoinSet::new();
                for addr in due {
                    tried.insert(addr, std::time::Instant::now());
                    jobs.spawn(async move {
                        let r = ed2k_server::server::obf_ping::ping_and_handshake(
                            *addr.ip(),
                            addr.port(),
                            std::time::Duration::from_secs(5),
                        )
                        .await;
                        (addr, r)
                    });
                }
                while let Some(done) = jobs.join_next().await {
                    let Ok((addr, Ok(r))) = done else { continue };
                    if let Some(key) = r.server_key {
                        if state_k.seed_server_keys.insert(addr, key).is_none() {
                            info!(peer = %addr, server_key = format!("0x{key:08x}"),
                                  "learned peer ServerKey (OBF ping)");
                        }
                        state_k
                            .verified_sockets
                            .insert(addr, std::time::Instant::now());
                        if let Some(reply) = &r.reply {
                            state_k.note_peer_stats(addr, reply, r.rtt_ms);
                        }
                    }
                }
            }
        });
    }

    // server.met from the peer list ([server_met], issue: Lugdunum's
    // autoservlist). Verified peers with a known ServerKey, minus the
    // configured exclusions, this server first. The first file is written
    // ten minutes after start, once the gossip handshakes have run.
    {
        let state_sm = Arc::clone(&state);
        tokio::spawn(async move {
            use ed2k_server::server::server_met;
            let mut warned_excludes: Option<Vec<String>> = None;
            tokio::time::sleep(std::time::Duration::from_secs(600)).await;
            loop {
                let cfg = state_sm.live_cfg.load_full();
                let sm = &cfg.server_met;
                if !sm.path.trim().is_empty() {
                    let (_, bad) = server_met::parse_excludes(&sm.exclude);
                    if !bad.is_empty() && warned_excludes.as_ref() != Some(&sm.exclude) {
                        warn!(entries = ?bad, "server_met.exclude: entries that are not an address, a range or ip:port are ignored");
                    }
                    warned_excludes = Some(sm.exclude.clone());
                    match server_met::collect(&state_sm).await {
                        None => warn!("server.met not written: no peer is verified with a known ServerKey and non-zero users/files; the previous file stays"),
                        Some(entries) => {
                            let bytes = server_met::build(&entries);
                            let dest = server_met::target(&sm.path);
                            let d2 = dest.clone();
                            match tokio::task::spawn_blocking(move || server_met::write_atomic(&d2, &bytes)).await {
                                Ok(Ok(())) => info!(path = %dest.display(), servers = entries.len(), "server.met written"),
                                Ok(Err(e)) => warn!(path = %dest.display(), error = %e, "server.met write failed"),
                                Err(e) => warn!(error = %e, "server.met write task failed"),
                            }
                        }
                    }
                }
                let every = cfg.server_met.interval_secs.max(60);
                tokio::time::sleep(std::time::Duration::from_secs(every)).await;
            }
        });
    }

    // Helper for the probe task — tiny xorshift since we don't need crypto-grade randomness.
    fn rand_u16_simple() -> u16 {
        use std::cell::Cell;
        thread_local! {
            static S: Cell<u32> = Cell::new(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.subsec_nanos()).unwrap_or(0x12345678).wrapping_mul(0x9E3779B9));
        }
        S.with(|c| {
            let mut s = c.get();
            s ^= s << 13;
            s ^= s >> 17;
            s ^= s << 5;
            c.set(s);
            s as u16
        })
    }

    // SIGHUP → hot-reload content filter without restarting.
    // Usage on VPS: kill -HUP $(systemctl show -p MainPID ed2k-server | cut -d= -f2)
    // or:           systemctl kill -s HUP ed2k-server
    // The /api/reload web endpoint sets the same flag via reload_flag below.
    let reload_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    {
        use std::sync::atomic::Ordering;
        // SIGHUP handler needs a global slot — set up once.
        use once_cell::sync::OnceCell;
        static SIGHUP_FLAG: OnceCell<Arc<std::sync::atomic::AtomicBool>> = OnceCell::new();
        let _ = SIGHUP_FLAG.set(Arc::clone(&reload_flag));

        unsafe {
            libc::signal(libc::SIGHUP, {
                extern "C" fn handler(_: libc::c_int) {
                    if let Some(f) = SIGHUP_FLAG.get() {
                        f.store(true, Ordering::Relaxed);
                    }
                }
                handler as *const () as libc::sighandler_t
            });
        }

        let state_reload = Arc::clone(&state);
        let cfg_reload = Arc::clone(&cfg);
        let flag_reload = Arc::clone(&reload_flag);
        let admin_flag = Arc::clone(&admin_reload_flag);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                // Either SIGHUP or the admin /api/reload endpoint trips a reload.
                let sighup = flag_reload.swap(false, std::sync::atomic::Ordering::Relaxed);
                let webreq = admin_flag.swap(false, std::sync::atomic::Ordering::Relaxed);
                if !sighup && !webreq {
                    continue;
                }

                info!(
                    via_sighup = sighup,
                    via_web = webreq,
                    "reload triggered — reloading content filter"
                );

                // Reload hash blocklists — hot-swapped LIVE (L3 is an ArcSwap
                // since v0.9.46). Union all configured files, then swap. Uses
                // load_hash_file so ';' inline comments parse correctly.
                {
                    let mut all: Vec<[u8; 16]> = Vec::new();
                    let mut ok = true;
                    for path in &cfg_reload.content_filter.hash_banlist {
                        match load_hash_file_off(std::path::Path::new(path)).await {
                            Ok(h) => all.extend(h),
                            Err(e) => {
                                warn!(path, error = %e, "failed to reload hash blocklist");
                                ok = false;
                            }
                        }
                    }
                    if ok {
                        let n = all.len();
                        state_reload.filter.reload_hash_blocklist(all);
                        info!(count = n, "hash blocklist hot-reloaded (live)");
                    }
                }

                // Same for the Layer 5 poisoned-index lists.
                {
                    let mut all: Vec<[u8; 16]> = Vec::new();
                    let mut ok = true;
                    for path in &cfg_reload.content_filter.hash_filter {
                        match load_hash_file_off(std::path::Path::new(path)).await {
                            Ok(h) => all.extend(h),
                            Err(e) => {
                                warn!(path, error = %e, "failed to reload poison hash list");
                                ok = false;
                            }
                        }
                    }
                    if ok {
                        let n = all.len();
                        state_reload.filter.reload_hash_filter(all);
                        info!(count = n, "hash_filter list hot-reloaded (live)");
                    }
                }

                // Reload the Layer 2 vocabulary. The mtime watcher already picks
                // this up within 30 s; this path is for an operator who wants it
                // NOW, and for the case where the file was rejected earlier and
                // has since been fixed — the watcher will not retry a file whose
                // mtime it has already seen.
                if let Some(path) = &cfg_reload.content_filter.layer2_terms_file {
                    match read_to_string_off(path).await {
                        Ok(text) => {
                            match ed2k_server::filter::layer2_terms::Layer2Terms::parse(&text) {
                                Ok(terms) => {
                                    let n = terms.len();
                                    state_reload.filter.reload_layer2_terms(terms);
                                    info!(count = n, path, "L2 vocabulary hot-reloaded (live)");
                                }
                                Err(e) => error!(
                                    path, error = %e,
                                    "L2 vocabulary rejected; keeping current lists"
                                ),
                            }
                        }
                        Err(e) => warn!(path, error = %e, "failed to read L2 vocabulary"),
                    }
                }

                // Reload extra CSAM terms — hot-swapped LIVE into the running
                // filter (L4 is an ArcSwap). Both this path (SIGHUP /
                // /api/reload) and the standalone mtime watcher call
                // reload_extra_terms; either applies without a restart.
                if let Some(path) = &cfg_reload.content_filter.extra_terms_file {
                    match load_terms_file_off(std::path::Path::new(
                        path,
                    )).await {
                        Ok(terms) => {
                            let n = terms.len();
                            state_reload.filter.reload_extra_terms(terms);
                            info!(count = n, path, "extra CSAM terms hot-reloaded (live)");
                        }
                        Err(e) => warn!(path, error = %e, "failed to reload extra terms"),
                    }
                }

                // Reload L1 jargon list live, same as L4.
                if let Some(path) = &cfg_reload.content_filter.jargon_terms_file {
                    match load_terms_file_off(std::path::Path::new(
                        path,
                    )).await {
                        Ok(terms) => {
                            let n = terms.len();
                            state_reload.filter.reload_jargon_terms(terms);
                            info!(count = n, path, "L1 jargon terms hot-reloaded (live)");
                        }
                        Err(e) => warn!(path, error = %e, "failed to reload jargon terms"),
                    }
                }

                // Hash whitelist (false-positive overrides).
                if let Some(path) = &cfg_reload.content_filter.whitelist_hashes_file {
                    match load_hash_file_off(std::path::Path::new(
                        path,
                    )).await {
                        Ok(h) => {
                            let n = h.len();
                            state_reload.filter.reload_hash_whitelist(h);
                            info!(count = n, "hash whitelist hot-reloaded (live)");
                        }
                        Err(e) => {
                            warn!(path, error = %e,
                                "failed to reload hash whitelist; keeping current list")
                        }
                    }
                }

                info!("content filter reload: blocklist, poison list, whitelist and term lists applied live");

                // Hot-reload IP filter (guarding.p2p) — fully supported without restart.
                if !cfg_reload.storage.ipfilter_path.is_empty() {
                    use ed2k_server::filter::ipfilter::IpFilter;
                    let path = std::path::Path::new(&cfg_reload.storage.ipfilter_path);
                    // Parsed off the runtime (the file runs to hundreds of
                    // thousands of ranges); only the swap happens here.
                    let owned = path.to_path_buf();
                    let list = state_reload.bot_ipfilter_list.get().cloned().flatten();
                    let on = cfg_reload.bots.ipfilter_min_dropped > 0;
                    match tokio::task::spawn_blocking(move || {
                        // A replaced file (update service) gets the bots back,
                        // or loses them when the feature is off.
                        if let Some(l) = &list {
                            ed2k_server::server::bot_ipfilter::sync(&owned, l, on);
                        }
                        IpFilter::load(&owned)
                    })
                    .await
                    {
                        Ok(new_filter) => {
                            let ranges = new_filter.len();
                            state_reload.swap_ip_filter(new_filter).await;
                            info!(
                                ranges,
                                path = &cfg_reload.storage.ipfilter_path,
                                "IP filter reloaded"
                            );
                        }
                        Err(e) => warn!(error = %e, "IP filter reload failed; keeping current filter"),
                    }
                }

                // Hot-reload the country database.
                //
                // This was the ONE data file that loaded at startup and never
                // again — every other list was already reachable from this
                // handler. It did not matter while the file was updated by hand
                // during a maintenance window; with an update button in the UI
                // it does, because the operator would see "installed" and the
                // process would keep serving country stats from the old table
                // until the next restart.
                //
                // A failed load returns an empty database, which would silently
                // wipe the stats, so the swap only happens when the new table
                // actually has ranges.
                {
                    use ed2k_server::filter::geoip::{mmdb_path, CountryDb};
                    let mmdb = mmdb_path(
                        &cfg_reload.storage.geoip_mmdb_path,
                        &cfg_reload.storage.country_db_path,
                    );
                    let csv = cfg_reload.storage.country_db_path.clone();
                    let new_db = tokio::task::spawn_blocking(move || {
                        CountryDb::load(mmdb.as_deref(), std::path::Path::new(&csv))
                    })
                    .await
                    .unwrap_or_default();
                    if new_db.is_loaded() {
                        let what = new_db.describe();
                        *state_reload.country_db.write().await = new_db;
                        info!(db = %what, "GeoIP database reloaded");
                    } else if state_reload.country_db.read().await.is_loaded() {
                        warn!("GeoIP reload found no usable database; keeping the current one");
                    }
                }
            }
        });
    }

    // ─── Peer table export for the update service ───────────────────────────
    //
    // Periodically hands the update service the (IP, key) pairs of servers that
    // completed the obfuscated server-to-server handshake with us. Those peers
    // can then authenticate to it with a credential they ALREADY hold: the key
    // in this table is the number each of them derived from its own seckey and
    // OUR address, and sent us during that handshake. No registration step, no
    // new secret, nothing for the operator to copy.
    //
    // ⚠ WHAT THIS TABLE PROVES, AND WHAT IT DOES NOT. An entry means "this
    //   address runs eD2k server software and talked to us". That is all. The
    //   software is public and the handshake is automatic, so an entry appears
    //   without anybody deciding anything — including for a server somebody
    //   stood up an hour ago for the purpose. Treat the export as a list of
    //   CANDIDATES and keep an approval step on the service side; the ban list
    //   in particular is a working catalogue of material and must not be handed
    //   out to whoever can rent a VPS.
    {
        let ucfg = cfg.updates.clone();
        if ucfg.enabled && !ucfg.export_url.trim().is_empty() {
            let state_exp = Arc::clone(&state);
            let this_ip = cfg.server.this_ip.clone();
            let interval = std::time::Duration::from_secs(ucfg.export_interval_secs.max(60));
            tokio::spawn(async move {
                // A short delay first: at startup no peer has completed a
                // handshake yet, and pushing an empty table would look to the
                // service like every peer had gone away.
                tokio::time::sleep(std::time::Duration::from_secs(120)).await;
                loop {
                    let pairs: Vec<ed2k_server::updates::PeerPair> = state_exp
                        .seed_server_keys
                        .iter()
                        // One pair per server. Several servers behind one IP
                        // give several pairs with that IP, each with its own
                        // key; the update service keeps them all.
                        .map(|e| ed2k_server::updates::PeerPair {
                            ip: e.key().ip().to_string(),
                            key: format!("{:08x}", *e.value()),
                            verified_plain: state_exp.verified_sockets.contains_key(e.key()),
                        })
                        .collect();

                    if pairs.is_empty() {
                        // Never push an empty table: the service cannot tell
                        // "we know nobody" from "our gossip is broken", and the
                        // safe reading of an empty push is to revoke everyone.
                        tokio::time::sleep(interval).await;
                        continue;
                    }

                    let export = ed2k_server::updates::PeerExport {
                        reference_ip: this_ip.clone(),
                        generated_at: chrono::Utc::now().to_rfc3339(),
                        pairs,
                    };
                    let url = ucfg.export_url.clone();
                    let token = ucfg.export_token.clone();
                    let timeout = std::time::Duration::from_secs(ucfg.timeout_secs);
                    let res = tokio::task::spawn_blocking(move || {
                        ed2k_server::updates::push_peer_export(&url, &token, &export, timeout)
                    })
                    .await;
                    match res {
                        Ok(Ok(n)) => info!(pairs = n, "peer table exported to update service"),
                        Ok(Err(e)) => warn!(error = %e, "peer table export failed"),
                        Err(e) => warn!(error = %e, "peer table export task failed"),
                    }
                    tokio::time::sleep(interval).await;
                }
            });
            info!(
                url = %cfg.updates.export_url,
                every_secs = ucfg.export_interval_secs,
                "peer table export enabled"
            );
        }
    }

    // Server-to-server gossip using the main UDP socket (TCP+4).
    // Seed servers see requests from our real server port and can add us
    // to their peer lists — this is how Lugdunum gets discovered quickly.
    //
    // The seed list and this_ip are read from live_cfg inside the supervisor
    // below, not captured here, so both follow a config reload.
    {
        let configured_seeds = cfg.server.seed_servers.len();
        if configured_seeds > 0 {
            info!(
                seeds = configured_seeds,
                "starting gossip with seed servers"
            );
        }

        // Plain bootstrap + keepalive on TCP+4 channel, under a supervisor that
        // follows a hot-reloaded `server.seed_servers` list.
        //
        // The supervisor owns every seed loop, so it can stop one when the seed is
        // removed from the config. (Spawning the initial set separately and only
        // supervising later additions would not work: without the JoinHandle there
        // is no way to abort a startup loop, and a removed seed would keep running
        // until restart.) The first reconcile happens immediately — `interval`
        // fires its first tick right away — so startup behaviour is unchanged.
        //
        // Only the DIFFERENCE is acted on: untouched seeds keep their existing loop
        // and handshake state, so a config reload does not disturb working peers.
        {
            let state_seed = Arc::clone(&state);
            let sock_seed = Arc::clone(&udp_socket);
            let tcp_port = cfg.network.tcp_port;
            tokio::spawn(async move {
                use std::collections::{HashMap, HashSet};
                use std::net::{Ipv4Addr, SocketAddrV4};
                let mut running: HashMap<SocketAddrV4, tokio::task::JoinHandle<()>> =
                    HashMap::new();
                // Seeds whose loop gave up (never completed a handshake). They are
                // NOT restarted on the next tick — otherwise a permanently broken
                // peer would be retried every minute forever, which is the noise
                // this is meant to stop. They are reconsidered only when the
                // configured list actually changes (see `prev_desired`).
                let mut given_up: HashSet<SocketAddrV4> = HashSet::new();
                let mut prev_desired: HashSet<SocketAddrV4> = HashSet::new();
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
                loop {
                    tick.tick().await;

                    let live = state_seed.live_cfg.load();
                    let desired: HashSet<SocketAddrV4> = live
                        .server
                        .seed_servers
                        .iter()
                        .filter_map(|s| parse_seed(s))
                        .collect();
                    let our_ip_live: Ipv4Addr =
                        live.server.this_ip.parse().unwrap_or(Ipv4Addr::UNSPECIFIED);
                    drop(live);

                    // A REAL change to the configured list clears the give-up set:
                    // the operator has touched seed_servers, so every listed seed
                    // deserves a fresh attempt. Comparing sets (not just lengths)
                    // means the 60 s poll on its own never resets anything.
                    if desired != prev_desired {
                        if !given_up.is_empty() {
                            info!(
                                cleared = given_up.len(),
                                "gossip: seed list changed — retrying previously failed seeds"
                            );
                        }
                        given_up.clear();
                        prev_desired = desired.clone();
                    }

                    // Stop loops for seeds no longer listed, and note the ones that
                    // ended on their own (they exhausted their retries).
                    running.retain(|addr, handle| {
                        if !desired.contains(addr) {
                            handle.abort();
                            info!(seed = %addr, "gossip: seed removed from config — stopped");
                            false
                        } else if handle.is_finished() {
                            given_up.insert(*addr);
                            false
                        } else {
                            true
                        }
                    });

                    // Start loops for newly listed seeds.
                    for addr in desired {
                        if given_up.contains(&addr) {
                            continue;
                        }
                        if let std::collections::hash_map::Entry::Vacant(e) = running.entry(addr) {
                            let h = ed2k_server::server::gossip::spawn_seed(
                                addr,
                                Arc::clone(&state_seed),
                                our_ip_live,
                                tcp_port,
                                Arc::clone(&sock_seed),
                                seckey,
                            );
                            e.insert(h);
                            info!(seed = %addr, "gossip: seed loop started");
                        }
                    }
                }
            });
        }

        // Note: OBF ping is now performed inline by gossip's per-seed
        // handshake (gossip::seed_loop). The standalone obf_ping_loop was
        // retired because the OBF ping reply must arrive on the SAME
        // ephemeral socket that subsequently sends the obfuscated 0xA0+0xA4
        // gossip — splitting the work across two tasks broke that.
    }

    // admission (issue #25): sample pool saturation once a second for the
    // readiness report, and every 30 s forget per-source UDP budgets that have
    // been idle long enough to be full again.
    {
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
            let mut n: u32 = 0;
            loop {
                tick.tick().await;
                st.admission.sample();
                n = n.wrapping_add(1);
                if n % 30 == 0 {
                    st.admission.udp.sweep();
                }
            }
        });
    }

    // ─── Accept loop ────────────────────────────────────────────────────
    //
    // Two listeners, ONE handler. `serve_accepted` holds everything that used
    // to be inline here, and both families call it — so an IPv6 client goes
    // through byte-identical login, filtering, publication and idle handling.
    // Adding a second copy of this code was the obvious way to add IPv6 and the
    // wrong one: the content filter runs inside `handle_connection`, and a
    // parallel path is exactly how a layer quietly stops being applied to half
    // the traffic.
    loop {
        let accepted = match listener6.as_ref() {
            Some(l6) => tokio::select! {
                r = listener.accept() => r,
                r = l6.accept() => r,
            },
            None => listener.accept().await,
        };
        match accepted {
            Ok((stream, peer)) => {
                // Enable TCP keepalive on the accepted socket. NAT-T LowID
                // sources are silent on TCP for long stretches (they only share
                // files — no searches, no source requests, no downloads through
                // the server link). A consumer/provider NAT drops an idle TCP
                // mapping after a few minutes, but the OS only discovers the
                // dead socket when it next tries to send and the retransmits
                // finally time out (~13-30 min with default tcp_retries2) —
                // surfacing as "frame error: Connection timed out (os error
                // 110)". During that window the client is silently unreachable
                // yet still listed, so its shared files vanish from search even
                // though the client thinks it is connected. Kernel-level TCP
                // keepalive probes both keep the NAT mapping warm AND detect a
                // genuinely dead peer in ~2 min instead of ~18. The UDP NAT-T
                // keepalive cannot do this — it keeps the UDP mapping alive, not
                // the separate TCP mapping the server index entry rides on.
                {
                    use socket2::{SockRef, TcpKeepalive};
                    // TCP keepalive tuned to tolerate a TEMPORARY NAT outage
                    // without evicting a live client, while still reaping a
                    // genuinely dead socket promptly.
                    //
                    // Timeline: first probe after 60s of TCP silence, then a
                    // probe every 30s, giving up after 8 unanswered probes:
                    //   60 + 30*8 = 300s = 5 minutes of tolerance.
                    //
                    // Why 5 minutes: a NAT-T LowID peer behind a weak consumer
                    // NAT (the 168.x client) saturates its UDP path during a
                    // download; the overloaded NAT then briefly stops forwarding
                    // the TCP keepalive probes, so they go unanswered for a
                    // minute or two even though the client is perfectly alive.
                    // The previous 140s budget (interval=20,retries=4) tripped
                    // mid-download and dropped it. 300s rides through the burst.
                    // Lugdunum survives the same client by never probing at all
                    // (purely reactive on epoll EPOLLERR/EPOLLHUP), so it simply
                    // never notices the transient outage — we approximate that
                    // forgiveness by probing gently instead of not at all, which
                    // keeps our ability to detect a truly dead socket.
                    //
                    // Why not longer: a dead socket is removed in 5 min, so even
                    // a flood of stale sessions drains far faster than it builds;
                    // the application idle timeout (idle_after = 900s, refreshed
                    // by the 0x9F UDP keepalive) is the slower backstop for a
                    // peer that has gone fully dark on both TCP and UDP.
                    let ka = TcpKeepalive::new()
                        .with_time(std::time::Duration::from_secs(60))
                        .with_interval(std::time::Duration::from_secs(30));
                    #[cfg(any(
                        target_os = "linux",
                        target_os = "android",
                        target_os = "freebsd",
                        target_os = "netbsd",
                        target_os = "macos",
                        target_os = "ios",
                    ))]
                    let ka = ka.with_retries(8);
                    let sref = SockRef::from(&stream);
                    if let Err(e) = sref.set_tcp_keepalive(&ka) {
                        tracing::debug!(ip = %peer.ip(), error = %e,
                            "failed to enable TCP keepalive on client socket");
                    }
                    // TCP_USER_TIMEOUT: give up on a connection whose sent data
                    // has gone unacknowledged for as long as keepalive tolerates
                    // silence (the 5 minutes above). Without it the kernel kept
                    // retransmitting for ~15 minutes (tcp_retries2), and the
                    // session behind it stayed open as long.
                    //
                    // The case that showed it: a client behind a firewall that
                    // drops an eD2k flow a few seconds after login. The client
                    // reconnects every ~22 s; every abandoned connection kept
                    // retransmitting the server's welcome frames, and one client
                    // held 27 sockets. With this the kernel aborts each one after
                    // 5 minutes and the task ends.
                    //
                    // Equal to the keepalive budget on purpose: with keepalive
                    // on, this timeout also decides when unanswered probes kill
                    // the connection, so a shorter value would cut the 5-minute
                    // tolerance that keeps clients behind overloaded NATs.
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    if let Err(e) = sref.set_tcp_user_timeout(Some(TCP_USER_TIMEOUT)) {
                        tracing::debug!(ip = %peer.ip(), error = %e,
                            "failed to set TCP_USER_TIMEOUT on client socket");
                    }
                }
                let cfg = Arc::clone(&cfg);
                let state = Arc::clone(&state);
                // Normalise an IPv4-mapped IPv6 address (::ffff:a.b.c.d) to a
                // plain IPv4 one.
                //
                // ⚠ NOT cosmetic. Everything downstream keys on this address:
                //   the source records handed to peers, the ban list, the bot
                //   detector, the per-IP rate limits, the HighID probe. A legacy
                //   IPv4 peer arriving on a dual-stack listener must be
                //   indistinguishable from one arriving on the IPv4 listener, or
                //   it gets a second identity and every one of those bookkeeping
                //   structures counts it twice.
                let peer = normalize_peer(peer);
                // limits.max_clients_per_ip (live). Checked before any work is
                // spent on the connection: no task, no handshake. The slot moves
                // into the task and is released when the task ends, however it
                // ends.
                let per_ip = state.live_cfg.load().limits.max_clients_per_ip;
                let Some(ip_slot) = state.try_acquire_ip_slot(peer.ip(), per_ip) else {
                    *state
                        .block_stats
                        .entry("max_connections_per_ip".to_string())
                        .or_insert(0) += 1;
                    if let Some(sup) = ed2k_server::health::throttle().allow(
                        peer.ip(),
                        "max_connections_per_ip",
                        ed2k_server::health::SUPPRESS_WINDOW,
                    ) {
                        warn!(ip = %peer.ip(), limit = per_ip, suppressed = sup,
                              "connection refused — too many connections from this IP");
                    }
                    drop(stream);
                    continue;
                };
                // admission (issue #25): a server-wide bound on open sockets
                // and on sockets still in setup/login, however the load is
                // spread across addresses. Taken before a task exists; when
                // either pool is full the socket is closed at once — no
                // unauthenticated connection waits in a queue.
                // The IP filter first: a blocked address must not occupy a
                // pending-login slot for the whole setup timeout.
                if let std::net::IpAddr::V4(v4) = peer.ip() {
                    if state.ip_filter.read().await.is_blocked(v4) {
                        *state.block_stats.entry("ipfilter".to_string()).or_insert(0) += 1;
                        drop(stream);
                        continue;
                    }
                }
                let mut permits = None;
                let adm = &state.admission;
                let refused = match adm.open_tcp.try_take() {
                    None => Some("admission_open_tcp"),
                    Some(open) => match adm.try_pending(peer.ip()) {
                        Err(key) => Some(key),
                        Ok(pending) => {
                            permits = Some((open, pending));
                            None
                        }
                    },
                };
                if let Some(key) = refused {
                    *state.block_stats.entry(key.to_string()).or_insert(0) += 1;
                    if let Some(sup) = ed2k_server::health::throttle().allow(
                        peer.ip(),
                        key,
                        ed2k_server::health::SUPPRESS_WINDOW,
                    ) {
                        warn!(ip = %peer.ip(), ceiling = key, suppressed = sup,
                              "connection refused — admission ceiling reached");
                    }
                    drop(stream);
                    continue;
                }
                let (open_permit, pending_permit) = permits.take().expect("set above");
                // Counted for /api/memsize: live connection tasks, and the size
                // of one task's future (per-client memory for the whole session).
                let task_gauge = ConnTaskGauge::new(Arc::clone(&state));
                let sizes = Arc::clone(&state);
                let task = async move {
                    let _task_gauge = task_gauge;
                    let _ip_slot = ip_slot;
                    let _open_permit = open_permit;
                    // Bound the setup phase (TCP accept → obfuscation
                    // handshake → first frame). Without this, make_stream's
                    // read_exact() blocks forever on a silent peer (port
                    // scanner, half-open TCP). After 12 hours of accumulation
                    // the runtime drowns in stuck tasks — observed as gradual
                    // CPU climb to 100% and unresponsive admin UI.
                    //
                    // 5 seconds is generous: a legitimate client completes
                    // DH handshake in tens of milliseconds. handle_connection
                    // has its own login + idle timeouts for the post-setup
                    // phase.
                    let setup_timeout = std::time::Duration::from_secs(5);
                    let crypt_stream = match tokio::time::timeout(
                        setup_timeout,
                        make_stream(stream, cfg.network.support_crypt),
                    )
                    .await
                    {
                        Ok(Ok(s)) => s,
                        Ok(Err(e)) => {
                            tracing::debug!(ip = %peer.ip(), error = %e,
                                "stream setup failed");
                            return;
                        }
                        Err(_) => {
                            tracing::debug!(ip = %peer.ip(),
                                "setup timed out — silent peer or stuck handshake");
                            return;
                        }
                    };
                    if let Err(e) = handle_admitted_connection(
                        cfg,
                        state,
                        crypt_stream,
                        peer,
                        Some(pending_permit),
                    )
                    .await
                    {
                        tracing::debug!(ip = %peer.ip(), error = %e, "connection ended");
                    }
                };
                sizes.conn_task_bytes.store(
                    std::mem::size_of_val(&task) as u64,
                    std::sync::atomic::Ordering::Relaxed,
                );
                tokio::spawn(task);
            }
            Err(e) => {
                // Out of descriptors (or kernel memory): the pending connection
                // stays in the listen queue, so the next accept() fails again at
                // once. Retrying immediately turned that into a busy loop — one
                // core at 100% and no client admitted, which is what a server at
                // the default 1024-descriptor limit showed at ~900-1000 clients.
                // Pause so the loop yields while sockets close, as servers
                // usually do on EMFILE.
                let exhausted = matches!(
                    e.raw_os_error(),
                    Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
                );
                let key = if exhausted { "accept_exhausted" } else { "accept_failed" };
                if let Some(sup) = ed2k_server::health::throttle().allow(
                    std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                    key,
                    std::time::Duration::from_secs(60),
                ) {
                    if exhausted {
                        error!(error = %e, suppressed = sup,
                            "accept failed: out of file descriptors — raise LimitNOFILE \
                             (see contrib/ed2k-server.service); pausing accepts briefly");
                    } else {
                        error!(error = %e, suppressed = sup, "accept failed");
                    }
                }
                if exhausted {
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            }
        }
    }
}

/// Set the soft open-files limit to the hard limit.
///
/// Every client is a socket. The usual soft limit is 1024 — what a service
/// gets when its unit has no LimitNOFILE, or a server started from a shell,
/// screen or a container — and it runs out at roughly 900-1000 clients, below
/// any configured max_clients. The hard limit is normally far higher (524288
/// under current systemd), and raising the soft limit up to it needs no
/// privilege, so the server does it itself. An explicit LimitNOFILE still
/// decides: it sets both limits.
fn raise_fd_limit() {
    let mut rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit/setrlimit read and write only the struct we pass.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } != 0 {
        return;
    }
    // An "unlimited" hard limit is not a valid soft value for NOFILE (the
    // kernel caps it at fs.nr_open); 1M is the usual nr_open default.
    let target = if rl.rlim_max == libc::RLIM_INFINITY {
        1 << 20
    } else {
        rl.rlim_max
    };
    if rl.rlim_cur >= target {
        return;
    }
    let before = rl.rlim_cur;
    rl.rlim_cur = target;
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &rl) } == 0 {
        #[allow(clippy::unnecessary_cast)] // rlim_t's width differs by platform
        let (before, after) = (before as u64, target as u64);
        info!(before, after, "raised the open-files limit to the hard limit");
    }
}

// ── File loads off the runtime ──────────────────────────────────────────────
//
// The hot-reload watchers and the SIGHUP / /api/reload path run as tasks on the
// runtime. Reading and parsing a list there (a hash list of 130k lines, the IP
// filter) stalled every connection for its duration at the default single
// worker thread. These run the same loaders on the blocking pool; the swap
// into the filter stays where it was, so what is applied, and when a failed
// read keeps the current list, is unchanged.

async fn load_hash_file_off(p: &std::path::Path) -> std::io::Result<Vec<[u8; 16]>> {
    let p = p.to_path_buf();
    tokio::task::spawn_blocking(move || ed2k_server::filter::ContentFilter::load_hash_file(&p))
        .await
        .unwrap_or_else(|e| Err(std::io::Error::other(e.to_string())))
}

async fn load_terms_file_off(p: &std::path::Path) -> std::io::Result<Vec<String>> {
    let p = p.to_path_buf();
    tokio::task::spawn_blocking(move || ed2k_server::filter::ContentFilter::load_terms_file(&p))
        .await
        .unwrap_or_else(|e| Err(std::io::Error::other(e.to_string())))
}

async fn read_to_string_off(p: impl AsRef<std::path::Path>) -> std::io::Result<String> {
    let p = p.as_ref().to_path_buf();
    tokio::task::spawn_blocking(move || std::fs::read_to_string(&p))
        .await
        .unwrap_or_else(|e| Err(std::io::Error::other(e.to_string())))
}

/// Counts a live connection task in `ServerState::conn_tasks` for as long as it
/// exists (created before the spawn, dropped with the task's future).
struct ConnTaskGauge(Arc<ed2k_server::state::ServerState>);

impl ConnTaskGauge {
    fn new(state: Arc<ed2k_server::state::ServerState>) -> Self {
        state.conn_tasks.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Self(state)
    }
}

impl Drop for ConnTaskGauge {
    fn drop(&mut self) {
        self.0.conn_tasks.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Unacknowledged-data limit for client sockets (TCP_USER_TIMEOUT). Matches the
/// keepalive tolerance set at accept: 60 s + 8 probes x 30 s.
#[cfg(any(target_os = "linux", target_os = "android"))]
const TCP_USER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);
