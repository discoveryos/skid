//! cli.rs — the hand-rolled argument parser and every `skid` subcommand.
//!
//! The parser is an explicit state machine over `OsString`s (no `clap`):
//!
//! ```text
//!   Normal --(long/short)--> FlagSeen --value--> Normal
//!                          \--needs value--> ExpectValue --> Normal
//! ```
//!
//! It understands `--flag`, `--flag=value`, `--flag value`, clustered short
//! flags (`-qv`), `--` end-of-options, and reports precise usage errors
//! (`unknown flag`, `missing value`, ...) instead of panicking.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::index::{self, IndexView};
use crate::build;
use crate::linker::{self, PlanEntry};
use crate::lockfile::Lockfile;
use crate::manifest::Manifest;
use crate::manifests;
use crate::net::HttpClient;
use crate::semver::Platform;
use crate::skdp;
use crate::solver::{self, SolveError, SolveErrorKind, SolveOptions};
use crate::store::Store;
use crate::ui::{self, Ui};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

// ===========================================================================
// Commands + options
// ===========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cmd {
    Help,
    Version,
    Init,
    Install,
    Remove,
    Sync,
    Update,
    Gc,
    IndexBuild,
    IndexVerify,
    Pack,
    Unlock,
    Doctor,
    Tree,
    Why,
    List,
    Demo,
    Search,
    UpdateIndex,
    Upgrade,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Args {
    pub cmd: Cmd,
    pub positional: Vec<String>,
    pub manifest: Option<PathBuf>,
    pub dir: Option<PathBuf>,
    pub index: Option<PathBuf>,
    pub output: Option<PathBuf>,
    pub registry: Option<String>,
    pub store: Option<PathBuf>,
    pub env: Option<PathBuf>,
    /// manifests checkout (`--manifests`).
    pub manifests: Option<PathBuf>,
    /// system install prefix (`--prefix`, default `/opt/skid`).
    pub prefix: Option<PathBuf>,
    pub offline: bool,
    pub locked: bool,
    pub frozen: bool,
    pub include_dev: bool,
    pub include_build: bool,
    pub features: Vec<String>,
    pub no_default_features: bool,
    pub target: Option<String>,
    pub json: bool,
    pub dry_run: bool,
    /// `upgrade --check`: report, do not install.
    pub check: bool,
    pub quiet: bool,
    pub verbose: bool,
}

impl Default for Args {
    fn default() -> Self {
        Args {
            cmd: Cmd::Help,
            positional: Vec::new(),
            manifest: None,
            dir: None,
            index: None,
            output: None,
            registry: None,
            store: None,
            env: None,
            manifests: None,
            prefix: None,
            offline: false,
            locked: false,
            frozen: false,
            include_dev: false,
            include_build: false,
            features: Vec::new(),
            no_default_features: false,
            target: None,
            json: false,
            dry_run: false,
            check: false,
            quiet: false,
            verbose: false,
        }
    }
}

impl Args {
    /// Every positional after the subcommand name.
    fn pos(&self, from: usize) -> &[String] {
        if self.positional.len() > from {
            &self.positional[from..]
        } else {
            &[]
        }
    }
}

// ===========================================================================
// Parser
// ===========================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum State {
    /// Reading tokens normally.
    Normal,
    /// Previous token was a flag that requires a value.
    ExpectValue(&'static str),
    /// After `--`: everything is positional.
    Trailing,
}

/// Flags that consume the next token as their value.
const VALUE_FLAGS: &[(&str, &'static str)] = &[
    ("--manifest", "manifest"),
    ("-m", "manifest"),
    ("--index", "index"),
    ("--output", "output"),
    ("-o", "output"),
    ("--registry", "registry"),
    ("--store", "store"),
    ("--env", "env"),
    ("--manifests", "manifests"),
    ("--prefix", "prefix"),
    ("--features", "features"),
    ("--target", "target"),
    ("-C", "dir"),
];

/// Parse an argv tail (program name already removed).
pub fn parse_args<I: IntoIterator<Item = OsString>>(items: I) -> Result<Args, String> {
    let tokens: Vec<String> = items
        .into_iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();

    let mut args = Args::default();
    let mut state = State::Normal;
    let mut cmd_seen = false;

    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i].clone();
        i += 1;

        match state {
            State::ExpectValue(flag) => {
                set_value(&mut args, flag, &tok)?;
                state = State::Normal;
                continue;
            }
            State::Trailing => {
                args.positional.push(tok);
                continue;
            }
            State::Normal => {}
        }

        if tok == "--" {
            state = State::Trailing;
            continue;
        }

        // Long flags, possibly `--k=v`.
        if let Some(body) = tok.strip_prefix("--") {
            let (name, inline) = match body.split_once('=') {
                Some((n, v)) => (format!("--{n}"), Some(v.to_string())),
                None => (tok.clone(), None),
            };
            if let Some((flag, _)) = VALUE_FLAGS.iter().find(|(f, _)| *f == name) {
                match inline {
                    Some(v) => set_value(&mut args, flag, &v)?,
                    None => state = State::ExpectValue(flag),
                }
                continue;
            }
            match name.as_str() {
                "--help" => args.cmd = Cmd::Help,
                "--version" => args.cmd = Cmd::Version,
                "--offline" => args.offline = true,
                "--locked" => args.locked = true,
                "--frozen" => args.frozen = true,
                "--include-dev" => args.include_dev = true,
                "--include-build" => args.include_build = true,
                "--no-default-features" => args.no_default_features = true,
                "--json" => args.json = true,
                "--dry-run" => args.dry_run = true,
                "--check" => args.check = true,
                "--quiet" | "-q" => args.quiet = true,
                "--verbose" => args.verbose = true,
                other => return Err(format!("unknown flag '{other}' (try `skid --help`)")),
            }
            continue;
        }

        // Short flags (clustered): -qv, -m value handled by VALUE_FLAGS.
        if tok.len() > 1 && tok.starts_with('-') {
            let chars: Vec<char> = tok[1..].chars().collect();
            let mut ci = 0;
            while ci < chars.len() {
                let flag = format!("-{}", chars[ci]);
                if let Some((f, _)) = VALUE_FLAGS.iter().find(|(x, _)| *x == flag) {
                    // rest of the cluster is the value, else next token
                    let rest: String = chars[ci + 1..].iter().collect();
                    if rest.is_empty() {
                        state = State::ExpectValue(f);
                    } else {
                        set_value(&mut args, f, &rest)?;
                    }
                    break;
                }
                match chars[ci] {
                    'h' => args.cmd = Cmd::Help,
                    'V' => args.cmd = Cmd::Version,
                    'q' => args.quiet = true,
                    'v' => args.verbose = true,
                    'y' => {} // accepted: confirm-everything is the default
                    c => return Err(format!("unknown flag '-{c}' (try `skid --help`)")),
                }
                ci += 1;
            }
            continue;
        }

        // First bare word selects the subcommand.
        if !cmd_seen {
            args.cmd = command_from_name(&tok)
                .ok_or_else(|| format!("unknown command '{tok}' (try `skid --help`)"))?;
            cmd_seen = true;
        } else {
            args.positional.push(tok);
        }
    }

    if let State::ExpectValue(flag) = state {
        return Err(format!("flag '{flag}' requires a value"));
    }
    Ok(args)
}

fn command_from_name(name: &str) -> Option<Cmd> {
    Some(match name {
        "help" | "--help" | "-h" => Cmd::Help,
        "version" | "--version" | "-V" => Cmd::Version,
        "init" => Cmd::Init,
        "install" | "i" => Cmd::Install,
        "remove" | "rm" | "uninstall" => Cmd::Remove,
        "sync" => Cmd::Sync,
        "update" | "up" => Cmd::Update,
        "upgrade" | "self-update" | "selfupdate" => Cmd::Upgrade,
        "gc" | "garbage-collect" => Cmd::Gc,
        "index" => Cmd::IndexBuild, // refined below by subcommand
        "pack" => Cmd::Pack,
        "unlock" => Cmd::Unlock,
        "doctor" => Cmd::Doctor,
        "tree" => Cmd::Tree,
        "why" => Cmd::Why,
        "list" | "ls" => Cmd::List,
        "demo" => Cmd::Demo,
        "search" | "find" => Cmd::Search,
        "update-index" | "refresh" => Cmd::UpdateIndex,
        _ => return None,
    })
}

fn set_value(args: &mut Args, flag: &str, value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("flag '{flag}' requires a value"));
    }
    match flag {
        "--manifest" | "-m" => args.manifest = Some(PathBuf::from(value)),
        "-C" => args.dir = Some(PathBuf::from(value)),
        "--index" => args.index = Some(PathBuf::from(value)),
        "--output" | "-o" => args.output = Some(PathBuf::from(value)),
        "--registry" => args.registry = Some(value.to_string()),
        "--store" => args.store = Some(PathBuf::from(value)),
        "--env" => args.env = Some(PathBuf::from(value)),
        "--manifests" => args.manifests = Some(PathBuf::from(value)),
        "--prefix" => args.prefix = Some(PathBuf::from(value)),
        "--target" => args.target = Some(value.to_string()),
        "--features" => {
            for f in value.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                if !args.features.iter().any(|x| x == f) {
                    args.features.push(f.to_string());
                }
            }
        }
        other => return Err(format!("flag '{other}' does not take a value")),
    }
    Ok(())
}

// ===========================================================================
// Entry point
// ===========================================================================

pub fn run<I: IntoIterator<Item = OsString>>(items: I) -> ExitCode {
    let mut items: Vec<OsString> = items.into_iter().collect();
    if !items.is_empty() {
        items.remove(0); // program name
    }

    let mut args = match parse_args(items) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            eprintln!("\n{}", USAGE);
            return ExitCode::from(2);
        }
    };

    // `index build` / `index verify` / `index update` are subcommands of `index`.
    if args.cmd == Cmd::IndexBuild {
        match args.positional.first().map(String::as_str) {
            Some("verify") => {
                args.cmd = Cmd::IndexVerify;
                args.positional.remove(0);
            }
            Some("update") => {
                args.cmd = Cmd::UpdateIndex;
                args.positional.remove(0);
            }
            Some("build") => {
                args.positional.remove(0);
            }
            _ => {}
        }
    }

    if args.cmd == Cmd::Help {
        print!("{}", USAGE);
        return ExitCode::SUCCESS;
    }
    if args.cmd == Cmd::Version {
        println!("skid {VERSION}");
        return ExitCode::SUCCESS;
    }

    let ui = Ui::new(args.quiet, args.verbose);
    let result = dispatch(&args, &ui);
    ui.clear_progress();

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            ui.error(&e);
            ExitCode::FAILURE
        }
    }
}

fn dispatch(args: &Args, ui: &Ui) -> Result<(), String> {
    match args.cmd {
        Cmd::Help | Cmd::Version => Ok(()),
        Cmd::Init => cmd_init(args, ui),
        Cmd::Install => cmd_install(args, ui),
        Cmd::Remove => cmd_remove(args, ui),
        Cmd::Sync => cmd_sync(args, ui),
        Cmd::Update => cmd_update(args, ui),
        Cmd::Gc => cmd_gc(args, ui),
        Cmd::IndexBuild => cmd_index_build(args, ui),
        Cmd::IndexVerify => cmd_index_verify(args, ui),
        Cmd::Pack => cmd_pack(args, ui),
        Cmd::Unlock => cmd_unlock(args, ui),
        Cmd::Doctor => cmd_doctor(args, ui),
        Cmd::Tree => cmd_tree(args, ui),
        Cmd::Why => cmd_why(args, ui),
        Cmd::List => cmd_list(args, ui),
        Cmd::Demo => cmd_demo(args, ui),
        Cmd::Search => cmd_search(args, ui),
        Cmd::UpdateIndex => cmd_update_index(args, ui),
        Cmd::Upgrade => cmd_upgrade(args, ui),
    }
}

const USAGE: &str = "\
skid — a system package manager for Linux

USAGE:
    skid <command> [options] [args]

COMMANDS:
    init                create a starter pkg.toml
    install <pkg>…      update index, resolve and install system-wide (sudo)
    install             resolve, fetch and materialize ./env (alias: i)
    remove <pkg>        drop a dependency from pkg.toml and reinstall
    search <term>       search the manifests repository
    update-index        git pull the manifests and rebuild the index
    upgrade [--check]   replace this skid with the newest published release
    sync                reinstall exactly what pkg.lock says
    update              re-resolve and refresh pkg.lock
    gc [--dry-run]      garbage-collect the content-addressed store
    index build <dir>   build the binary index from manifests or a registry
    index verify        validate the index file in place
    index update        alias for update-index
    pack <dir> [-o f]   pack a directory into .skdp / .tar / .tar.gz
    unlock              remove pkg.lock (re-resolve on next install)
    doctor              diagnose store, index, env and filesystem
    tree                print the resolved dependency tree
    why <pkg>           explain why a package is in the graph
    list                list packages materialized in the environment
    demo [dir]          generate a self-contained demo registry + project

OPTIONS:
    -m, --manifest <f>  manifest path (default: ./pkg.toml)
    -C <dir>            change directory first
    --index <f>         binary index path (or $SKID_INDEX)
    --registry <url>    registry base URL (or manifest [skid].registry)
    --store <dir>       CAS root (or $SKID_CACHE, default ~/.cache/skid)
    --env <dir>         environment directory (or $SKID_ENV, default ./env)
    --offline           never touch the network
    --check             with upgrade: report the newest version only
    --locked            fail if pkg.lock is missing or out of date
    --frozen            like --locked, and never rewrite pkg.lock
    --features <a,b>    extra root features
    --no-default-features
    --include-dev       solve [dev-dependencies] too
    --include-build     solve [build-dependencies] too
    --target <triple>   resolve for another platform
    --json              machine-readable output where supported
    --dry-run           plan only; change nothing
    -q, --quiet         minimal output
    -v, --verbose       debug output
    -h, --help          this text
    -V, --version       print version
";

// ===========================================================================
// Shared plumbing
// ===========================================================================

fn workspace(args: &Args) -> PathBuf {
    args.dir.clone().unwrap_or_else(|| PathBuf::from("."))
}

/// The manifest path: `-m` wins, else `<workspace>/pkg.toml`.
fn manifest_path(args: &Args) -> PathBuf {
    match &args.manifest {
        Some(p) => {
            if p.is_absolute() {
                p.clone()
            } else {
                workspace(args).join(p)
            }
        }
        None => workspace(args).join("pkg.toml"),
    }
}

fn lock_path(args: &Args) -> PathBuf {
    manifest_path(args).with_file_name("pkg.lock")
}

fn store_root(args: &Args) -> Result<Store, String> {
    match &args.store {
        Some(p) => Store::open(&p).map_err(|e| format!("store {}: {e}", p.display())),
        None => {
            if let Some(p) = std::env::var_os("SKID_CACHE") {
                return Store::open(Path::new(&p))
                    .map_err(|e| format!("store {}: {e}", PathBuf::from(p).display()));
            }
            Store::open_default().map_err(|e| format!("open store: {e}"))
        }
    }
}

fn env_dir(args: &Args) -> PathBuf {
    if let Some(p) = &args.env {
        return p.clone();
    }
    if let Some(p) = std::env::var_os("SKID_ENV") {
        return PathBuf::from(p);
    }
    workspace(args).join("env")
}

fn load_manifest(args: &Args) -> Result<(PathBuf, Manifest), String> {
    let path = manifest_path(args);
    if !path.is_file() {
        return Err(format!(
            "no manifest at {} (run `skid init`)",
            path.display()
        ));
    }
    let m = Manifest::load(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok((path, m))
}

/// Resolve the index file location: flag > env > manifest > store default.
fn index_path(args: &Args, m: &Manifest, store: &Store) -> PathBuf {
    if let Some(p) = &args.index {
        return p.clone();
    }
    if let Some(p) = std::env::var_os("SKID_INDEX") {
        return PathBuf::from(p);
    }
    if let Some(p) = &m.index {
        let pb = PathBuf::from(p);
        if pb.is_absolute() {
            return pb;
        }
        return workspace(args).join(pb);
    }
    store.root().join("index.skididx")
}

fn open_index(path: &Path) -> Result<IndexView, String> {
    if !path.is_file() {
        return Err(format!(
            "index not found at {} — run `skid index build <registry-dir>` or pass --index",
            path.display()
        ));
    }
    IndexView::open(path)
}

fn solve_options(args: &Args) -> SolveOptions {
    let platform = match &args.target {
        Some(t) => Platform::from_triple(t),
        None => Platform::host(),
    };
    SolveOptions {
        platform,
        include_dev: args.include_dev,
        include_build: args.include_build,
        features: args.features.clone(),
        default_features: !args.no_default_features,
    }
}

fn report_solve_error(e: SolveError) -> String {
    let mut out = String::new();
    match &e.kind {
        SolveErrorKind::Conflict { reason } => {
            out.push_str(&format!("cannot resolve dependencies: {reason}"));
        }
        other => out.push_str(&format!("cannot resolve dependencies: {other:?}")),
    }
    if e.chain.len() > 1 {
        out.push_str("\n  conflict chain:");
        for link in &e.chain {
            out.push_str(&format!("\n    {link}"));
        }
    }
    out
}

fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

// ===========================================================================
// Archive fetching
// ===========================================================================

/// Make sure the archive for `url`/`sha` is available locally, returning the
/// path to read the package from (inside the CAS when the checksum is known).
/// Download over TLS.
///
/// A zero-dependency crate cannot ship a TLS stack, and writing one would be
/// a security liability, so skid leans on `curl`/`wget` for HTTPS exactly the
/// way the index clone leans on `git`. Plain `http://` still uses the
/// built-in client.
fn fetch_https(url: &str) -> Result<Vec<u8>, String> {
    let attempts: [(&str, Vec<&str>); 2] = [
        ("curl", vec!["-fsSL", "--connect-timeout", "20", url]),
        ("wget", vec!["-qO-", "--timeout=20", url]),
    ];
    let mut last = String::new();
    let mut seen_tool = false;
    for (prog, args) in attempts {
        match std::process::Command::new(prog).args(&args).output() {
            Err(_) => continue, // not installed, try the next one
            Ok(out) => {
                seen_tool = true;
                if out.status.success() {
                    return Ok(out.stdout);
                }
                let err = String::from_utf8_lossy(&out.stderr);
                last = if err.trim().is_empty() {
                    format!("{prog}: exit {}", out.status)
                } else {
                    format!("{prog}: {}", err.trim())
                };
            }
        }
    }
    if seen_tool {
        Err(format!("fetch {url}: {last}"))
    } else {
        Err(format!(
            "fetch {url}: https:// needs `curl` or `wget` on PATH (skid does not bundle TLS)"
        ))
    }
}

/// A metapackage: `depends on` a stack, ships no artifact of its own and
/// has nothing to compile — `base-system`, `wayland-desktop`. There is
/// nothing to fetch, so the install records the group and moves on.
fn is_group(entries: &[manifests::Entry], name: &str) -> bool {
    entries
        .iter()
        .find(|e| e.name.eq_ignore_ascii_case(name))
        .map(|e| {
            !e.skoml.depends.is_empty()
                && e.skoml.release.is_none()
                && build::real_steps(&e.skoml.build).is_empty()
        })
        .unwrap_or(false)
}

fn ensure_archive(
    ui: &Ui,
    store: &Store,
    offline: bool,
    url: &str,
    sha: &str,
    label: &str,
) -> Result<(PathBuf, String), String> {
    let want_cas = is_sha256(sha);
    if want_cas && store.has_archive(sha) {
        return Ok((store.archive_path_for(sha), sha.to_string()));
    }
    if url.is_empty() {
        return Err(format!("{label}: registry entry has no download URL"));
    }

    let (bytes, local_path): (Option<Vec<u8>>, Option<PathBuf>) = if url.starts_with("http://") || url.starts_with("https://")
    {
        let cache = store.root().join("http");
        if offline {
            match crate::net::cache_get(&cache, url) {
                Some(b) => (Some(b), None),
                None => {
                    return Err(format!(
                        "--offline: {label} not in the HTTP cache ({url}); run once without --offline"
                    ))
                }
            }
        } else {
            match crate::net::cache_get(&cache, url) {
                Some(b) => (Some(b), None),
                None => {
                    let body = if url.starts_with("https://") {
                        ui.debug(&format!("GET {url} (via curl/wget)"));
                        fetch_https(url)?
                    } else {
                        let mut client = HttpClient::new();
                        ui.debug(&format!("GET {url}"));
                        let resp = client
                            .get(url)
                            .map_err(|e| format!("fetch {url}: {e}"))?;
                        if !resp.is_success() {
                            return Err(format!(
                                "fetch {url}: HTTP {} {}",
                                resp.status, resp.reason
                            ));
                        }
                        resp.body
                    };
                    crate::net::cache_put(&cache, url, &body)
                        .map_err(|e| format!("cache {url}: {e}"))?;
                    (Some(body), None)
                }
            }
        }
    } else if url.contains("://") {
        return Err(format!(
            "{label}: unsupported URL scheme in '{url}' (http:// and https:// only)"
        ));
    } else {
        // Local filesystem path (demo / air-gapped registries).
        let p = PathBuf::from(url);
        if !p.is_file() {
            if offline {
                return Err(format!("--offline: archive missing at {}", p.display()));
            }
            return Err(format!("archive not found at {}", p.display()));
        }
        (None, Some(p))
    };

    // Stage a copy so the source (registry checkout) is never moved away.
    let tmp = store
        .root()
        .join("tmp")
        .join(format!("dl-{}-{}", std::process::id(), label.replace('/', "_")));
    let _ = std::fs::remove_file(&tmp);
    match (bytes, local_path) {
        (Some(b), _) => {
            std::fs::write(&tmp, b).map_err(|e| format!("write {}: {e}", tmp.display()))?;
        }
        (None, Some(src)) => {
            std::fs::copy(&src, &tmp).map_err(|e| format!("copy {}: {e}", src.display()))?;
        }
        (None, None) => unreachable!(),
    }

    if !want_cas {
        // No trusted checksum: keep the staged copy but skip CAS insertion.
        return Ok((tmp, String::new()));
    }

    match store.insert_archive(sha, &tmp) {
        Ok(p) => Ok((p, sha.to_string())),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(format!(
                "{label}: archive failed checksum verification: {e}"
            ))
        }
    }
}

// ===========================================================================
// Commands
// ===========================================================================

fn cmd_init(args: &Args, ui: &Ui) -> Result<(), String> {
    let path = manifest_path(args);
    if path.exists() {
        return Err(format!("{} already exists", path.display()));
    }
    let name = path
        .parent()
        .and_then(|p| p.file_name())
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "project".to_string());
    let safe: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' })
        .collect();

    let template = format!(
        "[package]\nname = \"{safe}\"\nversion = \"0.1.0\"\ndescription = \"\"\nlicense = \"MIT\"\n\n[dependencies]\n\n# registry = \"http://localhost:8000\"\n# index = \"~/.cache/skid/index.skididx\"\n\n[features]\n"
    );
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    std::fs::write(&path, template).map_err(|e| format!("write {}: {e}", path.display()))?;
    ui.success(&format!("created {}", path.display()));
    ui.info("edit [dependencies] then run `skid install`");
    Ok(())
}

/// Shared install core: solve -> lock -> fetch -> materialize.
fn install_pipeline(args: &Args, ui: &Ui, relock: bool) -> Result<(), String> {
    let (manifest_file, m) = load_manifest(args)?;
    let store = store_root(args)?;
    let idx_path = index_path(args, &m, &store);

    ui.step(&format!("reading index {}", idx_path.display()));
    let index = open_index(&idx_path)?;

    let opts = solve_options(args);

    let lock_file = lock_path(args);
    let lock = if relock || !lock_file.is_file() {
        ui.step("resolving dependencies");
        let solve_start = std::time::Instant::now();
        let res = solver::solve(&index, &m, &opts).map_err(report_solve_error)?;
        ui.debug(&format!(
            "solved {} package(s) in {} ms ({} decisions, {} backtracks, {} conflicts, {} nogoods, {} candidates inspected, {} replays)",
            res.packages.len(),
            solve_start.elapsed().as_micros() as f64 / 1000.0,
            res.stats.decisions,
            res.stats.backtracks,
            res.stats.conflicts,
            res.stats.nogoods,
            res.stats.candidates_inspected,
            res.stats.replays,
        ));
        let lock = Lockfile::from_resolution(&index, &m.name, &m.version, &res);
        if args.frozen && lock_file.is_file() {
            let old = Lockfile::read(&lock_file).map_err(|e| format!("{}: {e}", lock_file.display()))?;
            let diff = old.diff(&res);
            if !diff.is_empty() {
                return Err(format!(
                    "--frozen: pkg.lock is out of date:\n  {}",
                    diff.join("\n  ")
                ));
            }
        }
        if !args.frozen && !args.dry_run {
            lock.write(&manifest_file.with_file_name("pkg.lock"))
                .map_err(|e| format!("write lockfile: {e}"))?;
            ui.success(&format!("wrote {}", lock_file.display()));
        }
        lock
    } else {
        ui.step("using existing pkg.lock");
        let lock = Lockfile::read(&lock_file)
            .map_err(|e| format!("{}: {e}", lock_file.display()))?;
        if args.locked || args.frozen {
            // Verify the lock still matches the manifest's requirements.
            let res = solver::solve(&index, &m, &opts).map_err(report_solve_error)?;
            let diff = lock.diff(&res);
            if !diff.is_empty() {
                return Err(format!(
                    "--locked: pkg.lock disagrees with the manifest:\n  {}",
                    diff.join("\n  ")
                ));
            }
        }
        lock
    };

    if args.dry_run {
        ui.heading("dry run — would install:");
        for p in &lock.packages {
            ui.line(&format!("  {}@{}", p.name, p.version));
        }
        return Ok(());
    }


    let env = env_dir(args);
    if lock.packages.is_empty() && !env.exists() {
        ui.success("nothing to install (no dependencies)");
        return Ok(());
    }

    // --- fetch ---------------------------------------------------------
    ui.step(&format!("fetching {} package(s)", lock.packages.len()));
    let mut plan: Vec<PlanEntry> = Vec::new();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut archive_hashes: BTreeSet<String> = BTreeSet::new();
    let total = lock.packages.len();
    let mut fetched_bytes: u64 = 0;
    for (i, p) in lock.packages.iter().enumerate() {
        if !seen.insert((p.name.clone(), p.version.clone())) {
            continue;
        }
        let label = format!("{}@{}", p.name, p.version);
        if !ui.quiet {
            ui.progress_stage(i, total, &format!("fetch {label}"), fetched_bytes);
        }
        let (path, sha) = ensure_archive(ui, &store, args.offline, &p.url, &p.sha256, &label)?;
        fetched_bytes += std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if is_sha256(&sha) {
            archive_hashes.insert(sha.clone());
        }
        let sha = if sha.is_empty() {
            // Untrusted entry: compute the real digest for CAS dedup.
            crate::codec::sha256_file(&path)
                .map(|d| crate::codec::hex(&d))
                .map_err(|e| format!("{label}: {e}"))?
        } else {
            sha
        };
        plan.extend(
            linker::plan_package(&store, &path, &p.name, &p.version, &sha)
                .map_err(|e| format!("unpack {label}: {e}"))?,
        );
    }
    if !ui.quiet {
        ui.progress_stage(total, total, "fetch complete", fetched_bytes);
        ui.progress_done();
    }

    // --- materialize ---------------------------------------------------
    ui.step(&format!(
        "materializing {} file(s) into {}",
        plan.len(),
        env.display()
    ));
    let meta = format!(
        "root = \"{}\"\nroot_version = \"{}\"\nlock = \"{}\"\n",
        m.name,
        m.version,
        lock_file.display()
    );
    let on_plan = |done: usize, tot: usize, bytes: u64| {
        let name = plan.get(done.saturating_sub(1)).map(|e| e.env_rel.as_str());
        ui.progress_stage(done, tot, name.unwrap_or("write"), bytes);
    };
    let report = linker::materialize(&store, &env, &plan, &meta, Some(&on_plan))
        .map_err(|e| format!("materialize {}: {e}", env.display()))?;
    if !ui.quiet {
        ui.progress_done();
    }

    let mut hashes: BTreeSet<String> = plan.iter().map(|e| e.hash.clone()).collect();
    // Archives stay alive as long as an environment needs them, otherwise
    // `gc` would evict them and break the next `--offline` sync.
    hashes.extend(archive_hashes);
    store
        .register_env(&env, &hashes)
        .map_err(|e| format!("register env: {e}"))?;

    let bytes: u64 = plan.iter().map(|e| e.size).sum();
    ui.success(&format!(
        "installed {} package(s), {} file(s), {} in {}ms",
        lock.packages.len(),
        report.files,
        ui::human_bytes(bytes),
        ui.elapsed().as_millis()
    ));
    ui.info(&format!("environment: {}", env.display()));
    ui.info(&format!(
        "binaries: {}",
        env.join("bin").display()
    ));
    let _ = manifest_file;
    Ok(())
}

fn cmd_install(args: &Args, ui: &Ui) -> Result<(), String> {
    // `skid install <pkg>…` is the system-wide path (apt/apk style).
    // Bare `skid install` keeps the project-local ./env behaviour.
    if !args.pos(0).is_empty() {
        return system_install(args, ui);
    }
    install_pipeline(args, ui, false)
}

/// Can we create `dir` and drop a file in it right now?
fn dir_writable(dir: &Path) -> bool {
    if std::fs::create_dir_all(dir).is_err() {
        return false;
    }
    let probe = dir.join(format!(".skid-probe-{}", std::process::id()));
    match std::fs::write(&probe, b"") {
        Ok(()) => {
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// System installs land in `/opt/skid` and `/usr/local/bin`, which are not
/// writable by unprivileged users — so re-exec under `sudo` once, with a
/// guard env var to prevent a loop. An explicit `--prefix` is taken as a
/// user-local install and never triggers sudo.
fn ensure_sudo(prefix: &Path, bindir: &Path) -> Result<bool, String> {
    if dir_writable(prefix) && dir_writable(bindir) {
        return Ok(false); // already privileged, or a user-local prefix
    }
    if std::env::var_os("SKID_SUDO").is_some() {
        return Err(format!(
            "permission denied writing {} (re-run with sudo)",
            prefix.display()
        ));
    }
    let exe = std::env::current_exe().map_err(|e| format!("locate binary: {e}"))?;
    ui_step_sudo();
    let st = std::process::Command::new("sudo")
        .arg("-E")
        .arg(&exe)
        .args(std::env::args_os().skip(1))
        .env("SKID_SUDO", "1")
        .status()
        .map_err(|e| format!("sudo: {e} (installing to {} needs root)", prefix.display()))?;
    if st.success() {
        std::process::exit(0);
    }
    std::process::exit(st.code().unwrap_or(1));
    #[allow(unreachable_code)]
    Ok(true)
}

fn ui_step_sudo() {
    eprintln!("→ elevated privileges required (sudo)");
}

/// Where a system install lands: `(prefix, bindir)`.
///
/// An explicit `--prefix` is a user-local install — binaries go inside it,
/// so no sudo is needed. The default system prefix links into
/// `/usr/local/bin`, like apt does.
fn target_layout(args: &Args) -> (PathBuf, PathBuf) {
    let prefix = args
        .prefix
        .clone()
        .unwrap_or_else(|| PathBuf::from("/opt/skid"));
    let bindir = match &args.prefix {
        Some(_) => prefix.join("bin"),
        None => PathBuf::from("/usr/local/bin"),
    };
    (prefix, bindir)
}

/// Every file under `dir` as `(path, size)`, sorted for stable progress.
/// Expand `{dep:NAME}` to the installed directory of package `NAME` under
/// `prefix` — how a build recipe reaches its dependencies' headers and
/// libraries: `CPPFLAGS=-I{dep:ncurses}/include`.
fn expand_dep_dirs(step: &str, prefix: &Path) -> Result<String, String> {
    let mut out = step.to_string();
    while let Some(i) = out.find("{dep:") {
        let rest = &out[i + 5..];
        let Some(j) = rest.find('}') else {
            return Err(format!("unclosed `{{dep:` in {step:?}"));
        };
        let name = &rest[..j];
        let dir = installed_dirs(prefix, name)
            .into_iter()
            .next()
            .ok_or_else(|| {
                format!("{{dep:{name}}}: package '{name}' is not installed under {}", prefix.display())
            })?;
        out.replace_range(i..i + 5 + j + 1, &dir.display().to_string());
    }
    Ok(out)
}

/// Written into a package tree once its build has finished (or when it has
/// nothing to build). Its absence means "unfinished": either never built,
/// or cut short before a resume point could be recorded.
const BUILT_MARKER: &str = ".skid-built";
const BUILT_STAMP: &str = "skid-built v1\n";

/// What goes into that marker: the stamp, plus the recipe that produced it.
///
/// Recording the recipe is what lets a later manifest change take effect.
/// A manifest that shipped without its `make install` step installs nothing
/// and links nothing; fixing it must rebuild the tree, not build on top of a
/// tree that never ran the new step.
fn built_body(steps: &[String]) -> String {
    let mut out = String::from(BUILT_STAMP);
    for step in steps {
        out.push_str("step ");
        out.push_str(&crate::build::escape(step));
        out.push('\n');
    }
    out
}

/// Does this tree's marker describe a build of `steps`?
///
/// A marker with no `step` lines was written by an older skid that did not
/// record recipes. Nothing is known about how such a tree was built, so it
/// does not match: the tree is cleared and laid down again rather than
/// trusted, which is the whole point of writing the recipe down.
fn marker_matches(dir: &Path, steps: &[String]) -> bool {
    let Ok(text) = std::fs::read_to_string(dir.join(BUILT_MARKER)) else {
        return false;
    };
    if !text.starts_with(BUILT_STAMP.trim_end()) {
        return false;
    }
    let recorded: Vec<String> = text
        .lines()
        .filter_map(|l| l.strip_prefix("step "))
        .map(crate::build::unescape)
        .collect();
    recorded == steps
}

/// Installed trees for `name` under `prefix`: `<name>` or `<name>-<version>`.
fn installed_dirs(prefix: &Path, name: &str) -> Vec<PathBuf> {
    let key = format!("{name}-");
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(prefix) {
        for e in rd.flatten() {
            let f = e.file_name().to_string_lossy().into_owned();
            if e.path().is_dir() && (f == name || f.starts_with(&key)) {
                out.push(e.path());
            }
        }
    }
    out
}

fn walk_files(dir: &Path) -> Vec<(PathBuf, u64)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let Ok(md) = e.metadata() else {
                continue;
            };
            if md.is_dir() {
                stack.push(e.path());
            } else {
                out.push((e.path(), md.len()));
            }
        }
    }
    out.sort();
    out
}

/// `skid install <pkg>…` — update the index, find the package, install it
/// system-wide under `<prefix>/<name>-<version>` and link its main
/// executable into `/usr/local/bin`.
fn system_install(args: &Args, ui: &Ui) -> Result<(), String> {
    let wanted: Vec<String> = args.pos(0).to_vec();
    let store = store_root(args)?;
    let (prefix, bindir) = target_layout(args);

    // 1. sudo first — the rest of the run writes to system paths.
    let _reexeced = ensure_sudo(&prefix, &bindir)?;

    // 2. update the index from the manifests repo (unless told not to).
    let idx_path = if let Some(p) = &args.index {
        p.clone()
    } else if args.offline {
        store.root().join("index.skididx")
    } else {
        cmd_update_index(args, ui)?;
        match &args.index {
            Some(p) => p.clone(),
            None => store.root().join("index.skididx"),
        }
    };

    // 3. search the manifests so the user sees what was picked.
    let mroot = manifests::repo_dir(&args.manifests, store.root());
    if mroot.exists() {
        for w in &wanted {
            let name = w.split('@').next().unwrap_or(w);
            match manifests::find(&mroot, name)? {
                Some(e) => ui.step(&format!(
                    "found {} {} in {}",
                    e.name,
                    e.skoml.version.as_deref().unwrap_or("?"),
                    e.dir.display()
                )),
                None => return Err(format!("no package named '{name}' in the manifests")),
            }
        }
    }

    // 4. resolve: one synthetic root manifest depending on the wanted pkgs.
    let idx = open_index(&idx_path)?;
    let mut m = Manifest {
        name: "skid-system".to_string(),
        version: "0.0.0".to_string(),
        description: None,
        license: None,
        deps: Vec::new(),
        features: Vec::new(),
        registry: None,
        index: None,
    };
    for w in &wanted {
        let (name, req) = match w.split_once('@') {
            Some((n, r)) => (n.to_string(), r.to_string()),
            None => (w.clone(), "*".to_string()),
        };
        m.deps.push(crate::manifest::DepSpec {
            name,
            req,
            optional: false,
            features: Vec::new(),
            default_features: true,
            kind: crate::manifest::DepKind::Normal,
            marker: crate::semver::Marker::none(),
        });
    }
    ui.step("resolving dependencies");
    let res = solver::solve(&idx, &m, &solve_options(args)).map_err(report_solve_error)?;
    let lock = Lockfile::from_resolution(&idx, &m.name, &m.version, &res);
    if args.dry_run {
        ui.heading("dry run — would install:");
        for p in &lock.packages {
            ui.line(&format!("  {}@{}", p.name, p.version));
        }
        return Ok(());
    }

    // 4b. the manifests carry the build recipes — read them once, and make
    // sure every tool a recipe names exists on PATH before writing anything.
    let entries: Vec<manifests::Entry> = if mroot.exists() {
        manifests::walk(&mroot).unwrap_or_default()
    } else {
        Vec::new()
    };
    let mut missing: Vec<String> = Vec::new();
    for p in &lock.packages {
        let Some(e) = entries.iter().find(|e| e.name.eq_ignore_ascii_case(&p.name)) else {
            continue;
        };
        if build::real_steps(&e.skoml.build).is_empty() {
            continue;
        }
        for t in build::missing_tools(&e.skoml.requires) {
            if !missing.contains(&t) {
                missing.push(t);
            }
        }
    }
    if !missing.is_empty() {
        return Err(format!(
            "these packages build from source and need tools that are not on PATH: {} — install them first, then run `skid install` again",
            missing.join(", ")
        ));
    }

    // 5. fetch + plan.
    ui.step(&format!("fetching {} package(s)", lock.packages.len()));
    let mut plan: Vec<PlanEntry> = Vec::new();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut archive_hashes: BTreeSet<String> = BTreeSet::new();
    let mut fetched_bytes: u64 = 0;
    for (i, p) in lock.packages.iter().enumerate() {
        if !seen.insert((p.name.clone(), p.version.clone())) {
            continue;
        }
        let label = format!("{}@{}", p.name, p.version);
        if !ui.quiet {
            ui.progress_stage(i, lock.packages.len(), &format!("fetch {label}"), fetched_bytes);
        }
        if p.url.is_empty() {
            if !is_group(&entries, &p.name) {
                return Err(format!("{label}: registry entry has no download URL"));
            }
            // Lay down an empty, already-built tree so the group counts as
            // installed and the next run does not try to fetch it again.
            let dir = prefix.join(format!("{}-{}", p.name, p.version));
            if !dir.join(BUILT_MARKER).is_file() {
                std::fs::create_dir_all(&dir).map_err(|e| format!("{label}: {e}"))?;
                let _ = std::fs::write(dir.join(BUILT_MARKER), built_body(&[]));
                ui.debug(&format!("recorded group {label}"));
            }
            continue;
        }
        let (path, sha) = ensure_archive(ui, &store, args.offline, &p.url, &p.sha256, &label)?;
        fetched_bytes += std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if is_sha256(&sha) {
            archive_hashes.insert(sha.clone());
        }
        let sha = if sha.is_empty() {
            crate::codec::sha256_file(&path)
                .map(|d| crate::codec::hex(&d))
                .map_err(|e| format!("{label}: {e}"))?
        } else {
            sha
        };
        plan.extend(
            linker::plan_package(&store, &path, &p.name, &p.version, &sha)
                .map_err(|e| format!("unpack {label}: {e}"))?,
        );
    }
    if !ui.quiet {
        ui.progress_stage(
            lock.packages.len(),
            lock.packages.len(),
            "fetch complete",
            fetched_bytes,
        );
        ui.progress_done();
    }

    // A tree with no marker on it was left by a run that neither finished
    // nor got far enough to record a resume point. Building into it would
    // inherit that half state — ncurses' out-of-tree build, for one, chokes
    // on the generated sources an in-tree attempt left behind — so that one
    // package is cleared and laid down again.
    //
    // A tree whose marker records a *different* recipe is cleared for the
    // same reason: the manifest was fixed after the last install (htop
    // shipped no `make install`, so it built and linked nothing), and
    // trusting the marker would install on top of a build that never ran
    // the new steps. Trees whose marker matches are untouched — that is
    // what keeps installing one package from disturbing another.
    if !entries.is_empty() {
        for p in &lock.packages {
            let Some(e) = entries.iter().find(|e| e.name.eq_ignore_ascii_case(&p.name))
            else {
                continue; // no manifest for it: leave it alone
            };
            let dir = prefix.join(format!("{}-{}", p.name, p.version));
            if !dir.is_dir() {
                continue;
            }
            let marker = dir.join(BUILT_MARKER);
            let stale = marker.exists() && !marker_matches(&dir, &build::real_steps(&e.skoml.build));
            let unfinished = !marker.exists() && !dir.join(".skid-build").exists();
            if stale || unfinished {
                ui.debug(&format!(
                    "clearing {} tree {}",
                    if stale { "stale" } else { "unfinished" },
                    dir.display()
                ));
                let _ = std::fs::remove_dir_all(&dir);
            }
        }
    }

    // 6. materialize into the prefix (two-phase atomic commit).
    ui.step(&format!("installing to {}", prefix.display()));
    let meta = format!("root = \"skid-system\"\nroot_version = \"0.0.0\"\n");
    let on_plan = |done: usize, tot: usize, bytes: u64| {
        let name = plan.get(done.saturating_sub(1)).map(|e| e.env_rel.as_str());
        ui.progress_stage(done, tot, name.unwrap_or("write"), bytes);
    };
    let report = linker::materialize_with(&store, &prefix, &plan, &meta, Some(&on_plan), true)
        .map_err(|e| format!("install to {}: {e}", prefix.display()))?;
    if !ui.quiet {
        ui.progress_done();
    }

    // 6b. run each package's build recipe, then drop the sources the build
    // never touched — an installed package carries its program, not the
    // tree it was compiled from. A failed recipe stops here, with its
    // sources left in place for debugging.
    if entries.is_empty() && !lock.packages.is_empty() {
        ui.info("no manifests checkout — build recipes unavailable, skipping");
    }
    let arch = std::env::consts::ARCH;
    let libc = crate::skoml::libc();
    // Every step every package in the plan will run — dependencies first —
    // so the bar has its denominator before the first compile starts.
    let mut total_steps = 0usize;
    let mut counted: BTreeSet<String> = BTreeSet::new();
    for p in &lock.packages {
        if !counted.insert(p.name.clone()) {
            continue;
        }
        let Some(e) = entries.iter().find(|e| e.name.eq_ignore_ascii_case(&p.name)) else {
            continue;
        };
        if build::Progress::count(&e.skoml.build) == 0 {
            continue; // prebuilt: nothing to compile
        }
        let exact = prefix.join(format!("{}-{}", p.name, p.version));
        if exact.join(".skid-built").exists() {
            continue; // already built: not part of this transaction
        }
        if !exact.is_dir() && installed_dirs(&prefix, &p.name).is_empty() {
            continue;
        }
        total_steps += build::Progress::count(&e.skoml.build);
    }
    let mut progress = build::Progress::new(total_steps);
    let mut built = 0usize;
    let mut cleaned = 0usize;
    let mut built_dirs: Vec<(String, PathBuf)> = Vec::new();
    let mut seen_build: BTreeSet<String> = BTreeSet::new();
    for p in &lock.packages {
        if !seen_build.insert(p.name.clone()) {
            continue;
        }
        let Some(e) = entries.iter().find(|e| e.name.eq_ignore_ascii_case(&p.name)) else {
            continue;
        };
        let exact = prefix.join(format!("{}-{}", p.name, p.version));
        let dir = if exact.is_dir() {
            exact
        } else {
            match installed_dirs(&prefix, &p.name).into_iter().next() {
                Some(d) => d,
                None => continue,
            }
        };
        if dir.join(BUILT_MARKER).exists() {
            continue; // built by an earlier run
        }
        let raw = build::real_steps(&e.skoml.build);
        if raw.is_empty() {
            // A prebuilt has nothing to compile, but it is installed all
            // the same. Recording that stops the next run from clearing it
            // as an unfinished tree and laying it down again.
            let _ = std::fs::write(dir.join(BUILT_MARKER), built_body(&[]));
            continue;
        }
        let dir_str = dir.display().to_string();
        let steps: Vec<String> = raw
            .iter()
            .map(|s| e.skoml.expand(s, arch, libc, &dir_str))
            .map(|s| expand_dep_dirs(&s, &prefix))
            .collect::<Result<_, _>>()?;
        ui.step(&format!(
            "building {} {} ({} step(s))",
            p.name,
            p.version,
            steps.len()
        ));
        let started = std::time::Instant::now();
        // the recipe must be able to write its own tree: break the CAS
        // hardlinks first, or every `> file` fails with permission denied
        let unshared = build::unshare_tree(&dir)
            .map_err(|e| format!("prepare {} for building: {e}", dir.display()))?;
        if unshared > 0 {
            ui.debug(&format!("{p_name}: {unshared} file(s) unshared from the store", p_name = p.name));
        }
        let (resume_from, _) = build::resumed_from(&dir, &steps);
        let snap = build::snapshot(&dir).map_err(|e| format!("snapshot {}: {e}", dir.display()))?;
        build::run(ui, &p.name, &dir, &steps, Some(&mut progress))?;
        // A resumed build must not be swept against *this* run's snapshot:
        // the Makefiles and objects the skipped steps left look untouched
        // here, so the sweep would delete exactly what the remaining steps
        // still need. The next build from step one cleans them up.
        let mut gone = 0usize;
        if resume_from == 0 {
            gone = build::drop_untouched_sources(&dir, &snap)
                .map_err(|e| format!("clean {}: {e}", dir.display()))?;
            cleaned += gone;
        } else {
            ui.info(&format!("kept sources in {}: this build was resumed", p.name));
        }
        // The build is over: from here on the tree is installed, not in
        // progress, and a later run must build into it again only when the
        // package is removed and reinstalled.
        let _ = std::fs::write(dir.join(BUILT_MARKER), built_body(&raw));
        built += 1;
        built_dirs.push((p.name.clone(), dir));
        ui.debug(&format!(
            "{} built in {} ms, {} source file(s) removed",
            p.name,
            started.elapsed().as_millis(),
            gone
        ));
    }
    ui.progress_done();
    // An upgrade writes a new <name>-<version> tree; the old one is no
    // longer installed, and step 7 would happily link against it. Only
    // <name>-<digit>… counts, so `gcc-libs` is never taken for an old `gcc`.
    for p in &lock.packages {
        let keep = prefix.join(format!("{}-{}", p.name, p.version));
        if !keep.exists() {
            continue;
        }
        let key = format!("{}-", p.name);
        let Ok(rd) = std::fs::read_dir(&prefix) else { continue; };
        for e in rd.flatten() {
            let f = e.file_name().to_string_lossy().into_owned();
            let path = e.path();
            let Some(tail) = f.strip_prefix(&key) else { continue; };
            if path.is_dir() && path != keep && tail.starts_with(|c: char| c.is_ascii_digit()) {
                ui.info(&format!("dropping superseded {f}"));
                let _ = std::fs::remove_dir_all(&path);
            }
        }
    }
    if built > 0 {
        ui.info(&format!(
            "built {built} package(s) from source, {cleaned} source file(s) cleaned"
        ));
    }

    // 7. expose every executable on PATH via /usr/local/bin symlinks:
    // everything under bin/ and sbin/ (multi-binary packages link all of
    // them), plus a lone top-level binary the planner chose as the main
    // executable — never a build script, never a data file.
    let mut linked = 0usize;
    if dir_writable(&bindir) {
        for e in &plan {
            let file = match e.env_rel.rsplit('/').next() {
                Some(f) if !f.is_empty() => f,
                _ => continue,
            };
            let in_bin = e.env_rel.contains("/bin/") || e.env_rel.contains("/sbin/");
            if !in_bin && e.exe_name.is_none() {
                continue;
            }
            if crate::linker::BUILD_SCRIPTS.contains(&file) {
                continue;
            }
            let target = prefix.join(&e.env_rel);
            let Ok(meta) = std::fs::metadata(&target) else {
                continue;
            };
            {
                use std::os::unix::fs::PermissionsExt as _;
                if meta.permissions().mode() & 0o111 == 0 {
                    continue;
                }
            }
            let link = bindir.join(file);
            let _ = std::fs::remove_file(&link);
            if std::os::unix::fs::symlink(&target, &link).is_ok() {
                linked += 1;
                ui.debug(&format!("{} -> {}", link.display(), target.display()));
            }
        }
    }

    // 7b. a build produces binaries the archive never shipped: link every
    // executable a built package now carries under bin/ and sbin/, plus the
    // manifest's declared main executable when it lives at the package root.
    if dir_writable(&bindir) {
        for (name, _) in &built_dirs {
            for d in installed_dirs(&prefix, name) {
                for sub in ["bin", "sbin"] {
                    let Ok(rd) = std::fs::read_dir(d.join(sub)) else {
                        continue;
                    };
                    for f in rd.flatten() {
                        let path = f.path();
                        let Ok(meta) = std::fs::metadata(&path) else {
                            continue;
                        };
                        {
                            use std::os::unix::fs::PermissionsExt as _;
                            if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
                                continue;
                            }
                        }
                        let file = f.file_name().to_string_lossy().into_owned();
                        if crate::linker::BUILD_SCRIPTS.contains(&file.as_str()) {
                            continue;
                        }
                        let link = bindir.join(&file);
                        if link.exists() {
                            continue;
                        }
                        if std::os::unix::fs::symlink(&path, &link).is_ok() {
                            linked += 1;
                            ui.debug(&format!("{} -> {}", link.display(), path.display()));
                        }
                    }
                }
                // the manifest's `main executable` at the package root
                if let Some(e) = entries.iter().find(|e| e.name.eq_ignore_ascii_case(name)) {
                    let main = e.skoml.main_exe.clone().or_else(|| e.skoml.build_exe.clone());
                    if let Some(rel) = main {
                        let target = d.join(&rel);
                        if !rel.contains('/') && target.is_file() {
                            let file = rel.rsplit('/').next().unwrap_or(&rel).to_string();
                            let link = bindir.join(&file);
                            if !link.exists() {
                                use std::os::unix::fs::PermissionsExt as _;
                                let exec = std::fs::metadata(&target)
                                    .map(|m| m.permissions().mode() & 0o111 != 0)
                                    .unwrap_or(false);
                                if exec && std::os::unix::fs::symlink(&target, &link).is_ok() {
                                    linked += 1;
                                    ui.debug(&format!("{} -> {}", link.display(), target.display()));
                                }
                            }
                        }
                    }
                }
            }
        }
    }



    let mut hashes: BTreeSet<String> = plan.iter().map(|e| e.hash.clone()).collect();
    hashes.extend(archive_hashes);
    store
        .register_env(&prefix, &hashes)
        .map_err(|e| format!("register env: {e}"))?;

    let bytes: u64 = plan.iter().map(|e| e.size).sum();
    ui.success(&format!(
        "installed {} package(s), {} file(s), {} in {}ms",
        lock.packages.len(),
        report.files,
        ui::human_bytes(bytes),
        ui.elapsed().as_millis()
    ));
    ui.info(&format!("prefix:   {}", prefix.display()));
    ui.info(&format!("binaries: {} ({linked} link(s))", bindir.display()));
    Ok(())
}

/// `skid remove <pkg>` with no `pkg.toml` around: uninstall a system-wide
/// package. Unlinks every `PATH` entry that points into its install
/// directory, then deletes the directory file by file behind a progress bar.
fn system_remove(args: &Args, ui: &Ui) -> Result<(), String> {
    let raw = args
        .pos(0)
        .first()
        .ok_or_else(|| "usage: skid remove <package>".to_string())?;
    let name = raw.split('@').next().unwrap_or(raw);
    let (prefix, bindir) = target_layout(args);
    ensure_sudo(&prefix, &bindir)?;

    // Installed trees are `<prefix>/<name>-<version>` (or plain `<name>`).
    let mut dirs = installed_dirs(&prefix, name);
    if dirs.is_empty() {
        return Err(format!(
            "'{name}' is not installed under {} — nothing to remove",
            prefix.display()
        ));
    }

    // Orphan sweep: packages that only the removed one needed go with it,
    // so `skid remove htop` does not leave ncurses behind. Anything a
    // remaining installed package still needs (transitively) stays.
    let mut swept: Vec<String> = Vec::new();
    let store = store_root(args)?;
    let mroot = manifests::repo_dir(&args.manifests, store.root());
    let entries = manifests::walk(&mroot).unwrap_or_default();
    if is_group(&entries, name) {
        // Removing `wayland-desktop` removes the group, not the desktop:
        // a metapackage owns no files of its own, and its dependencies
        // were installed for it but are not *of* it.
        ui.info("metapackage: its dependencies stay installed");
    } else if !entries.is_empty() {
        let closure_of = |start: &str| -> BTreeSet<String> {
            let mut out: BTreeSet<String> = BTreeSet::new();
            let mut stack = vec![start.to_string()];
            while let Some(n) = stack.pop() {
                if !out.insert(n.clone()) {
                    continue;
                }
                if let Some(e) = entries.iter().find(|e| e.name.eq_ignore_ascii_case(&n)) {
                    for (d, _) in &e.skoml.depends {
                        stack.push(d.clone());
                    }
                }
            }
            out
        };
        let needed = closure_of(name);
        let mut keep: BTreeSet<String> = BTreeSet::new();
        for e in &entries {
            if needed.contains(&e.name) || e.name.eq_ignore_ascii_case(name) {
                continue;
            }
            if installed_dirs(&prefix, &e.name).is_empty() {
                continue;
            }
            keep.extend(closure_of(&e.name));
        }
        for n in &needed {
            if n == name || keep.contains(n) {
                continue;
            }
            let d = installed_dirs(&prefix, n);
            if !d.is_empty() {
                swept.push(n.clone());
                dirs.extend(d);
            }
        }
    }
    if !swept.is_empty() {
        ui.info(&format!(
            "also removing {} orphaned package(s): {}",
            swept.len(),
            swept.join(", ")
        ));
    }

    // 1. unlink from PATH: every symlink in bindir pointing into those trees.
    let mut unlinked = 0usize;
    if let Ok(rd) = std::fs::read_dir(&bindir) {
        for e in rd.flatten() {
            let p = e.path();
            let Ok(target) = std::fs::read_link(&p) else {
                continue;
            };
            if dirs.iter().any(|d| target.starts_with(d)) {
                if std::fs::remove_file(&p).is_ok() {
                    unlinked += 1;
                    ui.debug(&format!("unlink {}", p.display()));
                }
            }
        }
    }

    // 2. delete the files one by one so the bar reports real progress.
    let files: Vec<(PathBuf, u64)> = dirs.iter().flat_map(|d| walk_files(d)).collect();
    let total = files.len();
    let total_bytes: u64 = files.iter().map(|(_, b)| *b).sum();
    ui.step(&format!(
        "removing {total} file(s) ({}) from {}",
        ui::human_bytes(total_bytes),
        prefix.display()
    ));
    let mut done_bytes = 0u64;
    let mut removed = 0usize;
    for (i, (p, size)) in files.iter().enumerate() {
        if !ui.quiet {
            let rel = p.strip_prefix(&prefix).unwrap_or(p);
            ui.progress_stage(i, total, &format!("remove {}", rel.display()), done_bytes);
        }
        if std::fs::remove_file(p).is_ok() {
            removed += 1;
        }
        done_bytes += size;
    }
    if !ui.quiet {
        ui.progress_stage(total, total, "remove complete", done_bytes);
        ui.progress_done();
    }

    // 3. the trees are empty now — drop them, deepest first.
    dirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
    let mut trees = 0usize;
    for d in &dirs {
        if std::fs::remove_dir_all(d).is_ok() {
            trees += 1;
        }
    }
    // Last package gone: drop the environment marker too.
    if std::fs::read_dir(&prefix)
        .map(|rd| {
            rd.flatten()
                .all(|e| e.file_name() == std::ffi::OsString::from(".skid-env"))
        })
        .unwrap_or(false)
    {
        let _ = std::fs::remove_file(prefix.join(".skid-env"));
    }

    ui.success(&format!(
        "removed {name} ({} file(s), {})",
        removed,
        ui::human_bytes(done_bytes)
    ));
    ui.info(&format!(
        "deleted {trees} tree(s), unlinked {unlinked} link(s) from {}",
        bindir.display()
    ));
    Ok(())
}

fn cmd_update(args: &Args, ui: &Ui) -> Result<(), String> {
    let lock = lock_path(args);
    if lock.is_file() && !args.dry_run {
        std::fs::remove_file(&lock).map_err(|e| format!("remove {}: {e}", lock.display()))?;
    }
    install_pipeline(args, ui, true)
}

fn cmd_sync(args: &Args, ui: &Ui) -> Result<(), String> {
    let lock = lock_path(args);
    if !lock.is_file() {
        return Err(format!(
            "no pkg.lock at {} — run `skid install` first",
            lock.display()
        ));
    }
    // `sync` means: never re-resolve, install exactly what is locked.
    let mut a = args.clone();
    a.locked = true;
    install_pipeline(&a, ui, false)
}

/// Remove a dependency line from the manifest (line-oriented TOML edit).
fn remove_dep_from_text(text: &str, name: &str) -> Result<String, String> {
    let mut out = String::new();
    let mut table = String::new();
    let mut removed = 0usize;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            table = trimmed[1..trimmed.len() - 1].trim().to_string();
            out.push_str(line);
            out.push('\n');
            continue;
        }
        let in_deps = table == "dependencies"
            || table == "dev-dependencies"
            || table == "build-dependencies"
            || table.starts_with("dependencies.")
            || table.starts_with("dev-dependencies.")
            || table.starts_with("build-dependencies.");
        if in_deps && !trimmed.starts_with('#') {
            let key = trimmed
                .split_once('=')
                .map(|(k, _)| k.trim().trim_matches('"').to_string());
            let dotted = trimmed.split_once('=').map(|(k, _)| {
                k.trim()
                    .rsplit('.')
                    .next()
                    .unwrap_or("")
                    .trim_matches('"')
                    .to_string()
            });
            if key.as_deref() == Some(name) || dotted.as_deref() == Some(name) {
                removed += 1;
                continue; // drop the line
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    if removed == 0 {
        return Err(format!("dependency '{name}' not found in manifest"));
    }
    Ok(out)
}

fn cmd_remove(args: &Args, ui: &Ui) -> Result<(), String> {
    let name = args
        .pos(0)
        .first()
        .ok_or_else(|| "usage: skid remove <package>".to_string())?;
    let path = manifest_path(args);
    if !path.is_file() {
        // No project manifest: this is a machine-wide uninstall.
        return system_remove(args, ui);
    }
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    let new_text = remove_dep_from_text(&text, name)?;

    if args.dry_run {
        ui.heading(&format!("would remove {name} from {}", path.display()));
        return Ok(());
    }
    let tmp = path.with_extension("toml.tmp");
    std::fs::write(&tmp, &new_text).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &path).map_err(|e| format!("rename: {e}"))?;
    ui.success(&format!("removed {name} from {}", path.display()));

    // Re-resolve and reinstall without the removed package.
    let lock = lock_path(args);
    if lock.is_file() {
        std::fs::remove_file(&lock).map_err(|e| format!("remove lock: {e}"))?;
    }
    install_pipeline(args, ui, true)
}

fn cmd_gc(args: &Args, ui: &Ui) -> Result<(), String> {
    let store = store_root(args)?;
    let report = store.gc(args.dry_run).map_err(|e| format!("gc: {e}"))?;
    let verb = if args.dry_run { "would free" } else { "freed" };
    if args.json {
        println!(
            "{{\"archives\":{},\"files\":{},\"bytes\":{},\"staging\":{},\"dry_run\":{}}}",
            report.archives_freed,
            report.files_freed,
            report.bytes_freed,
            report.staging_freed,
            args.dry_run
        );
        return Ok(());
    }
    ui.success(&format!(
        "{verb} {} archive(s), {} file(s), {} ({} stale staging entries)",
        report.archives_freed,
        report.files_freed,
        ui::human_bytes(report.bytes_freed),
        report.staging_freed
    ));
    let (count, bytes) = store.usage().map_err(|e| format!("usage: {e}"))?;
    ui.info(&format!(
        "store now holds {count} object(s), {}",
        ui::human_bytes(bytes)
    ));
    Ok(())
}

/// `skid search <term>` — find packages in the manifests checkout, falling
/// back to the compiled index when there is no checkout at the default path.
/// `skid upgrade` — fetch the newest published release and swap this
/// binary for it. Nothing else on the machine changes: the store, the
/// index and every installed package stay exactly where they are.
///
/// The release archive is read with skid's own extractor and the swap is a
/// rename over the running executable, so the old image keeps running until
/// the next exec.
fn cmd_upgrade(args: &Args, ui: &Ui) -> Result<(), String> {
    if args.offline {
        return Err("--offline: skid upgrade needs the network".to_string());
    }
    let current = env!("CARGO_PKG_VERSION");
    let arch = std::env::consts::ARCH;
    let exe = std::env::current_exe().map_err(|e| format!("locate binary: {e}"))?;

    ui.step("checking github.com/discoveryos/skid for the latest release");
    let body = fetch_https("https://api.github.com/repos/discoveryos/skid/releases/latest")?;
    let doc = crate::json::Json::parse(&String::from_utf8_lossy(&body))
        .map_err(|e| format!("github api: {e}"))?;
    let tag = match doc.get("tag_name").and_then(crate::json::Json::as_str) {
        Some(t) => t.to_string(),
        None => {
            let why = doc
                .get("message")
                .and_then(crate::json::Json::as_str)
                .unwrap_or("unexpected response");
            return Err(format!("github api: {why}"));
        }
    };
    let latest = tag.trim_start_matches('v');
    let have = crate::semver::Version::parse(current).map_err(|e| format!("version: {e}"))?;
    let want = crate::semver::Version::parse(latest)
        .map_err(|e| format!("release tag '{tag}': {e}"))?;

    if want <= have {
        ui.heading(&format!("skid {current} is up to date"));
        ui.info(&format!("latest release: {tag}"));
        return Ok(());
    }
    if args.check {
        ui.heading(&format!("skid {current} → {latest} available"));
        ui.info("run `skid upgrade` to install it");
        return Ok(());
    }

    let url = format!(
        "https://github.com/discoveryos/skid/releases/download/v{latest}/skid-v{latest}-{arch}-linux.tar.gz"
    );
    ui.step(&format!("downloading {url}"));
    let blob = fetch_https(&url)?;

    let work = std::env::temp_dir().join(format!("skid-upgrade-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).map_err(|e| format!("mkdir {}: {e}", work.display()))?;
    let tarball = work.join("release.tar.gz");
    std::fs::write(&tarball, &blob).map_err(|e| format!("write {}: {e}", tarball.display()))?;
    let bin = extract_skid_binary(&tarball)?;
    let _ = std::fs::remove_dir_all(&work);

    if !bin.starts_with(b"\x7fELF") {
        return Err("the release archive does not contain an ELF `skid`".to_string());
    }

    swap_binary(&bin, &exe)?;
    ui.heading(&format!("skid {current} → {latest}"));
    ui.info(&format!("replaced {}", exe.display()));
    if exe.display().to_string().contains("/target/") {
        ui.info("note: that is a development build — `cargo build` will overwrite it again");
    }
    Ok(())
}

/// Pull the `skid` member out of a release tarball, using the same
/// extractor every install goes through.
fn extract_skid_binary(tarball: &Path) -> Result<Vec<u8>, String> {
    let arch =
        crate::archive::Archive::open(tarball).map_err(|e| format!("open release archive: {e}"))?;
    let items = arch.items().map_err(|e| format!("read release archive: {e}"))?;
    let it = items
        .iter()
        .find(|i| i.path == "skid")
        .ok_or_else(|| "release archive has no `skid` binary".to_string())?;
    arch.read(it).map_err(|e| format!("extract `skid`: {e}"))
}

/// Put `bin` at `exe`: write it beside the target and rename over it —
/// atomic, and a process already running the old image is unaffected. When
/// that directory is not ours to write, fall back to `sudo install`.
fn swap_binary(bin: &[u8], exe: &Path) -> Result<(), String> {
    let dir = exe
        .parent()
        .ok_or_else(|| format!("{} has no directory", exe.display()))?;
    let stage = dir.join(format!(".skid-upgrade-{}", std::process::id()));
    if let Err(e) = std::fs::write(&stage, bin) {
        return sudo_swap(bin, exe, format!("write {}: {e}", stage.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = std::fs::set_permissions(&stage, std::fs::Permissions::from_mode(0o755)) {
            let _ = std::fs::remove_file(&stage);
            return sudo_swap(bin, exe, format!("chmod {}: {e}", stage.display()));
        }
    }
    if let Err(e) = std::fs::rename(&stage, exe) {
        let _ = std::fs::remove_file(&stage);
        return sudo_swap(bin, exe, format!("replace {}: {e}", exe.display()));
    }
    Ok(())
}

fn sudo_swap(bin: &[u8], exe: &Path, why: String) -> Result<(), String> {
    if std::env::var_os("SKID_SUDO").is_some() {
        return Err(format!("{why} (re-run with sudo)"));
    }
    let work = std::env::temp_dir().join(format!("skid-upgrade-sudo-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).map_err(|e| format!("mkdir {}: {e}", work.display()))?;
    let stage = work.join("skid");
    std::fs::write(&stage, bin).map_err(|e| format!("write {}: {e}", stage.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&stage, std::fs::Permissions::from_mode(0o755));
    }

    ui_step_sudo();
    let st = std::process::Command::new("sudo")
        .arg("install")
        .arg("-m0755")
        .arg(&stage)
        .arg(exe)
        .status()
        .map_err(|e| format!("sudo: {e} — {why}"))?;
    let _ = std::fs::remove_dir_all(&work);
    if !st.success() {
        return Err(format!("sudo install failed — {why}"));
    }
    Ok(())
}

fn cmd_search(args: &Args, ui: &Ui) -> Result<(), String> {
    let term = args
        .pos(0)
        .first()
        .ok_or_else(|| "usage: skid search <term>".to_string())?;
    let store = store_root(args)?;
    let root = manifests::repo_dir(&args.manifests, store.root());

    // 1. The source checkout is richest: source URL, build deps, recipe.
    if root.exists() {
        let hits = manifests::search(&root, term)?;
        if hits.is_empty() {
            ui.info(&format!("no packages match '{term}'"));
            return Ok(());
        }
        ui.heading(&format!("{} match(es) for '{}'", hits.len(), term));
        for e in &hits {
            let ver = e.skoml.version.as_deref().unwrap_or("?");
            let src = e.skoml.source.as_deref().unwrap_or("-");
            ui.line(&format!("  {:<24} {:<10} {}", e.name, ver, src));
        }
        return Ok(());
    }

    // 2. No checkout at the default path: search the compiled index — the
    //    very table `install` resolves against.
    let idx_path = match &args.index {
        Some(p) => p.clone(),
        None => store.root().join("index.skididx"),
    };
    if !idx_path.is_file() {
        return Err(format!(
            "no manifests at {} and no index at {} — run `skid update-index` first",
            root.display(),
            idx_path.display()
        ));
    }
    let idx = open_index(&idx_path)?;
    let needle = term.to_ascii_lowercase();
    let mut hits: Vec<(String, String)> = Vec::new();
    for id in 0..idx.pkgs().len() {
        let name = idx.pkg_name(id as u32);
        if name.to_ascii_lowercase().contains(&needle) {
            let ver = idx
                .cand_range(id as u32)
                .iter()
                .max_by_key(|c| (c.major, c.minor, c.patch))
                .map(|c| idx.cand_version_str(c))
                .unwrap_or_default();
            hits.push((name.to_string(), ver));
        }
    }
    if hits.is_empty() {
        ui.info(&format!("no packages match '{term}'"));
        return Ok(());
    }
    ui.heading(&format!("{} match(es) for '{}'", hits.len(), term));
    for (name, ver) in &hits {
        ui.line(&format!("  {name:<24} {ver}"));
    }
    Ok(())
}

/// `skid update-index` — `git pull` the manifests repo, rebuild the binary index.
fn cmd_update_index(args: &Args, ui: &Ui) -> Result<(), String> {
    let store = store_root(args)?;
    let dir = manifests::repo_dir(&args.manifests, store.root());
    let url = match &args.registry {
        Some(r) => r.clone(),
        None => std::env::var("SKID_REGISTRY").unwrap_or_else(|_| {
            "https://github.com/discoveryos/skid-manifests".to_string()
        }),
    };

    if dir.join(".git").is_dir() {
        ui.step(&format!("updating {}", dir.display()));
        let st = std::process::Command::new("git")
            .args(["-C", &dir.to_string_lossy(), "pull", "--ff-only"])
            .status()
            .map_err(|e| format!("git pull: {e} (is git installed?)"))?;
        if !st.success() {
            // A stale or divergent checkout must not brick `skid install`:
            // warn and keep solving from what is already on disk (apt does
            // the same — "they have been ignored").
            ui.warn(&format!(
                "git pull failed ({st}) — using the existing checkout at {}",
                dir.display()
            ));
        }
    } else if dir.join("manifests").is_dir() || looks_like_manifests(&dir) {
        ui.info(&format!("using local manifests at {}", dir.display()));
    } else {
        if args.offline {
            return Err(format!(
                "--offline: no manifests checkout at {} and no network",
                dir.display()
            ));
        }
        ui.step(&format!("cloning {url}"));
        if let Some(parent) = dir.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let st = std::process::Command::new("git")
            .args(["clone", "--depth", "1", &url, &dir.to_string_lossy()])
            .status()
            .map_err(|e| format!("git clone: {e} (is git installed?)"))?;
        if !st.success() {
            return Err(format!("git clone failed ({st})"));
        }
    }

    build_index_from_manifests(args, ui, &dir, &store)
}

/// Does `dir` already contain `manifests/<letter>/<pkg>/*.skoml`?
fn looks_like_manifests(dir: &Path) -> bool {
    std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten().any(|e| {
                let p = e.path();
                p.is_dir()
                    && std::fs::read_dir(&p)
                        .map(|inner| {
                            inner.flatten().any(|d| d.path().join("src.skoml").is_file())
                        })
                        .unwrap_or(false)
            })
        })
        .unwrap_or(false)
}

/// Compile a manifests checkout into `<store>/index.skididx`.
fn build_index_from_manifests(
    args: &Args,
    ui: &Ui,
    dir: &Path,
    store: &Store,
) -> Result<(), String> {
    ui.step(&format!("building index from {}", dir.display()));
    let bytes = manifests::build_index(dir, "").map_err(|e| format!("index: {e}"))?;
    let out = match &args.index {
        Some(p) => p.clone(),
        None => store.root().join("index.skididx"),
    };
    if args.dry_run {
        ui.success(&format!("dry run: index would be {} bytes", bytes.len()));
        return Ok(());
    }
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let tmp = out.with_extension("tmp");
    std::fs::write(&tmp, &bytes).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &out).map_err(|e| format!("rename: {e}"))?;
    ui.success(&format!("wrote {} ({} bytes)", out.display(), bytes.len()));
    Ok(())
}

fn cmd_index_build(args: &Args, ui: &Ui) -> Result<(), String> {
    let dir = args
        .pos(0)
        .first()
        .map(PathBuf::from)
        .unwrap_or_else(|| workspace(args).join("registry"));
    if !dir.is_dir() {
        return Err(format!("registry directory {} not found", dir.display()));
    }

    let base = match &args.registry {
        Some(r) => r.clone(),
        None => std::env::var("SKID_REGISTRY").unwrap_or_default(),
    };

    ui.step(&format!("building index from {}", dir.display()));
    let bytes = index::build_from_registry(&dir, &base).map_err(|e| format!("index: {e}"))?;

    let out = match &args.index {
        Some(p) => p.clone(),
        None => store_root(args)?.root().join("index.skididx"),
    };
    if args.dry_run {
        ui.success(&format!(
            "dry run: index would be {} bytes",
            bytes.len()
        ));
        return Ok(());
    }
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let tmp = out.with_extension("tmp");
    std::fs::write(&tmp, &bytes).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &out).map_err(|e| format!("rename: {e}"))?;
    ui.success(&format!("wrote {} ({} bytes)", out.display(), bytes.len()));
    Ok(())
}

fn cmd_index_verify(args: &Args, ui: &Ui) -> Result<(), String> {
    let store = store_root(args)?;
    let path = match &args.index {
        Some(p) => p.clone(),
        None => {
            let m = if manifest_path(args).is_file() {
                load_manifest(args)?.1
            } else {
                Manifest::parse("[package]\nname=\"x\"\nversion=\"0.0.0\"\n")
                    .map_err(|e| e.to_string())?
            };
            index_path(args, &m, &store)
        }
    };
    let t = std::time::Instant::now();
    let idx = open_index(&path)?;
    let open_ms = t.elapsed().as_micros() as f64 / 1000.0;
    let t2 = std::time::Instant::now();
    idx.validate_full()
        .map_err(|e| format!("{}: invalid index: {e}", path.display()))?;
    let verify_ms = t2.elapsed().as_micros() as f64 / 1000.0;
    ui.debug(&format!(
        "mmap+parse {open_ms:.2} ms, structural verify {verify_ms:.2} ms"
    ));
    let hdr = idx.header();
    if args.json {
        println!(
            "{{\"packages\":{},\"candidates\":{},\"deps\":{},\"ok\":true}}",
            hdr.pkg_count, hdr.cand_count, hdr.dep_count
        );
    } else {
        ui.success(&format!(
            "{}: {} packages, {} candidates, {} dependency edges — OK",
            path.display(),
            hdr.pkg_count,
            hdr.cand_count,
            hdr.dep_count
        ));
    }
    Ok(())
}

fn cmd_pack(args: &Args, ui: &Ui) -> Result<(), String> {
    let dir = args
        .pos(0)
        .first()
        .map(PathBuf::from)
        .ok_or_else(|| "usage: skid pack <dir> [-o out.tar.gz]".to_string())?;
    if !dir.is_dir() {
        return Err(format!("{} is not a directory", dir.display()));
    }
    let out = match (&args.output, args.pos(1).first()) {
        (Some(p), _) => p.clone(),
        (None, Some(p)) => PathBuf::from(p),
        (None, None) => {
            let name = dir
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "pkg".to_string());
            workspace(args).join(format!("{name}.skdp"))
        }
    };
    if args.dry_run {
        ui.success(&format!("would pack {} -> {}", dir.display(), out.display()));
        return Ok(());
    }
    ui.step(&format!("packing {}", dir.display()));
    let ext = out
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if ext == "tar" || ext == "gz" || ext == "tgz" {
        // .tar / .tar.gz: the same containers the manifests index downloads.
        crate::tar::pack_tar(&dir, &out).map_err(|e| format!("pack: {e}"))?;
    } else {
        skdp::pack_skdp(&dir, &out).map_err(|e| format!("pack: {e}"))?;
    }
    let size = std::fs::metadata(&out).map(|m| m.len()).unwrap_or(0);
    let digest = crate::codec::sha256_file(&out)
        .map(|d| crate::codec::hex(&d))
        .map_err(|e| format!("hash: {e}"))?;
    ui.success(&format!(
        "packed {} ({}, sha256 {})",
        out.display(),
        ui::human_bytes(size),
        &digest[..16]
    ));
    Ok(())
}

fn cmd_unlock(args: &Args, ui: &Ui) -> Result<(), String> {
    let lock = lock_path(args);
    if !lock.is_file() {
        ui.info(&format!("no lockfile at {}", lock.display()));
        return Ok(());
    }
    if args.dry_run {
        ui.success(&format!("would remove {}", lock.display()));
        return Ok(());
    }
    std::fs::remove_file(&lock).map_err(|e| format!("remove {}: {e}", lock.display()))?;
    ui.success(&format!("removed {}", lock.display()));
    ui.info("next `skid install` will re-resolve");
    Ok(())
}

fn cmd_doctor(args: &Args, ui: &Ui) -> Result<(), String> {
    let mut problems = 0usize;
    let mut rows: Vec<(String, String)> = Vec::new();

    let ok = |v: bool| if v { "ok" } else { "PROBLEM" };
    let check = |label: &str, res: Result<String, String>, rows: &mut Vec<(String, String)>, problems: &mut usize| {
        match res {
            Ok(v) => rows.push((label.to_string(), v)),
            Err(e) => {
                rows.push((label.to_string(), format!("{} — {e}", ok(false))));
                *problems += 1;
            }
        }
    };

    // store
    let store_res = store_root(args).map(|s| {
        let (c, b) = s.usage().unwrap_or((0, 0));
        format!("{} ({} object(s), {})", s.root().display(), c, ui::human_bytes(b))
    });
    check("store", store_res, &mut rows, &mut problems);

    // index
    let idx_res = (|| -> Result<String, String> {
        let store = store_root(args)?;
        let m = if manifest_path(args).is_file() {
            load_manifest(args)?.1
        } else {
            Manifest::parse("[package]\nname=\"x\"\nversion=\"0.0.0\"\n")
                .map_err(|e| e.to_string())?
        };
        let p = index_path(args, &m, &store);
        let idx = open_index(&p)?;
        idx.validate_full().map_err(|e| e.to_string())?;
        let hdr = idx.header();
        Ok(format!(
            "{} — {} packages, {} candidates",
            p.display(),
            hdr.pkg_count,
            hdr.cand_count
        ))
    })();
    check("index", idx_res, &mut rows, &mut problems);

    // manifest / lockfile
    if manifest_path(args).is_file() {
        match load_manifest(args) {
            Ok((p, m)) => {
                let lock = lock_path(args);
                let status = if lock.is_file() {
                    match Lockfile::read(&lock) {
                        Ok(l) => {
                            let store = store_root(args);
                            match store.and_then(|s| open_index(&index_path(args, &m, &s))) {
                                Ok(idx) => {
                                    let res = solver::solve(&idx, &m, &solve_options(args));
                                    match res {
                                        Ok(r) => {
                                            let diff = l.diff(&r);
                                            if diff.is_empty() {
                                                format!("{} — up to date ({} packages)", lock.display(), l.packages.len())
                                            } else {
                                                format!(
                                                    "{} — STALE: {}",
                                                    lock.display(),
                                                    diff.join("; ")
                                                )
                                            }
                                        }
                                        Err(e) => format!("solve failed: {e}"),
                                    }
                                }
                                Err(e) => format!("index unavailable: {e}"),
                            }
                        }
                        Err(e) => format!("unreadable: {e}"),
                    }
                } else {
                    "no pkg.lock yet".to_string()
                };
                rows.push((
                    format!("manifest {}", p.display()),
                    format!("{} {}", m.name, m.version),
                ));
                rows.push(("lockfile".to_string(), status));
            }
            Err(e) => {
                rows.push(("manifest".to_string(), format!("PROBLEM — {e}")));
                problems += 1;
            }
        }
    } else {
        rows.push((
            "manifest".to_string(),
            format!("missing at {} (run `skid init`)", manifest_path(args).display()),
        ));
        problems += 1;
    }

    // environment
    let env = env_dir(args);
    if env.is_dir() {
        let n = std::fs::read_dir(&env)
            .map(|rd| rd.flatten().count())
            .unwrap_or(0);
        rows.push((
            "environment".to_string(),
            format!("{} — {} entries", env.display(), n),
        ));
    } else {
        rows.push((
            "environment".to_string(),
            format!("not materialized ({})", env.display()),
        ));
    }

    // filesystem capabilities
    let probe_dir = store_root(args).map(|s| s.root().to_path_buf()).unwrap_or(env.clone());
    let reflink = crate::sys::reflink_probe(&probe_dir);
    rows.push((
        "reflink".to_string(),
        if reflink {
            "supported (zero-copy CoW materialization)".to_string()
        } else {
            "unsupported — will hardlink, then copy".to_string()
        },
    ));
    rows.push((
        "terminal".to_string(),
        format!(
            "{} columns, colour {}",
            crate::sys::term_width(),
            if ui.color { "on" } else { "off" }
        ),
    ));

    if args.json {
        println!("{{");
        for (i, (k, v)) in rows.iter().enumerate() {
            println!(
                "  \"{}\": \"{}\"{}",
                json_escape(k),
                json_escape(v),
                if i + 1 == rows.len() { "" } else { "," }
            );
        }
        println!("}}");
    } else {
        ui.heading("skid doctor");
        for line in ui::table(&rows) {
            ui.line(&line);
        }
    }

    if problems == 0 {
        if !args.json {
            ui.success("no problems found");
        }
        Ok(())
    } else {
        Err(format!("{problems} problem(s) found"))
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

// ===========================================================================
// Read-only views: tree / why / list
// ===========================================================================

/// Load (or reuse) the lockfile as a name -> package map plus edges.
fn load_graph(
    args: &Args,
    ui: &Ui,
) -> Result<(Manifest, Lockfile, HashMap<String, Vec<String>>), String> {
    let (_, m) = load_manifest(args)?;
    let lock_file = lock_path(args);
    let lock = if lock_file.is_file() {
        Lockfile::read(&lock_file).map_err(|e| format!("{}: {e}", lock_file.display()))?
    } else {
        // No lockfile: resolve on the fly (read-only, nothing written).
        let store = store_root(args)?;
        let t = std::time::Instant::now();
        let idx = open_index(&index_path(args, &m, &store))?;
        ui.debug(&format!("index opened in {:.2} ms", t.elapsed().as_micros() as f64 / 1000.0));
        let t = std::time::Instant::now();
        let res = solver::solve(&idx, &m, &solve_options(args)).map_err(report_solve_error)?;
        ui.debug(&format!(
            "solved {} package(s) in {:.2} ms ({} decisions, {} backtracks, {} conflicts)",
            res.packages.len(),
            t.elapsed().as_micros() as f64 / 1000.0,
            res.stats.decisions,
            res.stats.backtracks,
            res.stats.conflicts,
        ));
        Lockfile::from_resolution(&idx, &m.name, &m.version, &res)
    };
    let edges: HashMap<String, Vec<String>> = lock
        .packages
        .iter()
        .map(|p| {
            let deps: Vec<String> = p
                .deps
                .iter()
                .map(|d| d.split('@').next().unwrap_or(d).to_string())
                .collect();
            (p.name.clone(), deps)
        })
        .collect();
    Ok((m, lock, edges))
}

fn cmd_tree(args: &Args, ui: &Ui) -> Result<(), String> {
    let (m, lock, edges) = load_graph(args, ui)?;
    let by_name: BTreeMap<&str, &crate::lockfile::LockedPkg> =
        lock.packages.iter().map(|p| (p.name.as_str(), p)).collect();

    // Roots = direct manifest dependencies that survived resolution.
    let mut roots: Vec<String> = m
        .deps
        .iter()
        .filter(|d| by_name.contains_key(d.name.as_str()))
        .map(|d| d.name.clone())
        .collect();
    roots.sort();
    roots.dedup();

    ui.heading(&format!("{} ({} packages)", m.name, lock.packages.len()));

    fn walk(
        name: &str,
        prefix: &str,
        last: bool,
        edges: &HashMap<String, Vec<String>>,
        by_name: &BTreeMap<&str, &crate::lockfile::LockedPkg>,
        seen: &mut Vec<String>,
        ui: &Ui,
        depth: usize,
    ) {
        let connector = if depth == 0 { "" } else { if last { "└─ " } else { "├─ " } };
        let ver = by_name
            .get(name)
            .map(|p| p.version.as_str())
            .unwrap_or("?");
        let label = if depth == 0 {
            format!("{name} {ver}")
        } else {
            format!("{prefix}{connector}{name} {ver}")
        };
        ui.line(&label);

        if seen.contains(&name.to_string()) {
            if depth > 0 {
                let p = if last { "   " } else { "│  " };
                ui.line(&format!("{}   (already shown)", format!("{prefix}{p}")));
            }
            return;
        }
        seen.push(name.to_string());

        let empty: Vec<String> = Vec::new();
        let children = edges.get(name).unwrap_or(&empty);
        let child_prefix = if depth == 0 {
            String::new()
        } else {
            format!("{prefix}{}", if last { "   " } else { "│  " })
        };
        for (i, c) in children.iter().enumerate() {
            walk(
                c,
                &child_prefix,
                i + 1 == children.len(),
                edges,
                by_name,
                seen,
                ui,
                depth + 1,
            );
        }
    }

    let mut seen = Vec::new();
    for (i, r) in roots.iter().enumerate() {
        walk(r, "", i + 1 == roots.len(), &edges, &by_name, &mut seen, ui, 0);
    }
    if roots.is_empty() {
        ui.line("(no dependencies)");
    }
    Ok(())
}

fn cmd_why(args: &Args, ui: &Ui) -> Result<(), String> {
    let target = args
        .pos(0)
        .first()
        .ok_or_else(|| "usage: skid why <package>".to_string())?;
    let (m, lock, edges) = load_graph(args, ui)?;

    // BFS from the root's direct dependencies to `target`.
    let mut roots: Vec<String> = m.deps.iter().map(|d| d.name.clone()).collect();
    roots.sort();
    roots.dedup();

    let mut parents: HashMap<String, String> = HashMap::new();
    let mut q: VecDeque<String> = VecDeque::new();
    for r in &roots {
        if !parents.contains_key(r) {
            parents.insert(r.clone(), String::new());
            q.push_back(r.clone());
        }
    }
    let mut found = false;
    while let Some(cur) = q.pop_front() {
        if &cur == target {
            found = true;
            break;
        }
        if let Some(children) = edges.get(&cur) {
            for c in children {
                if !parents.contains_key(c) {
                    parents.insert(c.clone(), cur.clone());
                    q.push_back(c.clone());
                }
            }
        }
    }

    if !found && !parents.contains_key(target) {
        return Err(format!(
            "'{target}' is not in the resolved graph ({} package(s))",
            lock.packages.len()
        ));
    }

    // Walk back to the root, then print forward.
    let mut chain = vec![target.clone()];
    let mut cur = target.clone();
    while let Some(p) = parents.get(&cur) {
        if p.is_empty() {
            break;
        }
        chain.push(p.clone());
        cur = p.clone();
    }
    chain.reverse();

    ui.heading(&format!("why {target}"));
    for (i, name) in chain.iter().enumerate() {
        let ver = lock
            .packages
            .iter()
            .find(|p| &p.name == name)
            .map(|p| p.version.clone())
            .unwrap_or_else(|| "?".into());
        let who = if i == 0 {
            "root".to_string()
        } else {
            format!("required by {}", chain[i - 1])
        };
        let indent = if i == 0 {
            String::new()
        } else {
            format!("{}└─ ", "  ".repeat(i))
        };
        ui.line(&format!("{indent}{name} {ver}  ({who})"));
    }
    Ok(())
}

fn cmd_list(args: &Args, ui: &Ui) -> Result<(), String> {
    let env = env_dir(args);
    if !env.is_dir() {
        return Err(format!(
            "environment {} does not exist — run `skid install`",
            env.display()
        ));
    }
    let mut entries: Vec<(String, u64)> = Vec::new();
    for e in std::fs::read_dir(&env).map_err(|e| format!("read {}: {e}", env.display()))? {
        let e = e.map_err(|e| e.to_string())?;
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') || name == "bin" {
            continue;
        }
        if e.path().is_dir() {
            let size = dir_size(&e.path());
            entries.push((name, size));
        }
    }
    entries.sort();

    if args.json {
        println!("[");
        for (i, (name, size)) in entries.iter().enumerate() {
            let comma = if i + 1 == entries.len() { "" } else { "," };
            println!(
                "  {{\"name\": \"{}\", \"bytes\": {}}}{}",
                json_escape(name),
                size,
                comma
            );
        }
        println!("]");
        return Ok(());
    }

    if entries.is_empty() {
        ui.info("environment is empty");
        return Ok(());
    }
    ui.heading(&format!("{} — {} package(s)", env.display(), entries.len()));
    let rows: Vec<(String, String)> = entries
        .iter()
        .map(|(n, b)| (n.clone(), ui::human_bytes(*b)))
        .collect();
    for line in ui::table(&rows) {
        ui.line(&line);
    }
    Ok(())
}

fn dir_size(path: &Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(d) = stack.pop() {
        if let Ok(rd) = std::fs::read_dir(&d) {
            for e in rd.flatten() {
                let p = e.path();
                match e.file_type() {
                    Ok(t) if t.is_dir() => stack.push(p),
                    Ok(_) => total += p.metadata().map(|m| m.len()).unwrap_or(0),
                    Err(_) => {}
                }
            }
        }
    }
    total
}

// ===========================================================================
// demo generator
// ===========================================================================

fn cmd_demo(args: &Args, ui: &Ui) -> Result<(), String> {
    let root = args
        .pos(0)
        .first()
        .map(PathBuf::from)
        .unwrap_or_else(|| workspace(args).join("demo"));

    if root.exists() && !args.dry_run {
        let _ = std::fs::remove_dir_all(&root);
    }
    let registry = root.join("registry");
    std::fs::create_dir_all(&registry).map_err(|e| e.to_string())?;

    // (name, version, deps, files)
    let pkgs: Vec<(&str, &str, Vec<(&str, &str)>, Vec<(&str, &str)>)> = vec![
        (
            "alpha",
            "1.0.0",
            vec![("beta", "^1.0")],
            vec![
                ("pkg.toml", "[package]\nname = \"alpha\"\nversion = \"1.0.0\"\n\n[dependencies]\nbeta = \"^1.0\"\n"),
                ("bin/alpha", "#!/bin/sh\necho \"alpha 1.0.0\"\n"),
                ("share/alpha.txt", "alpha says hello\n"),
            ],
        ),
        (
            "beta",
            "1.2.0",
            vec![("gamma", "~0.4")],
            vec![
                ("pkg.toml", "[package]\nname = \"beta\"\nversion = \"1.2.0\"\n\n[dependencies]\ngamma = \"~0.4\"\n"),
                ("lib/beta.txt", "beta library body\n"),
            ],
        ),
        (
            "gamma",
            "0.4.1",
            vec![],
            vec![("pkg.toml", "[package]\nname = \"gamma\"\nversion = \"0.4.1\"\n"), ("lib/gamma.txt", "gamma library body\n")],
        ),
    ];

    let mut meta_entries: Vec<String> = Vec::new();
    for (name, version, deps, files) in &pkgs {
        let src = root.join("src").join(name);
        std::fs::create_dir_all(&src).map_err(|e| e.to_string())?;
        for (rel, body) in files.iter().copied() {
            let p = src.join(rel);
            if let Some(par) = p.parent() {
                std::fs::create_dir_all(par).map_err(|e| e.to_string())?;
            }
            std::fs::write(&p, body).map_err(|e| format!("write {}: {e}", p.display()))?;
        }
        if name == &"alpha" {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(
                    src.join("bin/alpha"),
                    std::fs::Permissions::from_mode(0o755),
                );
            }
        }
        let archive = registry.join(format!("{name}-{version}.skdp"));
        skdp::pack_skdp(&src, &archive).map_err(|e| format!("pack {name}: {e}"))?;
        let digest = crate::codec::sha256_file(&archive)
            .map(|d| crate::codec::hex(&d))
            .map_err(|e| e.to_string())?;
        let url = archive.canonicalize().unwrap_or(archive.clone());

        let dep_json: Vec<String> = deps
            .iter()
            .map(|(dn, dr)| format!("{{\"name\": \"{dn}\", \"req\": \"{dr}\"}}"))
            .collect();
        // One metadata file per package (registry layout).
        meta_entries.push(format!(
            "{{\n  \"name\": \"{name}\",\n  \"versions\": [ {{ \"vers\": \"{version}\", \"cksum\": \"{digest}\", \"url\": \"{}\", \"deps\": [{}] }} ]\n}}\n",
            url.display(),
            dep_json.join(", ")
        ));
        std::fs::write(registry.join(format!("{name}.json")), meta_entries.pop().unwrap())
            .map_err(|e| format!("write {name}.json: {e}"))?;
    }
    let _ = meta_entries;

    // Build the binary index.
    let idx_bytes = index::build_from_registry(&registry, "")
        .map_err(|e| format!("index build: {e}"))?;
    let idx_path = root.join("index.skididx");
    std::fs::write(&idx_path, &idx_bytes).map_err(|e| e.to_string())?;

    // A tiny project depending on alpha.
    let project = root.join("project");
    std::fs::create_dir_all(&project).map_err(|e| e.to_string())?;
    std::fs::write(
        project.join("pkg.toml"),
        "[package]\nname = \"demo-app\"\nversion = \"0.1.0\"\ndescription = \"skid demo\"\n\n[dependencies]\nalpha = \"^1.0\"\n",
    )
    .map_err(|e| e.to_string())?;

    if args.dry_run {
        ui.success(&format!("would generate demo under {}", root.display()));
        return Ok(());
    }

    ui.success(&format!(
        "demo ready: {} package(s), index {}",
        pkgs.len(),
        ui::human_bytes(idx_bytes.len() as u64)
    ));
    ui.info(&format!("registry:  {}", registry.display()));
    ui.info(&format!("index:    {}", idx_path.display()));
    ui.info(&format!("project:  {}", project.display()));
    ui.info("next:");
    ui.line(&format!(
        "  cd {} && skid install --index {} --store {} --env {}",
        project.display(),
        idx_path.display(),
        root.join("cache").display(),
        root.join("env").display()
    ));
    ui.line(&format!(
        "  export PATH={}:$PATH   # then run `alpha`",
        root.join("env").join("bin").display()
    ));
    ui.line(&format!(
        "  cd {} && skid tree --index {} --store {}",
        project.display(),
        idx_path.display(),
        root.join("cache").display()
    ));
    Ok(())
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {

    #[test]
    fn a_changed_recipe_invalidates_the_built_marker() {
        let d = std::env::temp_dir().join(format!("skid-mark-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();

        let fixed = vec!["make -j8".to_string(), "make install".to_string()];
        let _ = std::fs::write(d.join(BUILT_MARKER), built_body(&fixed));
        assert!(marker_matches(&d, &fixed), "the recipe recorded must match itself");

        let before = vec!["make -j8".to_string()];
        assert!(
            !marker_matches(&d, &before),
            "a tree built without `make install` is stale once the manifest gains it"
        );

        // An older skid wrote only the stamp. Nothing is known about how
        // such a tree was built, so it must not be trusted — but a package
        // with no recipe at all still matches it.
        let _ = std::fs::write(d.join(BUILT_MARKER), BUILT_STAMP);
        assert!(!marker_matches(&d, &before), "a stamp-only marker claims no recipe");
        assert!(marker_matches(&d, &[]), "…and an empty recipe is exactly that");

        // A step containing the escape characters survives the round trip.
        let odd = vec!["echo \\n and \\\\".to_string()];
        let _ = std::fs::write(d.join(BUILT_MARKER), built_body(&odd));
        assert!(marker_matches(&d, &odd));

        assert!(!marker_matches(&d.join("nope"), &[]), "a missing marker matches nothing");
        let _ = std::fs::remove_dir_all(&d);
    }
    use super::*;

    fn parse(list: &[&str]) -> Result<Args, String> {
        parse_args(list.iter().map(OsString::from))
    }

    // -- parser ----------------------------------------------------------

    #[test]
    fn parses_subcommand_and_flags() {
        let a = parse(&["install", "--offline", "--features", "a,b", "-q"]).unwrap();
        assert_eq!(a.cmd, Cmd::Install);
        assert!(a.offline);
        assert!(a.quiet);
        assert_eq!(a.features, vec!["a".to_string(), "b".to_string()]);
    }

    #[test]
    fn long_flag_with_equals() {
        let a = parse(&["index", "build", "--index=/tmp/i.skididx", "--registry=http://r"])
            .unwrap();
        assert_eq!(a.cmd, Cmd::IndexBuild);
        assert_eq!(a.index, Some(PathBuf::from("/tmp/i.skididx")));
        assert_eq!(a.registry.as_deref(), Some("http://r"));
    }

    #[test]
    fn short_flag_clusters_and_values() {
        let a = parse(&["-qv", "install"]).unwrap();
        assert!(a.quiet);
        assert!(a.verbose);
        assert_eq!(a.cmd, Cmd::Install);

        let a = parse(&["install", "-m", "other.toml"]).unwrap();
        assert_eq!(a.manifest, Some(PathBuf::from("other.toml")));

        // clustered flag carrying an inline value: -C/tmp
        let a = parse(&["-C/tmp", "install"]).unwrap();
        assert_eq!(a.dir, Some(PathBuf::from("/tmp")));
    }

    #[test]
    fn trailing_double_dash_makes_positionals() {
        let a = parse(&["pack", "--", "--weird-dir-name"]).unwrap();
        assert_eq!(a.cmd, Cmd::Pack);
        assert_eq!(a.positional, vec!["--weird-dir-name".to_string()]);
    }

    #[test]
    fn errors_are_precise() {
        assert_eq!(parse(&["install", "--nope"]).unwrap_err(), "unknown flag '--nope' (try `skid --help`)");
        assert_eq!(parse(&["frobnicate"]).unwrap_err(), "unknown command 'frobnicate' (try `skid --help`)");
        assert_eq!(parse(&["install", "--index"]).unwrap_err(), "flag '--index' requires a value");
        assert_eq!(parse(&["install", "--features"]).unwrap_err(), "flag '--features' requires a value");
        assert!(parse(&["-Z"]).unwrap_err().contains("unknown flag '-Z'"));
    }

    #[test]
    fn aliases_map_to_commands() {
        assert_eq!(parse(&["i"]).unwrap().cmd, Cmd::Install);
        assert_eq!(parse(&["rm", "foo"]).unwrap().cmd, Cmd::Remove);
        assert_eq!(parse(&["ls"]).unwrap().cmd, Cmd::List);
        assert_eq!(parse(&["up"]).unwrap().cmd, Cmd::Update);
        assert_eq!(parse(&["help"]).unwrap().cmd, Cmd::Help);
        assert_eq!(parse(&[]).unwrap().cmd, Cmd::Help);
    }

    #[test]
    fn index_verify_subcommand() {
        let mut a = parse(&["index", "verify"]).unwrap();
        if a.cmd == Cmd::IndexBuild && a.positional.first().map(String::as_str) == Some("verify") {
            a.cmd = Cmd::IndexVerify;
            a.positional.remove(0);
        }
        assert_eq!(a.cmd, Cmd::IndexVerify);
        assert!(a.positional.is_empty());
    }

    #[test]
    fn default_args_are_sane() {
        let a = parse(&["install"]).unwrap();
        assert!(!a.offline && !a.locked && !a.frozen && !a.quiet);
        assert!(a.manifest.is_none());
        assert!(a.pos(0).is_empty());
    }

    // -- manifest editing -------------------------------------------------

    #[test]
    fn remove_dep_edits_manifest_text() {
        let text = "[package]\nname = \"x\"\nversion = \"1.0.0\"\n\n[dependencies]\na = \"^1\"\nb = \"^2\"\n\n[dev-dependencies]\nc = \"*\"\n";
        let out = remove_dep_from_text(text, "b").unwrap();
        assert!(out.contains("a = \"^1\""));
        assert!(!out.contains("b = \"^2\""));
        assert!(out.contains("[dev-dependencies]"));
        assert!(out.contains("c = \"*\""));

        let out = remove_dep_from_text(text, "c").unwrap();
        assert!(!out.contains("c = \"*\""));
        assert!(out.contains("b = \"^2\""));

        assert!(remove_dep_from_text(text, "zzz").is_err());
    }

    #[test]
    fn remove_dep_handles_quoted_and_dotted_keys() {
        let text = "[package]\nname=\"x\"\nversion=\"1.0.0\"\n\n[dependencies]\n\"weird name\" = \"*\"\n";
        let out = remove_dep_from_text(text, "weird name").unwrap();
        assert!(!out.contains("weird name"));

        let text2 = "[package]\nname=\"x\"\nversion=\"1.0.0\"\n\n[dependencies]\nfoo.bar = \"*\"\n";
        let out = remove_dep_from_text(&text2, "bar").unwrap();
        assert!(!out.contains("foo.bar"));
    }

    #[test]
    fn sha256_shape_check() {
        assert!(is_sha256(&"a".repeat(64)));
        assert!(!is_sha256(&"a".repeat(63)));
        assert!(!is_sha256(&"z".repeat(64)));
        assert!(!is_sha256(""));
    }

    #[test]
    fn json_escape_handles_control_chars() {
        assert_eq!(json_escape("a\"b\\c"), "a\\\"b\\\\c");
        assert_eq!(json_escape("line\n"), "line\\n");
        assert_eq!(json_escape("\u{1}"), "\\u0001");
        assert_eq!(json_escape("plain"), "plain");
    }

    // -- end-to-end: demo + install --------------------------------------

    fn run_cli(list: &[&str]) -> Result<(), String> {
        let args = parse(list)?;
        let ui = Ui::new(true, false);
        dispatch(&args, &ui)
    }

    #[test]
    fn demo_then_install_tree_and_list() {
        let dir = std::env::temp_dir().join(format!("skid-cli-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let root = dir.to_string_lossy().into_owned();
        let idx = format!("{root}/index.skididx");
        let store = format!("{root}/cache");
        let env = format!("{root}/env");

        // generate the demo
        run_cli(&["demo", &root]).expect("demo generation");

        // install from it, fully offline (archives are local files)
        run_cli(&[
            "install",
            "-C",
            &format!("{root}/project"),
            "--index",
            &idx,
            "--store",
            &store,
            "--env",
            &env,
            "--offline",
        ])
        .expect("install");

        // materialized tree
        assert!(
            Path::new(&format!("{env}/alpha-1.0.0/share/alpha.txt")).is_file(),
            "alpha files present"
        );
        assert!(
            Path::new(&format!("{env}/beta-1.2.0/lib/beta.txt")).is_file(),
            "beta files present"
        );
        assert!(
            Path::new(&format!("{env}/gamma-0.4.1/lib/gamma.txt")).is_file(),
            "gamma (transitive) present"
        );
        assert!(Path::new(&format!("{env}/bin/alpha")).is_file(), "exe linked into env/bin");
        assert!(Path::new(&format!("{env}/.skid-env")).is_file());

        // lockfile was written and is well-formed
        let lock_text = std::fs::read_to_string(format!("{root}/project/pkg.lock")).unwrap();
        assert!(lock_text.contains("alpha = \"1.0.0\"") || lock_text.contains("name = \"alpha\""));
        let lock = Lockfile::parse(&lock_text).unwrap();
        assert_eq!(lock.packages.len(), 3);

        // list sees the environment
        run_cli(&["list", "--env", &env, "--json"]).expect("list");
        // tree works off the lockfile
        run_cli(&["tree", "-C", &format!("{root}/project"), "--index", &idx, "--store", &store])
            .expect("tree");
        // why explains a transitive dependency
        run_cli(&[
            "why",
            "gamma",
            "-C",
            &format!("{root}/project"),
            "--index",
            &idx,
            "--store",
            &store,
        ])
        .expect("why gamma");

        // sync must succeed without re-resolving
        run_cli(&[
            "sync",
            "-C",
            &format!("{root}/project"),
            "--index",
            &idx,
            "--store",
            &store,
            "--env",
            &env,
            "--offline",
        ])
        .expect("sync");

        // gc reports without breaking the store
        run_cli(&["gc", "--store", &store, "--json"]).expect("gc");

        // doctor runs (index + manifest are present)
        run_cli(&[
            "doctor",
            "-C",
            &format!("{root}/project"),
            "--index",
            &idx,
            "--store",
            &store,
            "--env",
            &env,
        ])
        .expect("doctor");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn install_fails_cleanly_without_index() {
        let dir = std::env::temp_dir().join(format!("skid-cli-noindex-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        run_cli(&["init", "-C", &dir.to_string_lossy()]).expect("init");

        let err = run_cli(&[
            "install",
            "-C",
            &dir.to_string_lossy(),
            "--index",
            &dir.join("missing.skididx").to_string_lossy(),
            "--store",
            &dir.join("cache").to_string_lossy(),
        ])
        .unwrap_err();
        assert!(err.contains("index not found"), "err: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn remove_then_install_drops_package() {
        let dir = std::env::temp_dir().join(format!("skid-cli-rm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let root = dir.to_string_lossy().into_owned();

        run_cli(&["demo", &root]).expect("demo");
        let idx = format!("{root}/index.skididx");
        let store = format!("{root}/cache");
        let env = format!("{root}/env");
        let proj = format!("{root}/project");

        run_cli(&["install", "-C", &proj, "--index", &idx, "--store", &store, "--env", &env, "--offline"])
            .expect("install");
        assert!(Path::new(&format!("{env}/alpha-1.0.0")).is_dir());

        run_cli(&["remove", "alpha", "-C", &proj, "--index", &idx, "--store", &store, "--env", &env])
            .expect("remove");

        let text = std::fs::read_to_string(format!("{proj}/pkg.toml")).unwrap();
        assert!(!text.contains("alpha"), "dependency removed: {text}");
        assert!(!Path::new(&format!("{env}/alpha-1.0.0")).exists(), "alpha gone from env");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn frozen_detects_lockfile_drift() {
        let dir = std::env::temp_dir().join(format!("skid-cli-frozen-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let root = dir.to_string_lossy().into_owned();
        run_cli(&["demo", &root]).expect("demo");
        let idx = format!("{root}/index.skididx");
        let store = format!("{root}/cache");
        let proj = format!("{root}/project");

        run_cli(&["install", "-C", &proj, "--index", &idx, "--store", &store, "--offline"])
            .expect("install");

        // Drift: drop a package from the lockfile (as if it were edited or
        // produced by an older resolver). `--locked` must refuse.
        let lock_file = format!("{proj}/pkg.lock");
        let mut lock = Lockfile::read(Path::new(&lock_file)).unwrap();
        lock.packages.retain(|p| p.name != "gamma");
        lock.write(Path::new(&lock_file)).unwrap();

        let err = run_cli(&["install", "-C", &proj, "--index", &idx, "--store", &store, "--locked", "--offline"])
            .unwrap_err();
        assert!(err.contains("--locked"), "err: {err}");

        // A frozen run must also refuse to silently rewrite the lockfile.
        let err = run_cli(&["install", "-C", &proj, "--index", &idx, "--store", &store, "--frozen", "--offline"])
            .unwrap_err();
        assert!(err.contains("--frozen") || err.contains("--locked"), "err: {err}");
        assert!(
            Lockfile::read(Path::new(&lock_file)).unwrap().packages.len() == 2,
            "lockfile left untouched"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    // -- dep placeholders ------------------------------------------------

    #[test]
    fn dep_placeholders_resolve_to_installed_dirs() {
        let d = std::env::temp_dir().join(format!("skid-dep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("ncurses-6.5.0")).unwrap();

        let got = expand_dep_dirs(
            "CFLAGS=-I{dep:ncurses}/include LDFLAGS='-L{dep:ncurses}/lib'",
            &d,
        )
        .unwrap();
        assert_eq!(
            got,
            format!(
                "CFLAGS=-I{}/ncurses-6.5.0/include LDFLAGS='-L{}/ncurses-6.5.0/lib'",
                d.display(),
                d.display()
            )
        );
        // plain steps pass through untouched
        assert_eq!(expand_dep_dirs("make -j4", &d).unwrap(), "make -j4");
        // an unresolvable dependency is a clear error, not a literal path
        let err = expand_dep_dirs("{dep:nope}", &d).unwrap_err();
        assert!(err.contains("nope"), "err: {err}");
        let _ = std::fs::remove_dir_all(&d);
    }

    // -- upgrade ----------------------------------------------------------

    #[test]
    fn parses_upgrade_command() {
        assert_eq!(parse(&["upgrade"]).unwrap().cmd, Cmd::Upgrade);
        let a = parse(&["self-update", "--check"]).unwrap();
        assert_eq!(a.cmd, Cmd::Upgrade);
        assert!(a.check, "--check must survive parsing");
        assert!(!parse(&["upgrade"]).unwrap().check);
    }

    #[test]
    fn upgrade_reads_the_binary_out_of_a_release_tarball() {
        let dir = std::env::temp_dir().join(format!("skid-upg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let src = dir.join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("skid"), b"\x7fELF a fake binary").unwrap();
        std::fs::write(src.join("LICENSE"), b"Apache-2.0").unwrap();
        let tarball = dir.join("release.tar.gz");
        crate::tar::pack_tar(&src, &tarball).unwrap();

        let bin = extract_skid_binary(&tarball).unwrap();
        assert_eq!(bin, b"\x7fELF a fake binary");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn upgrade_refuses_an_archive_without_the_binary() {
        let dir = std::env::temp_dir().join(format!("skid-upg2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let src = dir.join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("README"), b"nothing here").unwrap();
        let tarball = dir.join("release.tar.gz");
        crate::tar::pack_tar(&src, &tarball).unwrap();

        let err = extract_skid_binary(&tarball).unwrap_err();
        assert!(err.contains("no `skid`"), "err: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
