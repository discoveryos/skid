# skid

A complete package manager written in Rust with **zero external crates**.

Everything is in-tree: the binary index, the dependency solver, the
content-addressed store, the reflink materializer, the archive format,
SHA-256 + deflate, the epoll HTTP client, the progress UI and the argument
parser. The only non-`std` code is raw `extern "C"` OS bindings
(`mmap`, `flock`, `ioctl`, `epoll`, `FICLONE`, `WSAEventSelect`).

```toml
[dependencies]        # Cargo.toml has none — by design
```

---

## Quick start

```console
$ cargo build --release
$ ./target/release/skid demo /tmp/demo      # generates a registry + project
$ cd /tmp/demo/project
$ skid install --index ../index.skididx --store ../cache --env ../env --offline
→ reading index ../index.skididx
→ resolving dependencies
          ok wrote project/pkg.lock
→ fetching 3 package(s)
→ materializing 7 file(s) into ../env
          ok installed 3 package(s), 7 file(s), 272 B in 42ms
        info environment: ../env

$ ../env/bin/alpha
alpha 1.0.0
$ skid tree --index ../index.skididx --store ../cache
demo-app (3 packages)
alpha 1.0.0
└─ beta 1.2.0
   └─ gamma 0.4.1
```

`skid demo <dir>` builds a three-package registry (`alpha → beta → gamma`),
packs the archives, compiles the binary index and writes a project that
depends on `alpha` — so the whole pipeline can be exercised offline in one
command.

---

## Commands

| Command | What it does |
| --- | --- |
| `skid init` | create a starter `pkg.toml` |
| `skid install` | solve → lock → fetch → materialize `./env` (`i`) |
| `skid remove <pkg>` | delete a dependency from `pkg.toml`, re-resolve, reinstall |
| `skid sync` | install exactly what `pkg.lock` says (no re-solving) |
| `skid update` | drop the lockfile and re-resolve |
| `skid gc [--dry-run]` | prune unreferenced CAS objects and stale staging dirs |
| `skid index build <dir>` | compile a registry directory into `index.skididx` |
| `skid index verify` | structural validation of the index (mmap + bounds + FNV) |
| `skid pack <dir> [-o f]` | pack a directory into a deterministic `.skdp` archive |
| `skid unlock` | remove `pkg.lock` |
| `skid doctor` | store / index / lockfile / env / filesystem diagnostics |
| `skid tree` | resolved dependency tree |
| `skid why <pkg>` | shortest explanation chain for a package |
| `skid list [--json]` | what is materialized in the environment |
| `skid demo [dir]` | generate the self-contained demo registry |

Options: `--offline`, `--locked`, `--frozen`, `--features a,b`,
`--no-default-features`, `--include-dev`, `--include-build`,
`--target <triple>`, `--index`, `--registry`, `--store`, `--env`,
`-C <dir>`, `-m <file>`, `--dry-run`, `--json`, `-q`, `-v`.
Run `skid --help` for the full list.

Environment variables: `$SKID_CACHE` (store root), `$SKID_INDEX`,
`$SKID_ENV`, `$SKID_REGISTRY`, `$NO_COLOR`, `$SKID_INDEX_VERIFY=1` (verify
the index checksum on every open).

---

## Manifest and lockfile

`pkg.toml` is written by a human; `pkg.lock` is written by skid and is
byte-for-byte deterministic.

```toml
[package]
name = "demo-app"
version = "0.1.0"

[dependencies]
alpha = "^1.0"                     # caret / tilde / comparators / X-ranges
beta  = { version = "~1.2", features = ["fast"], optional = true }

[target.'cfg(os = "linux")'.dependencies]
linux-only = "*"

[dev-dependencies]                 # only with --include-dev
```

Path and git dependencies are rejected in v1 — everything resolves through
the registry index.

```text
# skid lockfile v1 — machine-generated, do not edit
version = 1
root = "demo-app"
root_version = "0.1.0"

[[package]]
name = "beta"
version = "1.2.0"
url = "/tmp/demo/registry/beta-1.2.0.skdp"
sha256 = "8f…64 hex chars…"
features = []
deps = ["gamma@0.4.1"]
```

The lockfile is **pre-flattened**: every package carries its resolved
`name@version` edges, so `--locked --offline` verification needs no solver
work at all.

---

## Architecture

```text
pkg.toml ──parse──► Manifest ──┐
                               ▼
 index.skididx ──mmap──► IndexView ──► solver (CDCL-ish) ──► Resolution
 (zero-copy)            (zero-copy)         │
                                            ▼
                              pkg.lock (deterministic)
                                            │
                     ┌──────────────────────┴───────────────────────┐
                     ▼                                              ▼
              archive CAS  ──reflink/hardlink──►  .staging-<uuid> ──rename()──► ./env
              ~/.cache/skid/cas/…                 (same filesystem)
```

### Binary index (`SKIDIDX1`)

```text
header 56 B | PkgRec[] 16 B | CandRec[] 48 B | DepRec[] 32 B | string pool
```

All offsets are relative `u32`s, sections are 4-byte aligned, and the whole
body carries an FNV-1a64 checksum. `IndexView::open` mmaps the file and
slices it into `#[repr(C)]` views — candidate lists and dependency edges are
plain `&[CandRec]` / `&[DepRec]` slices, so the solver never copies an
edge. Lookups are binary search over the sorted package table.

### Solver

A conflict-driven backtracking solver whose *only* state is the decision
stack; the requirement map is replayed from scratch after every push/pop,
which makes backtracking trivially correct. Every clause carries an
`Origin` (`Root` / `Dep(decision)`), so conflicts print the chain that
produced them:

```text
error: cannot resolve dependencies: no version of y satisfies all of the above
  conflict chain:
    root requires x ^1.0
    x 1.0.0 requires y ^1.0
    root requires z ^1.0
    z 1.0.0 requires y ^2.0
    no version of y satisfies all of the above
```

Each conflict learns a **nogood** (the blamed decision set); any future
decision set containing a nogood is pruned — the useful core of CDCL
learning without a clause database. Candidate order is newest-first with
yanked versions excluded; package selection uses minimum-remaining-values
with name tie-breaking, so results are deterministic run to run.

Markers (`os = "linux"`, `cfg(...)`, target-triple shorthand), optional
dependencies, feature unification with `dep:` edges, and pre-release rules
are all handled during replay.

### Content-addressed store

```text
~/.cache/skid/
  cas/archives/sha256/<xx>/<hash>   whole .skdp files (0444)
  cas/files/sha256/<xx>/<hash>       individual extracted files (0444/0555)
  cas/refs/<env>.txt                 which environments reference which hashes
  cas/global.lock                    RAII flock for the whole store
  http/<fnv64(url)>                  cached HTTP responses
  tmp/                               staging for atomic inserts
```

Deduplication happens twice: an archive is stored once no matter how many
projects install it, and individual *files* are keyed by SHA-256, so two
library versions sharing 90 % of their bytes store those bytes once.
`gc` walks the reference files (link counting alone would be wrong on CoW
filesystems, where clones keep `st_nlink == 1`).

### Materializer

For every file: **reflink** (`FICLONE` / `clonefile` /
`FSCTL_DUPLICATE_EXTENTS`) → **hardlink** (with `chmod 0555` and a
link-break-and-copy when the executable bit disagrees) → **copy**. The
whole tree is built in `.staging-<pid>-<nanos>` on the *same* filesystem as
the destination and committed with a single `rename()`, so an interrupted
install leaves the previous environment fully intact. Executables are also
exposed as `env/bin/<name>`.

### `.skdp` archives

```text
64 B header: "SKDP" | version | flags | entry_count | string table off/len
             | data blob off | FNV-1a64 of stored blobs | meta off/len
40 B × N central file table: path_off/len | mode | flags | data_off
             | unpacked_size | stored_size
string table (sorted relative paths) · embedded pkg.toml · data blobs
```

Packing is deterministic (lexicographic sort, fixed field order), paths are
run through `safe_join` (no `..`, no absolute paths), each entry is
deflate-compressed only when that actually shrinks it, and extraction fans
out across CPU cores — parents are created sequentially first so workers
never race on `mkdir`. The embedded manifest means reading a package's
dependencies takes a header read and a few hundred bytes: no extraction.

### Codecs

* SHA-256 — streaming and one-shot, pure Rust, test-vector verified
* FNV-1a64 (index + archive checksums), CRC-32 (gzip trailer)
* RFC 1951 inflate: stored / fixed-Huffman / dynamic-Huffman blocks
* fixed-Huffman LZ77 deflate with a stored-block fallback, `compress_if_better`
* gzip container (compress + decompress)

### Networking

`net.rs` is a hand-rolled non-blocking HTTP/1.1 client: raw
`epoll_create1`/`epoll_ctl`/`epoll_wait` (falling back to `poll(2)` where
epoll is unavailable), `connect` + `EINPROGRESS` driven by an explicit
deadline, a keep-alive connection pool, chunked transfer decoding, gzip
content decoding, redirects, and an on-disk response cache for offline
replays. `https://` is rejected with a clear message rather than silently
downgraded — TLS is out of scope for this build.

### CLI

The parser is an explicit state machine over `OsString`s — `--flag`,
`--flag=value`, clustered shorts (`-qv`), `-C/tmp`, `--` end-of-options —
with precise errors (`unknown flag`, `requires a value`) and exit code 2
for usage mistakes. Output goes through `ui.rs`, which renders colour,
progress bars and aligned tables using `ioctl(TIOCGWINSZ)` for width and
degrades to plain text when stdout is not a TTY or `NO_COLOR` is set.

---

## Measured numbers

| | |
| --- | --- |
| Binary | **660 296 B** stripped (`opt-level = "z"`, `lto`, `codegen-units = 1`, `panic = "abort"`) |
| …of which `std` baseline | 332 592 B for a hello-world with the same profile |
| Cold install (3 pkgs, 7 files) | ~70 ms wall |
| Warm `sync` | ~60 ms wall |
| Index open + solve + tree | ~8 ms wall |
| Tests | 93 (88 unit + 5 integration), no warnings |

The brief targeted 300–600 KiB; a `std` hello-world with this profile is
already 333 KiB on this platform, so skid's own code costs ~330 KiB for the
index, solver, codecs, HTTP client, TOML/JSON parsers and CLI together.

---

## Testing

```console
$ cargo test          # 93 tests: unit tests in each module + tests/cli.rs
```

`tests/cli.rs` drives the *built executable*: it runs `demo`, `install`,
`tree`, `why`, `list`, `doctor`, `gc`, `sync`, `remove`, `pack` and asserts
on exit codes, stderr messages and the files that end up on disk (including
executing the materialized `env/bin/alpha`).

The network tests spawn a real single-threaded HTTP/1.1 server on
`127.0.0.1:0` and cover keep-alive reuse (one TCP handshake for two
requests), chunked bodies, gzip bodies, redirects, the response cache and
event-loop timeouts.

## Limitations

* TLS is not implemented — `https://` registries are rejected, not
  downgraded. Local file paths and `http://` work.
* Registry-only: path and git dependencies are rejected at manifest parse
  time.
* IPv4 only (`gethostbyname`); no IPv6.
* `epoll` is used on Linux; the `poll(2)` fallback keeps the loop working
  in restricted containers. The `kqueue`/`WSAEventSelect` cfg paths are
  scaffolded but not exercised here (Linux/aarch64 build host).

## Layout

```text
src/
  main.rs      binary entry → cli::run
  lib.rs       module tree
  cli.rs       argument state machine + every subcommand
  ui.rs        colour, progress bars, tables, human sizes
  sys.rs       mmap, flock, reflink/hardlink, ioctl, epoll bindings
  codec.rs     SHA-256, FNV-1a64, CRC-32, inflate/deflate, gzip
  semver.rs    versions, ranges, platform triples, target markers
  manifest.rs  mini-TOML parser + typed manifest
  json.rs      recursive-descent JSON (registry metadata)
  index.rs     binary index builder + zero-copy reader
  solver.rs    conflict-driven backtracking resolver
  lockfile.rs  deterministic pkg.lock
  store.rs     content-addressed store + gc + reference tracking
  linker.rs    plan → stage → link → atomic commit
  skdp.rs      archive creator/reader/parallel extractor
  net.rs       epoll event loop, connection pool, HTTP/1.1 client
tests/cli.rs   end-to-end executable tests
demo/          walkthrough script for the generated demo
```

## License

MIT OR Apache-2.0.
