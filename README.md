# skid

**A system package manager for Linux.** Installs programs, libraries and
tools onto the machine — like `apt`, `apk` and `pacman`, not like a language
toolchain.

```console
$ sudo skid install htop
→ updating manifests
→ found htop 3.3.0 in manifests/H/htop
→ fetching htop-3.3.0-x86_64-glibc.tar.gz
→ installing to /opt/skid/htop-3.3.0
          ok htop 3.3.0 → /usr/local/bin/htop
$ htop
```

Written in Rust with **zero external crates**. The binary index, the
dependency solver, the content-addressed store, the reflink materializer,
the archive formats, SHA-256 + deflate, the epoll HTTP client, the progress
UI and the argument parser are all in-tree; the only non-`std` code is raw
`extern "C"` OS bindings (`mmap`, `flock`, `ioctl`, `epoll`, `FICLONE`).

---

## Install

```console
$ curl -fsSL https://raw.githubusercontent.com/discoveryos/skid/main/install.sh | sh
→ downloaded skid v0.1.0 (aarch64)
          ok skid 0.1.0 → /usr/local/bin/skid
```

[`install.sh`](install.sh) detects the architecture, downloads the matching
prebuilt from GitHub Releases and puts it on `PATH` — into `$SKID_PREFIX/bin`
(default `/usr/local/bin`), using `sudo` only when that is not writable and
falling back to `~/.local/bin` if sudo is unavailable. When no prebuilt
matches your architecture it clones the repo and builds with `cargo`.

Once installed, skid keeps itself current:

```console
$ skid upgrade --check
→ checking github.com/discoveryos/skid for the latest release
skid 0.1.1 → 0.1.3 available
        info run `skid upgrade` to install it

$ skid upgrade
→ downloading https://github.com/discoveryos/skid/releases/download/v0.1.3/skid-v0.1.3-aarch64-linux.tar.gz
skid 0.1.1 → 0.1.3
        info replaced /usr/local/bin/skid
```

The release archive is unpacked with skid's own extractor, and the new
binary is renamed over the running one — atomic, and the process already
executing keeps its image until you run it again. Nothing else moves: the
store, the index and every installed package stay where they are. `sudo`
is asked for only when the binary's directory is not writable by you.

| Asset | Size | |
| --- | --- | --- |
| `skid-v0.1.3-x86_64-linux.tar.gz` | see `./release.sh` | x86_64, static `musl` |
| `skid-v0.1.3-aarch64-linux.tar.gz` | see `./release.sh` | aarch64, static `musl` |

Both prebuilts are **static `musl` PIE binaries**, so one archive per
architecture runs on any Linux distribution — no `libc` version coupling and
no dynamic loader required. Any other architecture falls back to building
from source, and the cross build needs no cross toolchain because `rust-lld`
links it:

```console
$ rustup target add x86_64-unknown-linux-musl
$ RUSTFLAGS="-C linker=rust-lld" cargo build --release --target x86_64-unknown-linux-musl
```

| Variable | Effect |
| --- | --- |
| `SKID_VERSION` | which release to install (default `0.1.0`) |
| `SKID_URL` | exact archive URL, bypassing the release lookup |
| `SKID_PREFIX` | install prefix (default `/usr/local`) |
| `SKID_FORCE=1` | reinstall even if `skid` is already on `PATH` |
| `SKID_BUILD=1` | skip the download and always build from source |

```console
$ SKID_BUILD=1 curl -fsSL https://raw.githubusercontent.com/discoveryos/skid/main/install.sh | sh
```

---

## How it works

skid is built around a **manifests repository** — a GitHub repo, arranged
like Microsoft's winget repo, that says what exists and where to get it.

```text
skid-manifests/
  manifests/
    A/alpha/
      src.skoml       where the source lives + what it needs to build
      release.skoml   prebuilt download template + the executable for PATH
      build.skoml     how to rebuild for this architecture / libc
    B/beta/
      …
    H/htop/
      …
```

All 26 letter folders `A`–`Z` exist in the repo (each holds a `.gitkeep`,
since git does not track empty directories), so a new package always has an
obvious home; names starting with a digit or symbol go under `#`.

`skid install <pkg>` then does, in order:

1. **asks for sudo** — installs are machine-wide;
2. **updates the index** — `git pull` on the manifests repo, then compiles it
   into the binary `SKIDIDX1` index;
3. **searches the manifests** — finds the package under its A–Z letter;
4. **picks a build** — a prebuilt matching `arch` + `libc` (`glibc`/`musl`)
   from `release.skoml`, or a source build from `build.skoml` when nothing
   fits;
5. **installs** — extracts into `/opt/skid/<name>-<version>` and links the
   main executable into `/usr/local/bin`;
6. **builds** — when `build.skoml` declares a recipe (`build with …`),
   every tool in `requires` is first checked on `PATH` — the run stops
   with the missing names before anything is written — then the tree is
   unshared from the store so the recipe can write to it, the recipe runs,
   and the sources it never touched are deleted: an installed package
   carries its program, not the tree it was compiled from.
   Recipes that do not pick a C dialect themselves run with
   `CFLAGS="-O2 -std=gnu17 …"`: GCC 15 made `-std=gnu23` the default, where
   `bool`/`true`/`false` are keywords and `int f()` means `int f(void)`, and
   GCC 14 had already turned implicit declarations and pointer mismatches
   into errors. `-O2` is included because exporting `CFLAGS` stops
   `configure` from adding its own. A step that sets `CFLAGS` on the command
   line overrides all of it.

`skid remove <pkg>` reverses exactly that: it drops every `PATH` entry
pointing into `/opt/skid/<pkg>-<version>`, then deletes the tree file by
file behind a progress bar. Whatever only that package needed goes with
it — its dependency closure is swept when no other installed package still
needs it, so `skid remove htop` does not leave `ncurses` behind — while
anything still required elsewhere stays.

Packages live in `/opt/skid`, one directory per version, so two versions of
the same program never fight. `/usr/local/bin` holds only symlinks, which
makes `skid remove` a single `unlink`.

### The three `.skoml` files

`.skoml` is an English-like manifest dialect — one statement per line, no
braces, no indentation rules.

**`src.skoml`** — the source, and everything needed to build it:

```text
package is htop
version is 3.3.0
the source lives at https://github.com/htop-dev/htop
depends on ncurses ^6
requires gcc
requires make
```

`requires` lists the **build dependencies** — compilers, languages and code
generators (`gcc`, `clang`, `make`, `cmake`, `cargo`, `python3`, `go`, …).
skid checks they are present before attempting a source build and tells you
what to install if they are not.

**`release.skoml`** — the prebuilt artifact and the executable that must end
up on `PATH`:

```text
release is https://dl.example/htop-{version}-{arch}-{libc}.tar.gz
main executable is bin/htop
```

**`build.skoml`** — the recipe used when no prebuilt fits this machine:

```text
build with ./autogen.sh
build with ./configure --prefix={prefix} CPPFLAGS=-I{dep:ncurses}/include LDFLAGS=-L{dep:ncurses}/lib
build with make -j{jobs}
build produces bin/htop
```

Placeholders — `{version}` `{name}` `{arch}` `{libc}` `{prefix}` `{jobs}` —
are substituted at install time, so one manifest serves x86_64/aarch64 ×
glibc/musl.

`{dep:NAME}` is the exception: it expands to **another package's install
directory** under the same prefix, which is how a recipe reaches its
dependencies' headers and libraries. Dependencies are installed first, so
the directory is always there when the build runs; naming one that is not
installed fails the build with a message naming the package instead of
leaving a literal `{dep:…}` for the shell to trip over.

### Commands

| Command | What it does |
| --- | --- |
| `skid install <pkg>…` | update index, resolve, install system-wide (sudo) |
| `skid install` | install the package set in `./pkg.toml` into `./env` |
| `skid remove <pkg>` | uninstall: unlink from `PATH`, delete the tree, sweep orphaned deps |
| `skid search <term>` | search the manifests checkout (falls back to the index) |
| `skid update-index` | `git pull` the manifests repo, rebuild the index |
| `skid upgrade [--check]` | self-update: fetch the newest release and swap this binary |
| `skid sync` | install exactly what `pkg.lock` says |
| `skid update` | drop the lockfile and re-resolve |
| `skid gc [--dry-run]` | prune unreferenced CAS objects and stale staging dirs |
| `skid index build <dir>` | compile manifests or a registry dir into `index.skididx` |
| `skid index verify` | structural validation (mmap + bounds + FNV checksum) |
| `skid pack <dir> [-o f]` | pack a directory into a `.skdp` / `.tar` / `.tar.gz` archive |
| `skid unlock` | remove `pkg.lock` |
| `skid doctor` | store / index / lockfile / env / filesystem diagnostics |
| `skid tree` · `skid why <pkg>` | explain the resolved dependency graph |
| `skid list [--json]` | what is materialized in the environment |
| `skid demo [dir]` | generate a self-contained demo registry |

Options: `--offline`, `--locked`, `--frozen`, `--manifests <dir>`,
`--index`, `--store`, `--env`, `--prefix`, `--features a,b`,
`--no-default-features`, `--include-dev`, `--target <triple>`, `-C <dir>`,
`-m <file>`, `--dry-run`, `--json`, `-q`, `-v`. Run `skid --help`.

Environment: `$SKID_CACHE` (store root), `$SKID_INDEX`, `$SKID_ENV`,
`$SKID_MANIFESTS` (manifests checkout), `$SKID_REGISTRY`, `$NO_COLOR`,
`$SKID_INDEX_VERIFY=1` (verify the index checksum on every open).

---

## Archive formats

| Format | Notes |
| --- | --- |
| `.skdp` | skid's native format: 64-byte header, central file table, per-entry deflate, embedded `pkg.toml`, FNV-1a64 checksum |
| `.tar` | POSIX ustar — read and written |
| `.tar.gz` | ustar inside gzip — read and written |
| `.tar.bz2` | ustar inside bzip2 — read and written (Huffman + MTF + BWT inverse, CRCs checked) |
| `.tar.xz` | ustar inside xz — read (XZ container: streams, blocks, index, footer; LZMA2 range coder with a dictionary ring; CRC32 / CRC64 / SHA-256 / none checks) |

All five share one extractor with parallel fan-out across CPU cores and
`safe_join` path-traversal protection (no `..`, no absolute paths). The
format is sniffed from **magic bytes**, never the file name.
`.zip` is **not** supported — it is deflate-only and a `.tar.gz` covers the
same ground. The xz decoder had to be written from scratch (range coder,
dictionary ring, block/index/footer walker) because skid has zero external
crates; filters other than LZMA2 — the optional BCJ executable filters —
are rejected with a clear error rather than mis-decoded.

Packing is deterministic — lexicographic sort, fixed field order — so the
same directory always produces byte-identical archives.

---

## Architecture

```text
manifests/ (GitHub) ──git pull──► .skoml parser ──► SKIDIDX1 (mmap cache)
                                                        │
pkg.toml ──parse──► Manifest ───────────────────────────┤
                                                        ▼
                                             solver (conflict-driven)
                                                        │
                                                        ▼
                                     pkg.lock (deterministic, pre-flattened)
                                                        │
                     ┌──────────────────────────────────┴──────────────────┐
                     ▼                                                     ▼
              archive CAS ──reflink/hardlink──► .staging-<uuid> ──rename()──► /opt/skid/<pkg>-<ver>
              ~/.cache/skid/cas/…                  (same filesystem)          + /usr/local/bin symlinks
```

### Binary index (`SKIDIDX1`)

```text
header 56 B | PkgRec[] 16 B | CandRec[] 48 B | DepRec[] 32 B | string pool
```

All offsets are relative `u32`s, sections are 4-byte aligned, and the body
carries an FNV-1a64 checksum. `IndexView::open` mmaps the file and slices it
into `#[repr(C)]` views, so candidate lists and dependency edges are plain
`&[CandRec]` / `&[DepRec]` slices — the solver never copies an edge. Lookups
are binary search over the sorted package table.

The manifests `.skoml` files are compiled into this format once per
`update-index`, so installs read a mmap'd binary rather than re-parsing text.

### Solver

A conflict-driven backtracking solver whose *only* state is the decision
stack; the requirement map is replayed from scratch after every push/pop,
which makes backtracking trivially correct. Each conflict learns a
**nogood** — the blamed decision set — and any future decision set
containing a nogood is pruned. Candidate order is newest-first with yanked
versions excluded; package selection uses minimum-remaining-values with name
tie-breaking, so results are deterministic run to run.

Markers (`os = "linux"`, `cfg(...)`, target triples), optional dependencies,
feature unification and pre-release rules are all handled during replay.

Conflicts print the chain that produced them:

```text
error: cannot resolve dependencies: no version of y satisfies all of the above
  conflict chain:
    root requires x ^1.0
    x 1.0.0 requires y ^1.0
    root requires z ^1.0
    z 1.0.0 requires y ^2.0
    no version of y satisfies all of the above
```

### Content-addressed store

```text
~/.cache/skid/
  cas/archives/sha256/<xx>/<hash>   whole archives (0444)
  cas/files/sha256/<xx>/<hash>       individual extracted files (0444/0555)
  cas/refs/<env>.txt                 which environments reference which hashes
  cas/global.lock                    RAII flock for the whole store
  manifests/                         git checkout of the manifests repo
  http/<fnv64(url)>                  cached HTTP responses
  tmp/                               staging for atomic inserts
```

Deduplication happens twice: an archive is stored once no matter how many
projects install it, and individual *files* are keyed by SHA-256, so two
versions sharing 90 % of their bytes store those bytes once. `gc` walks the
reference files — link counting alone would be wrong on CoW filesystems,
where clones keep `st_nlink == 1`.

### Materializer

For every file: **reflink** (`FICLONE` / `clonefile` /
`FSCTL_DUPLICATE_EXTENTS`) → **hardlink** (with `chmod 0555` and a
link-break-and-copy when the executable bit disagrees) → **copy**. The tree
is built in `.staging-<pid>-<nanos>` on the *same* filesystem as the
destination and committed with a single `rename()`, so an interrupted
install leaves the previous state fully intact.

### Codecs

* SHA-256 — streaming and one-shot, pure Rust, test-vector verified
* FNV-1a64 (index + archive checksums), CRC-32 (gzip trailer)
* RFC 1951 inflate: stored / fixed-Huffman / dynamic-Huffman blocks
* fixed-Huffman LZ77 deflate with a stored-block fallback
* gzip container (compress + decompress)

### Networking

`net.rs` is a hand-rolled non-blocking HTTP/1.1 client: raw
`epoll_create1`/`epoll_ctl`/`epoll_wait` (falling back to `poll(2)` where
epoll is unavailable), `connect` + `EINPROGRESS` driven by an explicit
deadline, a keep-alive connection pool, chunked transfer decoding, gzip
content decoding, redirects, and an on-disk response cache for offline
replays. The client itself speaks **plain `http://` only**: writing TLS from
scratch would be a security liability in a package manager. `https://`
artifacts are downloaded by shelling out to `curl`/`wget` (the same way the
manifests index leans on `git`), and if neither is on `PATH` skid says so
instead of pretending. Local paths always work.

### CLI

The parser is an explicit state machine over `OsString`s — `--flag`,
`--flag=value`, clustered shorts (`-qv`), `-C/tmp`, `--` end-of-options —
with precise errors and exit code 2 for usage mistakes. Output goes through
`ui.rs`, which renders colour, progress bars and aligned tables using
`ioctl(TIOCGWINSZ)` for width and degrades to plain text when stdout is not
a TTY or `NO_COLOR` is set.

Long operations draw one mutable line rather than spamming the terminal —
fetch, materialize and uninstall all report `i/total`, a percentage, the
average throughput and a remaining-time estimate:

```text
[########----------------]  33% fetch beta@1.2.0 1/3  33% · 5.3 KiB/s · ETA <1s
[################------]  71% beta-1.2.0/pkg.toml 5/7  71% · 1.8 KiB/s · ETA <1s
[#####---]  67% remove alpha-1.0.0/share/alpha.txt 2/3  67% · 8.2 KiB/s
```

`progress_line` is a pure function of `(width, fraction, done, total,
label, rate, eta)`, so the exact rendering — including width fitting and
ANSI-safe truncation — is unit tested without a terminal.

---

## Package set file

`pkg.toml` is written by a human; `pkg.lock` is written by skid and is
byte-for-byte deterministic. This is how you describe a *machine's* package
set — the equivalent of a provisioned server's package list.

```toml
[package]
name = "workstation"
version = "0.1.0"

[dependencies]
htop = "^3.0"
ripgrep = { version = "^14", features = ["fast"] }

[target.'cfg(os = "linux")'.dependencies]
linux-only = "*"

[dev-dependencies]          # only with --include-dev
```

Path and git dependencies are rejected — everything resolves through the
manifests index.

```text
# skid lockfile v1 — machine-generated, do not edit
version = 1
root = "workstation"
root_version = "0.1.0"

[[package]]
name = "htop"
version = "3.3.0"
url = "http://dl.example/htop-3.3.0-x86_64-glibc.tar.gz"
sha256 = "8f…64 hex chars…"
features = []
deps = ["ncurses@6.5"]
```

The lockfile is **pre-flattened**: every package carries its resolved
`name@version` edges, so `--locked --offline` verification needs no solver
work at all.

---

## Building

```console
$ cargo build --release
$ cargo test          # 100+ tests: unit tests per module + tests/cli.rs
$ ./release.sh        # both static prebuilts: skid-v0.1.3-{x86_64,aarch64}-linux.tar.gz
```

Release profile: `opt-level = "z"`, `lto`, `codegen-units = 1`,
`panic = "abort"`, `strip`. Stripped sizes on this platform:

| Build | Size |
| --- | --- |
| `aarch64-unknown-linux-gnu` (dynamic, `cargo build --release`) | 773 KiB |
| `aarch64-unknown-linux-musl` (static, shipped prebuilt) | 814 KiB |
| `x86_64-unknown-linux-musl` (static, shipped prebuilt) | 944 KiB |
| `std` hello-world baseline, same profile | 325 KiB |

The `std` baseline is roughly a third of a dynamic build, so skid's own code
— index, solver, codecs, HTTP client, TOML/JSON/.skoml parsers, CLI — costs
about 450 KiB. The static builds are larger because they bundle `musl`'s
`libc.a`, which is the price of running on any distribution without a loader.

`tests/cli.rs` drives the *built executable*: `demo`, `install`, `tree`,
`why`, `list`, `doctor`, `gc`, `sync`, `remove`, `pack`, asserting on exit
codes, stderr messages and the files that end up on disk — including
executing the materialized binary. Network tests spawn a real single-threaded
HTTP/1.1 server on `127.0.0.1:0` and cover keep-alive reuse, chunked bodies,
gzip bodies, redirects, the response cache and event-loop timeouts.

---

## Limitations

* **No TLS in the HTTP client** — it speaks `http://` only. `https://`
  artifact URLs are delegated to `curl`/`wget`, and the manifests repo is
  fetched with `git`; skid bundles neither, and never downgrades to plain
  HTTP on its own.
* **IPv4 only** (`gethostbyname`); no IPv6.
* **Source builds need the toolchain present** — `build.skoml` declares
  `requires gcc` etc., and skid checks `PATH` before starting; it does not
  install compilers for you.
* `epoll` is used on Linux; the `poll(2)` fallback keeps the loop working in
  restricted containers. The `kqueue`/`WSAEventSelect` cfg paths are
  scaffolded but not exercised on this build host.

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
  manifest.rs  mini-TOML parser + typed package-set manifest
  skoml.rs     English-like .skoml manifest dialect
  manifests.rs A–Z manifests repo walk, search, index compilation
  json.rs      recursive-descent JSON (registry metadata)
  index.rs     binary index builder + zero-copy reader
  solver.rs    conflict-driven backtracking resolver
  lockfile.rs  deterministic pkg.lock
  store.rs     content-addressed store + gc + reference tracking
  linker.rs    plan → stage → link → atomic commit
  skdp.rs      native archive creator/reader/parallel extractor
  tar.rs       ustar/GNU/pax tar reader + deterministic writer
  bzip2.rs     bzip2 decoder (Huffman, MTF, BWT inverse, CRC-32)
  archive.rs   magic-byte sniffing: .skdp / .tar / .tar.gz / .tar.bz2
  net.rs       epoll event loop, connection pool, HTTP/1.1 client
tests/cli.rs   end-to-end executable tests
demo/          walkthrough script for the generated demo
```

## License

Apache-2.0.
