//! skid — a complete package manager with zero external dependencies.
//!
//! Everything lives in this crate: binary mmap index, CDCL solver, content-
//! addressed store, reflink materializer, `.skdp` archives, SHA-256 + deflate
//! codecs, an epoll/kqueue HTTP client, and the CLI itself. The only
//! non-`std` code is raw `extern "C"` OS bindings in [`sys`].


pub mod bzip2;
pub mod build;
pub mod archive;
pub mod cli;
pub mod codec;
pub mod index;
pub mod json;
pub mod linker;
pub mod lockfile;
pub mod manifest;
pub mod manifests;
pub mod net;
pub mod semver;
pub mod skdp;
pub mod skoml;
pub mod solver;
pub mod store;
pub mod sys;
pub mod tar;
pub mod ui;
pub mod xz;

