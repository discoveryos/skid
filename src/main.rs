//! skid command-line entry point.
//!
//! The binary is a thin wrapper: it parses argv with the hand-rolled parser
//! in [`skid::cli`] and dispatches into the library.

use std::process::ExitCode;

fn main() -> ExitCode {
    skid::cli::run(std::env::args_os())
}
