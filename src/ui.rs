//! ui.rs — terminal output: ANSI colour, progress bars, spinners and
//! aligned tables. All rendering is width-aware (TIOCGWINSZ) and degrades
//! to plain text when stdout is not a TTY or `NO_COLOR`/`--quiet` is set.
//!
//! Rendering functions are pure (they take the width as an argument) so the
//! tests can assert exact output without a terminal.

use std::io::{self, IsTerminal, Write};
use std::time::{Duration, Instant};

use crate::sys::term_width;

// ===========================================================================
// Colour helpers
// ===========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Color {
    Reset,
    Red,
    Green,
    Yellow,
    Blue,
    Magenta,
    Cyan,
    Dim,
    Bold,
}

impl Color {
    pub fn code(self) -> &'static str {
        match self {
            Color::Reset => "\x1b[0m",
            Color::Red => "\x1b[31m",
            Color::Green => "\x1b[32m",
            Color::Yellow => "\x1b[33m",
            Color::Blue => "\x1b[34m",
            Color::Magenta => "\x1b[35m",
            Color::Cyan => "\x1b[36m",
            Color::Dim => "\x1b[2m",
            Color::Bold => "\x1b[1m",
        }
    }
}

/// Wrap `text` in a colour if colour output is enabled.
pub fn paint(enabled: bool, color: Color, text: &str) -> String {
    if enabled {
        format!("{}{}{}", color.code(), text, Color::Reset.code())
    } else {
        text.to_string()
    }
}

/// Colour is on when: stdout is a TTY, `NO_COLOR` is unset, and we are not
/// inside a dumb terminal.
pub fn color_enabled() -> bool {
    if std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    if std::env::var("TERM").map(|t| t == "dumb").unwrap_or(false) {
        return false;
    }
    io::stdout().is_terminal()
}

// ===========================================================================
// Pure rendering helpers (unit-tested)
// ===========================================================================

/// Render a progress bar of `width` total columns:
/// `[#####-----] 42% label`.
pub fn bar(fraction: f64, width: usize, label: &str) -> String {
    let width = width.max(8);
    // Reserve room for `[`, `]`, space, `NNN%` and the label.
    let label_len = visible_len(label).min(width / 2);
    let inner = width
        .saturating_sub(2 + 5 + 1 + label_len)
        .max(4);
    let frac = fraction.clamp(0.0, 1.0);
    let filled = (frac * inner as f64).round() as usize;
    let filled = filled.min(inner);
    let mut s = String::with_capacity(width + 16);
    s.push('[');
    for i in 0..inner {
        s.push(if i < filled { '#' } else { '-' });
    }
    s.push(']');
    s.push_str(&format!(" {:3.0}%", frac * 100.0));
    s.push(' ');
    s.push_str(&truncate(label, label_len));
    s
}

/// Render a full progress line: `[bar] label i/total · rate · ETA`.
///
/// `rate` is bytes per second, `eta` the remaining time; both are optional
/// and simply omitted when unknown. Total visible width is `width`.
pub fn progress_line(
    width: usize,
    fraction: f64,
    done: usize,
    total: usize,
    label: &str,
    rate: Option<u64>,
    eta: Option<Duration>,
) -> String {
    let width = width.max(24);
    let frac = fraction.clamp(0.0, 1.0);
    let mut tail = format!("{label} {done}/{total} {:3.0}%", frac * 100.0);
    if let Some(r) = rate {
        tail.push_str(&format!(" · {}/s", human_bytes(r)));
    }
    if let Some(e) = eta {
        tail.push_str(&format!(" · ETA {}", fmt_duration(e)));
    }
    let tail_len = visible_len(&tail).min(width.saturating_sub(16));
    let tail = truncate(&tail, tail_len);
    // `[` + `]` + ` ` + `NNN%` + ` ` + tail == 8 + inner + tail_len
    let inner = width.saturating_sub(8 + tail_len).max(4);
    let filled = (frac * inner as f64).round() as usize;
    let filled = filled.min(inner);
    let mut s = String::with_capacity(width + 16);
    s.push('[');
    for i in 0..inner {
        s.push(if i < filled { '#' } else { '-' });
    }
    s.push_str(&format!("] {:3.0}% {tail}", frac * 100.0));
    s
}

/// Compact duration for ETA lines: `42s`, `3m 07s`, `1h 12m`.
pub fn fmt_duration(d: Duration) -> String {
    let s = d.as_secs();
    match s {
        0 => "<1s".to_string(),
        1..=59 => format!("{s}s"),
        60..=3599 => format!("{}m {:02}s", s / 60, s % 60),
        _ => format!("{}h {:02}m", s / 3600, (s % 3600) / 60),
    }
}

/// Visible length ignoring ANSI escape sequences.
pub fn visible_len(s: &str) -> usize {
    let mut len = 0;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            // skip until 'm'
            for c2 in chars.by_ref() {
                if c2 == 'm' {
                    break;
                }
            }
        } else {
            len += 1;
        }
    }
    len
}

/// Truncate to `max` visible characters, appending `…` when cut.
pub fn truncate(s: &str, max: usize) -> String {
    if visible_len(s) <= max {
        return s.to_string();
    }
    if max == 0 {
        return String::new();
    }
    if max == 1 {
        return "…".to_string();
    }
    let mut out = String::new();
    let mut len = 0;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            out.push(c);
            for c2 in chars.by_ref() {
                out.push(c2);
                if c2 == 'm' {
                    break;
                }
            }
            continue;
        }
        if len + 1 > max - 1 {
            break;
        }
        out.push(c);
        len += 1;
    }
    out.push('…');
    out
}

/// Pad to `width` visible columns (left-aligned), truncating if needed.
pub fn pad(s: &str, width: usize) -> String {
    let v = visible_len(s);
    if v >= width {
        truncate(s, width)
    } else {
        format!("{}{}", s, " ".repeat(width - v))
    }
}

/// Right-align to `width` visible columns.
pub fn pad_left(s: &str, width: usize) -> String {
    let v = visible_len(s);
    if v >= width {
        truncate(s, width)
    } else {
        format!("{}{}", " ".repeat(width - v), s)
    }
}

/// Render an aligned two-column table: `rows` of (key, value).
pub fn table(rows: &[(String, String)]) -> Vec<String> {
    let keyw = rows
        .iter()
        .map(|(k, _)| visible_len(k))
        .max()
        .unwrap_or(0)
        .min(32);
    rows.iter()
        .map(|(k, v)| format!("  {}  {}", pad(k, keyw), v))
        .collect()
}

/// Human byte size: 1024-based with one decimal above KiB.
pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    if n < 1024 {
        return format!("{n} B");
    }
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    format!("{v:.1} {}", UNITS[i])
}

/// Spinner frame for elapsed time `d`.
pub fn spinner_frame(d: Duration) -> &'static str {
    const FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
    let idx = (d.as_millis() / 80) as usize % FRAMES.len();
    FRAMES[idx]
}

// ===========================================================================
// Ui: the runtime output handle
// ===========================================================================

pub struct Ui {
    pub quiet: bool,
    pub verbose: bool,
    pub color: bool,
    pub width: usize,
    progress_active: std::cell::Cell<bool>,
    start: Instant,
}

impl Ui {
    pub fn new(quiet: bool, verbose: bool) -> Ui {
        Ui {
            quiet,
            verbose,
            color: color_enabled(),
            width: term_width(),
            progress_active: std::cell::Cell::new(false),
            start: Instant::now(),
        }
    }

    /// A Ui that never touches the terminal (for tests / --json).
    pub fn silent() -> Ui {
        Ui {
            quiet: true,
            verbose: false,
            color: false,
            width: 80,
            progress_active: std::cell::Cell::new(false),
            start: Instant::now(),
        }
    }

    fn out(&self, line: &str) {
        let mut stdout = io::stdout().lock();
        let _ = writeln!(stdout, "{line}");
        let _ = stdout.flush();
    }

    pub fn status(&self, icon: Color, label: &str, msg: &str) {
        if self.quiet {
            return;
        }
        self.clear_progress();
        let tag = paint(self.color, icon, &format!("{label:>12}"));
        self.out(&format!("{tag} {msg}"));
    }

    pub fn success(&self, msg: &str) {
        self.status(Color::Green, "ok", msg);
    }
    pub fn info(&self, msg: &str) {
        self.status(Color::Blue, "info", msg);
    }
    pub fn warn(&self, msg: &str) {
        // warnings bypass --quiet: users must see them
        self.clear_progress();
        let tag = paint(self.color, Color::Yellow, "warning");
        eprintln!("{tag}: {msg}");
    }
    pub fn error(&self, msg: &str) {
        self.clear_progress();
        let tag = paint(self.color, Color::Red, "error");
        eprintln!("{tag}: {msg}");
    }

    pub fn debug(&self, msg: &str) {
        if self.verbose && !self.quiet {
            self.clear_progress();
            let tag = paint(self.color, Color::Dim, "debug");
            self.out(&format!("{tag} {msg}"));
        }
    }

    /// Print a step header like `→ resolving dependencies`.
    pub fn step(&self, msg: &str) {
        if self.quiet {
            return;
        }
        self.clear_progress();
        let arrow = paint(self.color, Color::Cyan, "→");
        self.out(&format!("{arrow} {msg}"));
    }

    pub fn heading(&self, msg: &str) {
        if self.quiet {
            return;
        }
        self.clear_progress();
        let h = paint(self.color, Color::Bold, msg);
        self.out(&h);
    }

    pub fn line(&self, msg: &str) {
        if self.quiet {
            return;
        }
        self.clear_progress();
        self.out(msg);
    }

    /// Update (or start) the live progress bar. Rendered with a carriage
    /// return so the terminal shows one mutable line.
    pub fn progress(&self, done: usize, total: usize, label: &str) {
        if self.quiet || !io::stdout().is_terminal() {
            return;
        }
        let frac = if total == 0 {
            1.0
        } else {
            done as f64 / total as f64
        };
        let line = bar(frac, self.width, label);
        let mut stdout = io::stdout().lock();
        let _ = write!(stdout, "\r\x1b[2K{line}");
        let _ = stdout.flush();
        self.progress_active.set(true);
    }

    /// Richer live progress: bar + `done/total` + average rate + ETA.
    ///
    /// `bytes_done` (0 when the phase is not byte-oriented) turns the rate
    /// into `KiB/s`; otherwise the ETA is derived from item counts.
    pub fn progress_stage(&self, done: usize, total: usize, label: &str, bytes_done: u64) {
        if self.quiet || !io::stdout().is_terminal() {
            return;
        }
        let frac = if total == 0 {
            1.0
        } else {
            done as f64 / total as f64
        };
        let secs = self.start.elapsed().as_secs_f64().max(1e-3);
        let rate = (bytes_done > 0).then(|| (bytes_done as f64 / secs) as u64);
        let eta = (done > 0 && total > done)
            .then(|| Duration::from_secs_f64(secs / done as f64 * (total - done) as f64));
        let line = progress_line(self.width, frac, done, total, label, rate, eta);
        let mut stdout = io::stdout().lock();
        let _ = write!(stdout, "\r\x1b[2K{line}");
        let _ = stdout.flush();
        self.progress_active.set(true);
    }

    /// Live progress with an explicit clock, for a phase whose ETA must
    /// not be polluted by the work that came before it: the build runner
    /// starts its own timer so the countdown covers compiling only, not
    /// the index update and fetch that preceded it.
    pub fn progress_timed(&self, done: usize, total: usize, label: &str, elapsed: Duration) {
        if self.quiet || !io::stdout().is_terminal() {
            return;
        }
        let frac = if total == 0 {
            1.0
        } else {
            done as f64 / total as f64
        };
        let secs = elapsed.as_secs_f64().max(1e-3);
        let eta = (done > 0 && total > done).then(|| {
            Duration::from_secs_f64(secs / done as f64 * (total - done) as f64)
        });
        // Before the first step lands there is no rate to extrapolate
        // from, so say how long compiling has been going instead — the
        // clock going blank is worst exactly when the wait feels longest.
        let label = match eta {
            Some(_) => label.to_string(),
            None => format!("{label} · {}", fmt_duration(elapsed)),
        };
        let line = progress_line(self.width, frac, done, total, &label, None, eta);
        let mut stdout = io::stdout().lock();
        let _ = write!(stdout, "\r\x1b[2K{line}");
        let _ = stdout.flush();
        self.progress_active.set(true);
    }

    /// Erase the progress line if one is showing.
    pub fn clear_progress(&self) {
        if self.progress_active.get() && io::stdout().is_terminal() {
            let mut stdout = io::stdout().lock();
            let _ = write!(stdout, "\r\x1b[2K");
            let _ = stdout.flush();
        }
        self.progress_active.set(false);
    }

    /// Finish the progress line and print a summary instead.
    pub fn progress_done(&self) {
        self.clear_progress();
    }

    /// Elapsed seconds since the Ui was created, for timing lines.
    pub fn elapsed(&self) -> Duration {
        self.start.elapsed()
    }

    /// Print a spinner frame (used by long fetches).
    pub fn spinner(&self, msg: &str) {
        if self.quiet || !io::stdout().is_terminal() {
            return;
        }
        self.clear_progress();
        let frame = spinner_frame(self.start.elapsed());
        let mut stdout = io::stdout().lock();
        let _ = write!(stdout, "\r\x1b[2K{} {msg}", paint(self.color, Color::Cyan, frame));
        let _ = stdout.flush();
    }
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bar_renders_exact_shape() {
        let b = bar(0.0, 40, "fetch");
        assert!(b.starts_with('['), "{b}");
        assert!(b.ends_with("  0% fetch"), "{b}");
        assert_eq!(visible_len(&b), 40, "width must be honoured: {b}");

        let b = bar(1.0, 40, "fetch");
        assert!(b.contains("100%"), "{b}");
        assert!(!b.contains("--"), "full bar has no gaps: {b}");

        let b = bar(0.5, 40, "fetch");
        assert!(b.contains(" 50%"), "{b}");
    }

    #[test]
    fn bar_is_clamped_and_never_panics() {
        for f in [-1.0, -0.5, 0.0, 0.33, 0.999, 1.0, 2.0, f64::NAN] {
            let b = bar(f, 20, "x");
            assert!(!b.contains("nan"), "{b}");
        }
        // tiny widths must not underflow
        let b = bar(0.5, 1, "averylonglabel");
        assert!(!b.is_empty());
    }

    #[test]
    fn progress_line_shows_counts_rate_and_eta() {
        let l = progress_line(
            72,
            0.5,
            2,
            4,
            "fetch",
            Some(12 * 1024),
            Some(Duration::from_secs(3)),
        );
        assert!(l.starts_with('['), "{l}");
        assert!(l.contains("2/4"), "{l}");
        assert!(l.contains(" 50%"), "{l}");
        assert!(l.contains("12.0 KiB/s"), "{l}");
        assert!(l.contains("ETA 3s"), "{l}");
        assert_eq!(visible_len(&l), 72, "width must be honoured: {l}");

        let l = progress_line(40, 1.0, 3, 3, "install", None, None);
        assert!(l.contains("100%"), "{l}");
        assert!(!l.contains("ETA"), "{l}");
        assert_eq!(visible_len(&l), 40, "{l}");

        // extreme values stay inside the width and never panic
        for (f, d, t) in [(-1.0, 0, 0), (2.0, 9, 3), (f64::NAN, 1, 2)] {
            let l = progress_line(30, f, d, t, "x", Some(0), None);
            assert!(!l.contains("nan"), "{l}");
            assert!(visible_len(&l) <= 34, "{l}");
        }
    }

    #[test]
    fn durations_format_compactly() {
        assert_eq!(fmt_duration(Duration::from_secs(0)), "<1s");
        assert_eq!(fmt_duration(Duration::from_secs(42)), "42s");
        assert_eq!(fmt_duration(Duration::from_secs(187)), "3m 07s");
        assert_eq!(fmt_duration(Duration::from_secs(4320)), "1h 12m");
    }

    #[test]
    fn truncate_respects_visible_length() {
        assert_eq!(truncate("hello", 10), "hello");
        assert_eq!(truncate("hello", 5), "hello");
        let t = truncate("hello world", 6);
        assert_eq!(visible_len(&t), 6, "{t}");
        assert!(t.ends_with('…'));

        // ANSI-coloured input: escapes don't count toward the limit
        let coloured = paint(true, Color::Red, "hello world");
        let t = truncate(&coloured, 6);
        assert_eq!(visible_len(&t), 6, "{t}");
        assert!(t.starts_with("\x1b[31m"), "colour preserved: {t:?}");
    }

    #[test]
    fn padding_aligns_columns() {
        assert_eq!(pad("ab", 5), "ab   ");
        // over-long values are ellipsised so columns stay aligned
        let p = pad("abcdef", 3);
        assert_eq!(visible_len(&p), 3, "{p}");
        assert!(p.starts_with("ab") && p.ends_with('…'), "{p}");
        assert_eq!(pad_left("ab", 5), "   ab");
        assert_eq!(visible_len(&pad("\x1b[31mab\x1b[0m", 5)), 5);
    }

    #[test]
    fn tables_have_uniform_width() {
        let rows = vec![
            ("name".to_string(), "skid".to_string()),
            ("version".to_string(), "0.1.0".to_string()),
            ("a-very-long-key".to_string(), "x".to_string()),
        ];
        let lines = table(&rows);
        assert_eq!(lines.len(), 3);
        // the longest key sets the column width
        assert!(lines[0].contains("skid"));
        let col: Vec<usize> = lines
            .iter()
            .map(|l| l.find("  ").map(|i| i + 2).unwrap_or(0))
            .collect();
        assert!(col.windows(2).all(|w| w[0] == w[1]), "{col:?}");
    }

    #[test]
    fn human_bytes_formats() {
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(999), "999 B");
        assert_eq!(human_bytes(1024), "1.0 KiB");
        assert_eq!(human_bytes(1536), "1.5 KiB");
        assert_eq!(human_bytes(5 * 1024 * 1024), "5.0 MiB");
        assert_eq!(human_bytes(1024 * 1024 * 1024), "1.0 GiB");
    }

    #[test]
    fn spinner_cycles() {
        let f0 = spinner_frame(Duration::from_millis(0));
        let f1 = spinner_frame(Duration::from_millis(80));
        assert_ne!(f0, f1);
        // wraps rather than panicking
        let _ = spinner_frame(Duration::from_millis(100_000));
    }

    #[test]
    fn silent_ui_prints_nothing() {
        let ui = Ui::silent();
        ui.success("should be invisible");
        ui.step("invisible");
        ui.line("invisible");
        ui.progress(1, 2, "x");
        ui.clear_progress();
        // nothing to assert beyond "didn't panic"; quiet suppresses output
        assert!(ui.quiet);
    }

    #[test]
    fn color_disabled_outside_tty() {
        // tests run with stdout captured (not a TTY) -> colour off unless
        // forced; NO_COLOR must always win.
        assert!(!std::env::var_os("NO_COLOR").is_some() || !color_enabled());
    }
}
