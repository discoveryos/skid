//! Running a package's build recipe — the `build with …` lines of
//! `build.skoml` — and cleaning the sources up afterwards.
//!
//! skid does not know how to compile anything: it runs the recipe the
//! manifest declares, in the package's own directory, and reports plainly
//! when a tool the recipe names is missing from `PATH`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::ui::Ui;

/// A step that does nothing. A prebuilt release declares `build with true`,
/// so the recipe has a body without any work to do.
pub fn is_noop(step: &str) -> bool {
    matches!(step.trim(), "" | "true" | ":" | "exit 0" | "/bin/true" | "/usr/bin/true")
}

/// The steps worth running, in manifest order.
pub fn real_steps(steps: &[String]) -> Vec<String> {
    steps.iter().filter(|s| !is_noop(s)).cloned().collect()
}

/// Tools the recipe names that are not on `PATH`, in manifest order and
/// without repeats. `requires pkg-config` looks for `pkg-config`; a path
/// like `requires /opt/bin/foo` is checked as given.
pub fn missing_tools(requires: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for req in requires {
        let Some(tool) = req.split_whitespace().next() else {
            continue;
        };
        if !on_path(tool) && !out.iter().any(|t| t == tool) {
            out.push(tool.to_string());
        }
    }
    out
}

fn on_path(tool: &str) -> bool {
    if tool.contains('/') {
        return Path::new(tool).is_file();
    }
    match std::env::var_os("PATH") {
        Some(paths) => std::env::split_paths(&paths).any(|d| d.join(tool).is_file()),
        None => false,
    }
}

/// `-std=gnu17` plus the diagnostics GCC 14 turned into errors.
///
/// GCC 15 made `-std=gnu23` the default, where `bool`, `true` and `false`
/// became keywords and `int f()` came to mean `int f(void)`; GCC 14 had
/// already promoted implicit function declarations and incompatible
/// pointer types to hard errors. Nearly everything skid builds predates
/// all of that, so recipes that do not choose a dialect get the older one.
const C_STD: &str = "-std=gnu17 -Wno-error=implicit-function-declaration \
                     -Wno-error=incompatible-pointer-types -Wno-error=int-conversion";

/// What `CFLAGS` starts at when the caller has none: `-O2` is included
/// because exporting `CFLAGS` at all stops `configure` from adding its own
/// `-g -O2`, and an unoptimised package manager would be a poor one.
pub const DEFAULT_CFLAGS: &str =
    "-O2 -std=gnu17 -Wno-error=implicit-function-declaration \
     -Wno-error=incompatible-pointer-types -Wno-error=int-conversion";

/// Merge skid's C dialect into the environment's flags. An explicit
/// `-std=` wins outright — a manifest that already knows what it needs is
/// not second-guessed — and otherwise the defaults ride along after the
/// caller's own flags. Recipes that set `CFLAGS` on the command line
/// override all of this, which is the intended escape hatch.
pub fn merge_cflags(existing: &str) -> String {
    let existing = existing.trim();
    if existing.split_whitespace().any(|w| w.starts_with("-std=")) {
        return existing.to_string();
    }
    if existing.is_empty() {
        DEFAULT_CFLAGS.to_string()
    } else {
        format!("{existing} {C_STD}")
    }
}

/// One install's compiling, dependencies included.
///
/// The caller totals every recipe's steps before the first build starts,
/// so the bar has a denominator from the outset; each finished step ticks
/// it. The clock starts at the first compile, so the ETA counts compiling
/// only rather than the fetch that came before.
pub struct Progress {
    done: usize,
    total: usize,
    started: std::time::Instant,
}

impl Progress {
    pub fn new(total: usize) -> Self {
        Self {
            done: 0,
            total,
            started: std::time::Instant::now(),
        }
    }

    /// Steps this recipe will actually run — the same filter [`run`] uses.
    pub fn count(steps: &[String]) -> usize {
        real_steps(steps).len()
    }

    fn draw(&self, ui: &Ui, label: &str) {
        ui.progress_timed(self.done, self.total, label, self.started.elapsed());
    }
}

/// Where an interrupted build records how far it got. It lives inside the
/// package tree, beside the sources it describes, and is removed the moment
/// the build completes — so finding one means "this tree was cut short".
const STATE_FILE: &str = ".skid-build";

/// Escape a step so it survives one line of a text file: a recipe is a
/// shell command, and while they are single-line in practice there is no
/// law saying so.
pub fn escape(step: &str) -> String {
    step.replace('\\', "\\\\").replace('\n', "\\n")
}

pub fn unescape(step: &str) -> String {
    let mut out = String::with_capacity(step.len());
    let mut chars = step.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('\\') => out.push('\\'),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

/// Record how far this recipe got. The steps are written out in full
/// rather than hashed: a record you can read is a record you can debug,
/// and comparing them tells the next run *why* it cannot continue.
fn write_state(path: &Path, steps: &[String], done: usize) -> std::io::Result<()> {
    let mut text = format!("skid-build v1\ndone {done}\n");
    for (i, step) in steps.iter().enumerate() {
        text.push_str(&format!("step {i} {}\n", escape(step)));
    }
    std::fs::write(path, text)
}

/// The step [`run`] should start at, plus why it refused to if it did:
/// however many steps the last run finished, or 0 with an explanation
/// when the record is stale — the recipe changed, or the file is
/// truncated. (0 with `None` means there was nothing to resume.)
pub fn resumed_from(pkg_dir: &Path, steps: &[String]) -> (usize, Option<String>) {
    let Ok(text) = std::fs::read_to_string(pkg_dir.join(STATE_FILE)) else {
        return (0, None);
    };
    let mut done = 0usize;
    let mut recorded: Vec<String> = Vec::new();
    let mut version_ok = false;
    for line in text.lines() {
        if line == "skid-build v1" {
            version_ok = true;
        } else if let Some(v) = line.strip_prefix("done ") {
            done = v.trim().parse().unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("step ") {
            let Some((idx, body)) = v.split_once(' ') else { continue };
            match idx.parse::<usize>() {
                Ok(i) if i == recorded.len() => recorded.push(unescape(body)),
                _ => return (0, Some("build record is corrupt".into())),
            }
        }
    }
    if !version_ok {
        return (0, Some("build record has an unknown format".into()));
    }
    if recorded.len() != steps.len() {
        return (
            0,
            Some(format!(
                "recipe now has {} step(s), the record has {}",
                steps.len(),
                recorded.len()
            )),
        );
    }
    if let Some(i) = recorded.iter().zip(steps).position(|(a, b)| a != b) {
        return (
            0,
            Some(format!("step {} of the recipe has changed", i + 1)),
        );
    }
    (done.min(steps.len()), None)
}

/// Run every step in `pkg_dir`, one `sh -c` per line, in order. Output goes
/// straight to the terminal: a build that hides its log is a build you
/// cannot debug.
///
/// `progress` is the install-wide step counter; pass `None` when there is
/// nothing to report (a single package built by hand, a test).
pub fn run(
    ui: &Ui,
    name: &str,
    pkg_dir: &Path,
    steps: &[String],
    mut progress: Option<&mut Progress>,
) -> Result<(), String> {
    let cflags = merge_cflags(&std::env::var("CFLAGS").unwrap_or_default());
    // Resume: a build cut short — Ctrl-C, a reboot, a shell that died —
    // leaves `.skid-build` behind and the next run continues at the first
    // step that never finished.
    let state = pkg_dir.join(STATE_FILE);
    let (from, stale) = resumed_from(pkg_dir, steps);
    match (&stale, from) {
        (Some(why), _) => ui.info(&format!("{name}: {why} — building from step 1")),
        (None, n) if n > 0 => {
            ui.info(&format!("resuming {name} at step {n}/{}", steps.len()));
            if let Some(p) = &mut progress {
                p.done += n;
                p.draw(ui, &format!("build {name}"));
            }
        }
        (None, _) => {}
    }
    for (i, step) in steps.iter().enumerate().skip(from) {
        let label = format!("build {name} {}/{}", i + 1, steps.len());
        if let Some(p) = &progress {
            p.draw(ui, &label);
        }
        ui.debug(&format!("build {name} [{}/{}]: {step}", i + 1, steps.len()));
        let mut child = std::process::Command::new("sh")
            .arg("-c")
            .arg(step)
            .env("CFLAGS", &cflags)
            .current_dir(pkg_dir)
            .spawn()
            .map_err(|e| {
                ui.clear_progress();
                format!("build {name}: sh -c {step:?}: {e}")
            })?;
        // Poll rather than block: a ten-minute `make` must not freeze the
        // bar, or the ETA is a promise nobody can watch being kept.
        let st = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => {
                    if let Some(p) = &progress {
                        p.draw(ui, &label);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(250));
                }
                Err(e) => {
                    ui.clear_progress();
                    return Err(format!("build {name}: waiting on {step:?}: {e}"));
                }
            }
        };
        if let Some(p) = &mut progress {
            p.done += 1;
            p.draw(ui, &label);
        }
        if !st.success() {
            ui.clear_progress();
            return Err(format!(
                "build {name}: step {}/{i_plus} failed ({st}): {step}",
                i + 1,
                i_plus = steps.len()
            ));
        }
        // Written only once a step has finished: a kill *during* a step
        // re-runs it, and `make` picks up from the objects it already has.
        if let Err(e) = write_state(&state, steps, i + 1) {
            ui.debug(&format!("{name}: cannot record build progress: {e}"));
        }
    }
    let _ = std::fs::remove_file(&state);
    Ok(())
}

/// A build rewrites its tree, so the tree must not be the store's: files
/// materialized from the CAS are shared inodes at mode 0444/0555, which a
/// recipe cannot write to. Break every such link — copy to a sibling temp
/// file and rename over — and make the result owner-writable. Only the
/// package tree changes; the store keeps its own bytes.
/// Returns how many files had to be unshared.
pub fn unshare_tree(dir: &Path) -> std::io::Result<usize> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let mut n = 0usize;
    walk(dir, "", &mut |_rel, path, meta| {
        if !meta.is_file() || meta.file_type().is_symlink() {
            return Ok(());
        }
        if meta.nlink() == 1 && (meta.mode() & 0o200) != 0 {
            return Ok(()); // already private and writable
        }
        let name = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let tmp = path.with_file_name(format!(".{name}.skid-unshare"));
        let mut src = std::fs::File::open(path)?;
        let mut dst = std::fs::File::create(&tmp)?;
        std::io::copy(&mut src, &mut dst)?;
        drop(dst);
        let mut perm = src.metadata()?.permissions();
        perm.set_mode((meta.mode() & 0o7777) | 0o200);
        std::fs::set_permissions(&tmp, perm)?;
        std::fs::rename(&tmp, path)?;
        n += 1;
        Ok(())
    })?;
    Ok(n)
}

// --- source cleanup -------------------------------------------------------

/// What the package tree looked like before the recipe ran: every regular
/// file with its length and modification time.
pub struct Snapshot(BTreeMap<String, (u64, std::time::SystemTime)>);

/// Record the current contents of `dir`.
pub fn snapshot(dir: &Path) -> std::io::Result<Snapshot> {
    let mut map = BTreeMap::new();
    walk(dir, "", &mut |rel, _path, meta| {
        if meta.is_file() && !meta.file_type().is_symlink() {
            map.insert(rel.to_string(), (meta.len(), meta.modified().unwrap_or(std::time::UNIX_EPOCH)));
        }
        Ok(())
    })?;
    Ok(Snapshot(map))
}

/// Delete the files the build had no use for.
///
/// A file that existed before the recipe ran and is byte-for-byte the same
/// length with the same mtime afterwards was not touched — it is a source
/// file, and the installed package does not need it. Anything new or
/// modified is an output and stays. Empty directories are pruned, so a
/// package that only produced `bin/` ends up holding exactly `bin/`.
///
/// Returns how many files were removed.
pub fn drop_untouched_sources(dir: &Path, snap: &Snapshot) -> std::io::Result<usize> {
    let mut doomed: Vec<PathBuf> = Vec::new();
    walk(dir, "", &mut |rel, path, meta| {
        if meta.is_file() && !meta.file_type().is_symlink() {
            let now = (meta.len(), meta.modified().unwrap_or(std::time::UNIX_EPOCH));
            if snap.0.get(rel) == Some(&now) {
                doomed.push(path.to_path_buf());
            }
        }
        Ok(())
    })?;
    for p in &doomed {
        let _ = std::fs::remove_file(p);
    }
    prune_empty_dirs(dir);
    Ok(doomed.len())
}

/// Remove directories that hold nothing, deepest first.
fn prune_empty_dirs(dir: &Path) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        if path.is_dir() {
            prune_empty_dirs(&path);
        }
    }
    let empty = std::fs::read_dir(dir)
        .map(|mut rd| rd.next().is_none())
        .unwrap_or(false);
    if empty && dir != Path::new("/") {
        let _ = std::fs::remove_dir(dir);
    }
}

/// Depth-first walk over every entry below `dir`, with the path relative to
/// `dir` (no leading `./`).
fn walk<F>(dir: &Path, rel: &str, f: &mut F) -> std::io::Result<()>
where
    F: FnMut(&str, &Path, &std::fs::Metadata) -> std::io::Result<()>,
{
    let mut entries: Vec<_> = std::fs::read_dir(dir)?.collect::<Result<_, _>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let child = if rel.is_empty() {
            name.to_string()
        } else {
            format!("{rel}/{name}")
        };
        let meta = std::fs::symlink_metadata(&path)?;
        f(&child, &path, &meta)?;
        if meta.is_dir() {
            walk(&path, &child, f)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("build-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn noop_steps_are_recognised() {
        for s in ["", "  ", "true", ":", "exit 0", "/bin/true"] {
            assert!(is_noop(s), "{s:?} should be a no-op");
        }
        for s in ["make -j4", "true && make", "./configure --prefix=/x"] {
            assert!(!is_noop(s), "{s:?} is real work");
        }
        let steps = vec!["true".to_string(), "make".to_string()];
        assert_eq!(real_steps(&steps), vec!["make".to_string()]);
    }

    #[test]
    fn cflags_default_to_the_old_dialect() {
        // unset: -O2 comes back, because exporting CFLAGS suppresses
        // configure's own -g -O2
        let d = merge_cflags("");
        assert!(d.starts_with("-O2 "), "{d}");
        assert!(d.contains("-std=gnu17"), "{d}");
        assert!(d.contains("-Wno-error=implicit-function-declaration"), "{d}");

        // set by the caller: their flags are kept and the dialect appended
        assert_eq!(
            merge_cflags("-O2 -march=native"),
            format!("-O2 -march=native {C_STD}")
        );

        // a caller that picked a standard is not second-guessed
        assert_eq!(merge_cflags("-O2 -std=gnu11"), "-O2 -std=gnu11");
        assert_eq!(merge_cflags("  -std=c99  "), "-std=c99");
    }

    #[test]
    fn steps_inherit_the_merged_cflags() {
        let d = std::env::temp_dir().join(format!("skid-cflags-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let ui = Ui::new(true, false);
        let steps = vec!["printf '%s' \"$CFLAGS\" > cflags.txt".to_string()];
        run(&ui, "t", &d, &steps, None).unwrap();
        let got = std::fs::read_to_string(d.join("cflags.txt")).unwrap();
        assert!(got.contains("-std=gnu17"), "got {got:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn missing_tools_names_only_what_is_absent() {
        let always = vec!["sh".to_string()];
        assert!(missing_tools(&always).is_empty(), "sh is always on PATH");
        let mixed = vec!["sh".to_string(), "skid-no-such-tool-xyz".to_string()];
        assert_eq!(missing_tools(&mixed), vec!["skid-no-such-tool-xyz"]);
        // repeated requirements are reported once
        let dup = vec!["skid-no-such-tool-xyz".to_string(), "skid-no-such-tool-xyz".to_string()];
        assert_eq!(missing_tools(&dup).len(), 1);
    }

    #[test]
    fn runs_steps_in_order_in_the_package_dir() {
        let d = tmpdir("run");
        let ui = Ui::new(true, false);
        run(
            &ui,
            "demo",
            &d,
            &[
                "printf 'one' > a.txt".to_string(),
                "printf 'two' > b.txt".to_string(),
            ],
            None,
        )
        .unwrap();
        assert_eq!(std::fs::read_to_string(d.join("a.txt")).unwrap(), "one");
        assert_eq!(std::fs::read_to_string(d.join("b.txt")).unwrap(), "two");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn progress_totals_only_the_steps_that_actually_run() {
        let steps = vec!["true".to_string(), "make -j4".to_string()];
        assert_eq!(Progress::count(&steps), 1, "noop steps are not counted");
        assert_eq!(Progress::count(&["true".to_string()]), 0);

        let p = Progress::new(4);
        assert_eq!((p.done, p.total), (0, 4));
        // the clock is the compile's own, not the Ui's: it starts now
        assert!(p.started.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn an_interrupted_build_resumes_at_the_next_step() {
        let d = tmpdir("resume");
        let ui = Ui::new(true, false);
        let steps = vec![
            "printf one > one.txt".to_string(),
            "printf two > two.txt".to_string(),
        ];
        assert_eq!(resumed_from(&d, &steps), (0, None), "nothing recorded yet");

        write_state(&d.join(STATE_FILE), &steps, 1).unwrap();
        assert_eq!(resumed_from(&d, &steps), (1, None), "one step is on the record");

        run(&ui, "demo", &d, &steps, None).unwrap();
        assert!(!d.join("one.txt").exists(), "a finished step is not re-run");
        assert!(d.join("two.txt").exists(), "the unfinished one runs");
        assert!(!d.join(STATE_FILE).exists(), "record cleared on success");

        // editing the recipe invalidates the record, and says which step
        // moved rather than silently starting over
        write_state(&d.join(STATE_FILE), &steps, 1).unwrap();
        let changed = vec![
            "printf one > one.txt".to_string(),
            "printf TWO > two.txt".to_string(),
        ];
        let (from, why) = resumed_from(&d, &changed);
        assert_eq!(from, 0, "changed recipe starts over");
        assert_eq!(why.as_deref(), Some("step 2 of the recipe has changed"));

        // a recipe with a different number of steps is reported as such
        let shorter = vec!["printf one > one.txt".to_string()];
        let (from, why) = resumed_from(&d, &shorter);
        assert_eq!(from, 0);
        assert_eq!(why.as_deref(), Some("recipe now has 1 step(s), the record has 2"));

        // steps carrying a newline round-trip through the record
        let multi = vec!["printf a > a.txt".to_string(), "printf b > b.txt\n".to_string()];
        write_state(&d.join(STATE_FILE), &multi, 2).unwrap();
        assert_eq!(resumed_from(&d, &multi), (2, None), "escaped steps match");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_failing_step_names_itself() {
        let d = tmpdir("fail");
        let ui = Ui::new(true, false);
        let err = run(&ui, "demo", &d, &["exit 3".to_string()], None).unwrap_err();
        assert!(err.contains("step 1/1"), "err: {err}");
        assert!(err.contains("exit 3"), "err: {err}");
        assert!(err.contains("demo"), "err: {err}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn untouched_sources_are_deleted_and_outputs_kept() {
        let d = tmpdir("clean");
        std::fs::create_dir_all(d.join("src")).unwrap();
        std::fs::create_dir_all(d.join("bin")).unwrap();
        std::fs::write(d.join("src/main.c"), "int main(){}").unwrap();
        std::fs::write(d.join("README"), "read me").unwrap();

        let snap = snapshot(&d).unwrap();

        // the recipe "builds": a new output, and one file it rewrites
        std::fs::write(d.join("bin/tool"), "#!/bin/sh\necho hi\n").unwrap();
        std::fs::write(d.join("README"), "read me, now longer").unwrap();

        let removed = drop_untouched_sources(&d, &snap).unwrap();
        assert_eq!(removed, 1, "only the untouched source goes");
        assert!(!d.join("src/main.c").exists(), "source removed");
        assert!(!d.join("src").exists(), "empty source dir pruned");
        assert!(d.join("bin/tool").exists(), "built output kept");
        assert!(d.join("README").exists(), "modified file kept");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn unsharing_breaks_store_links_and_makes_files_writable() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = tmpdir("unshare");
        // simulate a CAS object and its materialized hardlink
        let cas = d.join("cas-object");
        std::fs::write(&cas, "payload").unwrap();
        std::fs::set_permissions(&cas, std::fs::Permissions::from_mode(0o444)).unwrap();
        let pkg = d.join("pkg");
        std::fs::create_dir_all(&pkg).unwrap();
        let file = pkg.join("data");
        std::fs::hard_link(&cas, &file).unwrap();

        let n = unshare_tree(&pkg).unwrap();
        assert_eq!(n, 1, "the shared file is unshared");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "payload");
        let meta = std::fs::metadata(&file).unwrap();
        use std::os::unix::fs::MetadataExt as _;
        assert_eq!(meta.nlink(), 1, "no longer the store's inode");
        assert!(meta.mode() & 0o200 != 0, "owner-writable now");
        // the store keeps its own bytes and mode
        assert_eq!(std::fs::read_to_string(&cas).unwrap(), "payload");
        assert_eq!(std::fs::metadata(&cas).unwrap().mode() & 0o777, 0o444);

        // a second pass has nothing left to do
        assert_eq!(unshare_tree(&pkg).unwrap(), 0);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_failed_build_changes_nothing_cleanup_is_opt_in() {
        // The pipeline only calls drop_untouched_sources after run()
        // returns Ok, so a broken build keeps its sources for debugging.
        let d = tmpdir("keep");
        std::fs::write(d.join("main.c"), "x").unwrap();
        let snap = snapshot(&d).unwrap();
        let ui = Ui::new(true, false);
        assert!(run(&ui, "demo", &d, &["exit 3".to_string()], None).is_err());
        assert!(d.join("main.c").exists(), "failed build changed nothing");
        // cleanup is a separate, explicit step the caller opts into
        let _ = drop_untouched_sources(&d, &snap);
        assert!(!d.join("main.c").exists());
        let _ = std::fs::remove_dir_all(&d);
    }
}
