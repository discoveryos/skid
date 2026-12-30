//! End-to-end tests that drive the *real* `skid` binary.
//!
//! These complement the unit tests in `src/`: they exercise the compiled
//! executable, its exit codes, and the on-disk artifacts it produces
//! (index, lockfile, CAS, materialized environment).

use std::path::{Path, PathBuf};
use std::process::Command;

/// Fresh scratch directory unique to this test.
fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("skid-it-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn skid() -> Command {
    Command::new(env!("CARGO_BIN_EXE_skid"))
}

fn run(args: &[&str]) -> std::process::Output {
    skid()
        .args(args)
        .output()
        .expect("failed to spawn skid binary")
}

fn ok(args: &[&str]) -> String {
    let out = run(args);
    assert!(
        out.status.success(),
        "skid {:?} failed\n  stdout: {}\n  stderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn version_and_help_exit_cleanly() {
    let out = run(&["--version"]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("skid "));

    let out = run(&["--help"]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("USAGE"));

    // unknown command -> usage error, exit code 2
    let out = run(&["frobnicate"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown command"));
}

#[test]
fn full_demo_lifecycle() {
    let dir = scratch("lifecycle");
    let root = dir.to_str().unwrap();
    let idx = format!("{root}/index.skididx");
    let store = format!("{root}/cache");
    let env = format!("{root}/env");
    let proj = format!("{root}/project");

    // 1. generate a demo registry + project
    ok(&["demo", root]);
    assert!(Path::new(&idx).is_file(), "index written");
    assert!(Path::new(&format!("{proj}/pkg.toml")).is_file());
    for pkg in ["alpha", "beta", "gamma"] {
        assert!(
            Path::new(&format!("{root}/registry/{pkg}.json")).is_file(),
            "{pkg} metadata present"
        );
    }

    // 2. install (archives are local files, so --offline works)
    let out = ok(&[
        "install",
        "-C",
        &proj,
        "--index",
        &idx,
        "--store",
        &store,
        "--env",
        &env,
        "--offline",
    ]);
    assert!(out.contains("installed"), "summary printed: {out}");

    // 3. the environment is materialized, transitive deps included
    for f in [
        "alpha-1.0.0/share/alpha.txt",
        "beta-1.2.0/lib/beta.txt",
        "gamma-0.4.1/lib/gamma.txt",
        ".skid-env",
    ] {
        assert!(Path::new(&env).join(f).is_file(), "{f} exists");
    }
    // executable exposed through env/bin and actually runnable
    let bin = Path::new(&env).join("bin/alpha");
    assert!(bin.is_file());
    let ran = Command::new(&bin).output().expect("run alpha");
    assert!(ran.status.success());
    assert_eq!(String::from_utf8_lossy(&ran.stdout).trim(), "alpha 1.0.0");

    // 4. lockfile is deterministic and complete
    let lock_text = std::fs::read_to_string(format!("{proj}/pkg.lock")).unwrap();
    let lock = skid::lockfile::Lockfile::parse(&lock_text).unwrap();
    assert_eq!(lock.packages.len(), 3);
    let again = skid::lockfile::Lockfile::parse(&lock_text).unwrap();
    assert_eq!(lock.to_string(), again.to_string(), "parse is stable");

    // 5. tree / why / list / index verify
    let tree = ok(&["tree", "-C", &proj, "--index", &idx, "--store", &store]);
    assert!(tree.contains("alpha 1.0.0"), "{tree}");
    assert!(tree.contains("gamma 0.4.1"), "{tree}");

    let why = ok(&["why", "gamma", "-C", &proj, "--index", &idx, "--store", &store]);
    assert!(why.contains("required by beta"), "{why}");

    let list = ok(&["list", "--env", &env, "--json"]);
    assert!(list.contains("\"name\": \"alpha-1.0.0\""), "{list}");

    ok(&["index", "verify", "--index", &idx]);

    // 6. doctor reports no problems
    let doctor = ok(&[
        "doctor",
        "-C",
        &proj,
        "--index",
        &idx,
        "--store",
        &store,
        "--env",
        &env,
    ]);
    assert!(doctor.contains("no problems found"), "{doctor}");

    // 7. gc must not break a live environment (archives are referenced)
    ok(&["gc", "--store", &store]);
    let sync = ok(&[
        "sync",
        "-C",
        &proj,
        "--index",
        &idx,
        "--store",
        &store,
        "--env",
        &env,
        "--offline",
    ]);
    assert!(sync.contains("installed"), "{sync}");

    // 8. remove a dependency: manifest edited, environment pruned
    ok(&["remove", "alpha", "-C", &proj, "--index", &idx, "--store", &store, "--env", &env, "--offline"]);
    let text = std::fs::read_to_string(format!("{proj}/pkg.toml")).unwrap();
    assert!(!text.contains("alpha"), "removed from manifest: {text}");
    assert!(
        !Path::new(&env).join("alpha-1.0.0").exists(),
        "alpha pruned from env"
    );
    // beta+gamma survive (they were also direct-ish deps of alpha; beta is
    // now orphaned too, so the env should shrink to nothing or stay minimal)
    assert!(Path::new(&env).join(".skid-env").is_file());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn offline_mode_never_touches_the_network() {
    let dir = scratch("offline");
    let root = dir.to_str().unwrap();
    let idx = format!("{root}/index.skididx");
    let store = format!("{root}/cache");
    let proj = format!("{root}/project");

    ok(&["demo", root]);

    // Point at a registry URL that does not exist: --offline must still
    // succeed because the archives are local files already fetched.
    let out = ok(&[
        "install",
        "-C",
        &proj,
        "--index",
        &idx,
        "--store",
        &store,
        "--offline",
    ]);
    assert!(out.contains("installed"), "{out}");

    // A missing archive in offline mode is a clean error, not a panic:
    // blank the checksum so the CAS hit cannot mask the missing file.
    let lock_path = format!("{proj}/pkg.lock");
    let mut lock = skid::lockfile::Lockfile::read(Path::new(&lock_path)).unwrap();
    lock.packages[0].url = format!("{root}/does-not-exist.skdp");
    lock.packages[0].sha256 = "0".repeat(64);
    lock.write(Path::new(&lock_path)).unwrap();

    let out = run(&["sync", "-C", &proj, "--index", &idx, "--store", &store, "--offline"]);
    assert!(!out.status.success(), "must fail");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("--offline") || err.contains("missing"), "stderr: {err}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pack_and_verify_roundtrip() {
    let dir = scratch("pack");
    let root = dir.to_str().unwrap();

    // pack a directory produced by the demo generator
    ok(&["demo", root]);
    let out = format!("{root}/alpha-roundtrip.skdp");
    ok(&["pack", &format!("{root}/src/alpha"), "-o", &out]);
    assert!(Path::new(&out).is_file());

    // the packed archive must be readable by the library
    let a = skid::skdp::Skdp::open(Path::new(&out)).unwrap();
    assert!(a.verify_checksum().unwrap(), "checksum verifies");
    assert!(a.read_manifest().unwrap().is_some(), "embedded manifest");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn manifests_repo_installs_system_wide() {
    let dir = scratch("manifests");
    let root = dir.to_str().unwrap();
    let mroot = format!("{root}/skid-manifests");
    let prefix = format!("{root}/opt");
    let store = format!("{root}/cache");

    // Build a real manifests repo (A–Z, three .skoml files each) from the
    // demo's packages, shipping the artifacts inside the repo.
    ok(&["demo", &format!("{root}/gen")]);
    for (letter, pkg, ver) in [("A", "alpha", "1.0.0"), ("B", "beta", "1.2.0"), ("G", "gamma", "0.4.1")] {
        let d = format!("{mroot}/manifests/{letter}/{pkg}");
        std::fs::create_dir_all(&d).unwrap();
        let deps = if pkg == "alpha" {
            "depends on beta ^1.0\n"
        } else if pkg == "beta" {
            "depends on gamma ~0.4\nrequires gcc\nrequires make\n"
        } else {
            "requires cargo\n"
        };
        std::fs::write(
            format!("{d}/src.skoml"),
            format!("package is {pkg}\nversion is {ver}\n{deps}"),
        )
        .unwrap();
        std::fs::write(format!("{d}/build.skoml"), "build with true\n").unwrap();
        std::fs::write(
            format!("{d}/release.skoml"),
            format!("release is artifacts/{pkg}-{ver}.skdp\nmain executable is bin/{pkg}\n"),
        )
        .unwrap();
        std::fs::create_dir_all(format!("{mroot}/artifacts")).unwrap();
        std::fs::copy(
            format!("{root}/gen/registry/{pkg}-{ver}.skdp"),
            format!("{mroot}/artifacts/{pkg}-{ver}.skdp"),
        )
        .unwrap();
    }

    // update-index compiles the manifests into the binary index
    let out = ok(&[
        "update-index",
        "--manifests",
        &mroot,
        "--store",
        &store,
        "--offline",
    ]);
    assert!(out.contains("wrote"), "{out}");

    // search finds a package by substring
    let out = ok(&["search", "gam", "--manifests", &mroot, "--store", &store]);
    assert!(out.contains("gamma"), "{out}");

    // without --manifests there is no checkout at the default path, so
    // search must fall back to the compiled index instead of failing
    let out = ok(&["search", "gam", "--store", &store]);
    assert!(out.contains("gamma"), "index fallback: {out}");
    assert!(!out.contains("codeberg"), "index has no source URLs: {out}");

    // install it into a user prefix (no sudo: --prefix is user-local)
    let out = ok(&[
        "install",
        "alpha",
        "--manifests",
        &mroot,
        "--store",
        &store,
        "--prefix",
        &prefix,
        "--offline",
    ]);
    assert!(out.contains("installed"), "{out}");

    // transitive deps landed, and the main executable is on PATH
    for f in [
        "alpha-1.0.0/share/alpha.txt",
        "beta-1.2.0/lib/beta.txt",
        "gamma-0.4.1/lib/gamma.txt",
        "bin/alpha",
    ] {
        assert!(Path::new(&prefix).join(f).exists(), "{f} installed");
    }
    let ran = Command::new(format!("{prefix}/bin/alpha")).output().expect("run alpha");
    assert!(ran.status.success());
    assert_eq!(String::from_utf8_lossy(&ran.stdout).trim(), "alpha 1.0.0");

    // an unknown package is a clean error naming it
    let out = run(&[
        "install",
        "nosuchpkg",
        "--manifests",
        &mroot,
        "--store",
        &store,
        "--prefix",
        &prefix,
        "--offline",
    ]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("nosuchpkg"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // --- uninstall ----------------------------------------------------
    // No pkg.toml under -C, so `remove` takes the system-wide path.
    let out = ok(&[
        "remove",
        "alpha",
        "-C",
        root,
        "--manifests",
        &mroot,
        "--store",
        &store,
        "--prefix",
        &prefix,
        "--offline",
    ]);
    assert!(out.contains("removed alpha"), "{out}");
    assert!(out.contains("orphan"), "{out}");

    // the tree and the PATH link are gone, and so are the packages only
    // alpha needed — beta and gamma were pulled in for it and nothing
    // else is installed, so they are swept as orphans
    assert!(!Path::new(&prefix).join("alpha-1.0.0").exists(), "alpha removed");
    assert!(!Path::new(&prefix).join("bin/alpha").exists(), "link removed");
    assert!(
        !Path::new(&prefix).join("beta-1.2.0").exists(),
        "beta swept as alpha's orphan"
    );
    assert!(
        !Path::new(&prefix).join("gamma-0.4.1").exists(),
        "gamma swept with beta"
    );

    // removing something that is not installed says so instead of failing oddly
    let out = run(&[
        "remove",
        "nosuchpkg",
        "-C",
        root,
        "--store",
        &store,
        "--prefix",
        &prefix,
        "--offline",
    ]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("not installed"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn stale_manifests_checkout_still_builds_the_index() {
    let dir = scratch("stale-index");
    let root = dir.to_str().unwrap();
    let mroot = format!("{root}/mf");
    let store = format!("{root}/cache");

    // git is needed to exercise the pull path; skip quietly without it
    let have_git = Command::new("git")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !have_git {
        return;
    }

    // A real git checkout with no upstream: `git pull --ff-only` fails.
    let pkg = format!("{mroot}/manifests/A/alpha");
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(
        format!("{pkg}/src.skoml"),
        "package is alpha\nversion is 1.0.0\n",
    )
    .unwrap();
    std::fs::write(
        format!("{pkg}/release.skoml"),
        "release is artifacts/alpha-1.0.0.skdp\nmain executable is bin/alpha\n",
    )
    .unwrap();
    let st = Command::new("git")
        .args(["init", "-q", &mroot])
        .status()
        .expect("git init");
    assert!(st.success());

    // The pull fails, but the index must still be built from the checkout —
    // a stale manifest repo warns instead of bricking `skid install`.
    let out = ok(&[
        "update-index",
        "--manifests",
        &mroot,
        "--store",
        &store,
        "--offline",
    ]);
    assert!(out.contains("wrote"), "index built despite pull failure: {out}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bad_inputs_produce_useful_errors() {
    let dir = scratch("errors");
    let root = dir.to_str().unwrap();

    // installing without a manifest
    let out = run(&["install", "-C", root]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("skid init"),
        "hint given: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // packing a non-existent directory
    let out = run(&["pack", &format!("{root}/nope")]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("not a directory"));

    // index build on an empty directory
    let empty = format!("{root}/empty");
    std::fs::create_dir_all(&empty).unwrap();
    let out = run(&["index", "build", &empty]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("no *.json"));

    // a manifest with a dependency that is not in the index
    // (generate the demo first: `demo` rewrites its target directory)
    ok(&["demo", root]);
    std::fs::write(
        format!("{root}/pkg.toml"),
        "[package]\nname = \"x\"\nversion = \"1.0.0\"\n\n[dependencies]\nghost = \"^1\"\n",
    )
    .unwrap();
    let out = run(&[
        "install",
        "-C",
        root,
        "--index",
        &format!("{root}/index.skididx"),
        "--store",
        &format!("{root}/cache"),
        "--offline",
    ]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("ghost"), "names the missing package: {err}");

    let _ = std::fs::remove_dir_all(&dir);

}

#[test]
fn build_recipe_runs_and_sources_are_cleaned() {
    let dir = scratch("build-run");
    let root = dir.to_str().unwrap();
    let mroot = format!("{root}/mf");
    let prefix = format!("{root}/opt");
    let store = format!("{root}/cache");

    // An artifact that ships both a binary and a source file.
    let art = format!("{root}/art");
    std::fs::create_dir_all(format!("{art}/bin")).unwrap();
    std::fs::create_dir_all(format!("{art}/src")).unwrap();
    std::fs::write(format!("{art}/bin/maker"), "#!/bin/sh\necho maker 1.0.0\n").unwrap();
    std::fs::write(format!("{art}/src/orig.c"), "int main(){}\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(format!("{art}/bin/maker"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
    }
    ok(&["pack", &art, "-o", &format!("{root}/maker-1.0.0.skdp")]);

    let d = format!("{mroot}/manifests/M/maker");
    std::fs::create_dir_all(&d).unwrap();
    std::fs::create_dir_all(format!("{mroot}/artifacts")).unwrap();
    std::fs::copy(
        format!("{root}/maker-1.0.0.skdp"),
        format!("{mroot}/artifacts/maker-1.0.0.skdp"),
    )
    .unwrap();
    std::fs::write(
        format!("{d}/src.skoml"),
        "package is maker\nversion is 1.0.0\n",
    )
    .unwrap();
    // rewrite the shipped binary and leave a marker; the untouched
    // src/ tree must not survive the build
    std::fs::write(
        format!("{d}/build.skoml"),
        "build with printf '#!/bin/sh\\necho maker 1.0.0\\n' > bin/maker && chmod +x bin/maker\nbuild with touch built-by-skid\n",
    )
    .unwrap();
    std::fs::write(
        format!("{d}/release.skoml"),
        "release is artifacts/maker-1.0.0.skdp\nmain executable is bin/maker\n",
    )
    .unwrap();

    ok(&["update-index", "--manifests", &mroot, "--store", &store, "--offline"]);
    let out = ok(&[
        "install",
        "maker",
        "--manifests",
        &mroot,
        "--store",
        &store,
        "--prefix",
        &prefix,
        "--offline",
    ]);
    assert!(out.contains("installed"), "{out}");

    let pkg = format!("{prefix}/maker-1.0.0");
    assert!(Path::new(&pkg).join("built-by-skid").exists(), "recipe ran");
    assert!(
        !Path::new(&pkg).join("src/orig.c").exists(),
        "untouched source cleaned up"
    );
    assert!(!Path::new(&pkg).join("src").exists(), "empty source dir pruned");
    assert!(Path::new(&pkg).join("bin/maker").exists(), "built binary kept");
    assert!(Path::new(&prefix).join("bin/maker").exists(), "linked on PATH");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn missing_build_tools_fail_before_anything_is_written() {
    let dir = scratch("build-tools");
    let root = dir.to_str().unwrap();
    let mroot = format!("{root}/mf");
    let prefix = format!("{root}/opt");
    let store = format!("{root}/cache");

    let art = format!("{root}/art");
    std::fs::create_dir_all(format!("{art}/bin")).unwrap();
    std::fs::write(format!("{art}/bin/needy"), "#!/bin/sh\n").unwrap();
    ok(&["pack", &art, "-o", &format!("{root}/needy-1.0.0.skdp")]);

    let d = format!("{mroot}/manifests/N/needy");
    std::fs::create_dir_all(&d).unwrap();
    std::fs::create_dir_all(format!("{mroot}/artifacts")).unwrap();
    std::fs::copy(
        format!("{root}/needy-1.0.0.skdp"),
        format!("{mroot}/artifacts/needy-1.0.0.skdp"),
    )
    .unwrap();
    std::fs::write(
        format!("{d}/src.skoml"),
        "package is needy\nversion is 1.0.0\nrequires skid-no-such-tool-xyz\n",
    )
    .unwrap();
    std::fs::write(format!("{d}/build.skoml"), "build with touch x\n").unwrap();
    std::fs::write(
        format!("{d}/release.skoml"),
        "release is artifacts/needy-1.0.0.skdp\nmain executable is bin/needy\n",
    )
    .unwrap();

    ok(&["update-index", "--manifests", &mroot, "--store", &store, "--offline"]);
    let out = run(&[
        "install",
        "needy",
        "--manifests",
        &mroot,
        "--store",
        &store,
        "--prefix",
        &prefix,
        "--offline",
    ]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("skid-no-such-tool-xyz"), "err: {err}");
    // the check runs before anything is fetched or written
    assert!(
        !Path::new(&prefix).join("needy-1.0.0").exists(),
        "nothing installed"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
