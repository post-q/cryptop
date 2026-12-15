//! Build script. Without the `embedded-zeek` feature it does nothing; with it,
//! it configures and builds the vendored Zeek as a static library
//! (`ZEEK_STANDALONE=OFF`) — or links a prebuilt bundle from
//! `$CRYPTOPI_ZEEK_PREBUILT` when one exists (specs/prebuilt-zeek-ci.md) —,
//! compiles the C++ shim against the Zeek headers, and wires up the
//! whole-archive link (the archive carries global constructors, so every
//! byte of it must be linked).

use std::env;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    // The report store's metadata sidecar (src/meta.rs) is a plain FFI
    // client of SQLite. We compile our own amalgamation copy
    // (third_party/sqlite3.c — the same 3.51.x sources zeek vendors),
    // unconditionally — `--report` works without the embedded-zeek
    // feature — so exactly one SQLite lands in the binary. The copy is
    // tracked directly because the vendor/zeek submodule must not be a
    // build dependency: cargo publish cannot ship submodule content,
    // and every non-embedded build (CI tarballs, `cargo install`)
    // would otherwise need the full zeek tree. Zeek's own copy is
    // excluded at configure time via patches/zeek (its USE_SQLITE
    // generator expressions are broken upstream) and broker's copy is
    // stripped in the source path; both resolve from ours. See the
    // sqlite3.c.o strip below for the stale-bundle defense.
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let sqlite_src = manifest.join("third_party/sqlite3.c");
    println!("cargo:rerun-if-changed={}", sqlite_src.display());
    if !sqlite_src.is_file() {
        panic!(
            "{} missing: the vendor/zeek submodule is not checked out",
            sqlite_src.display()
        );
    }
    cc::Build::new()
        .file(&sqlite_src)
        .define("SQLITE_THREADSAFE", "1")
        .define("SQLITE_OMIT_LOAD_EXTENSION", "1")
        .warnings(false)
        .compile("sqlite3_cryptop");
    if env::var("CARGO_FEATURE_EMBEDDED_ZEEK").is_err() {
        return;
    }
    // Without explicit triggers cargo would rebuild only on env-var changes:
    // shim edits and vendored CMake changes must rerun this script.
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/sensor/zeek/shim/zeek_shim.cc");
    println!("cargo:rerun-if-changed=vendor/zeek");
    println!("cargo:rerun-if-changed=vendor/zeek/CMakeLists.txt");
    println!("cargo:rerun-if-changed=vendor/zeek/src/CMakeLists.txt");
    println!("cargo:rerun-if-changed=vendor/zeek/scripts/CMakeLists.txt");
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    // Prebuilt bundle (specs/prebuilt-zeek-ci.md): when CRYPTOPI_ZEEK_PREBUILT
    // points at a bundle — `build/` holding the cmake build tree's static
    // archives and `zeek-install/` holding headers plus the scripts tree —
    // skip cmake entirely and link against the bundle. The bundle is built
    // once per pinned vendor/zeek commit; the linker script is regenerated
    // below from the bundle's own archives, so no OUT_DIR-dependent paths
    // are needed in the bundle itself.
    let prebuilt = {
        println!("cargo:rerun-if-env-changed=CRYPTOPI_ZEEK_PREBUILT");
        env::var_os("CRYPTOPI_ZEEK_PREBUILT")
            .map(PathBuf::from)
            .filter(|pre| pre.join("build").is_dir() && pre.join("zeek-install").is_dir())
    };
    let (build_dir, install_dir) = if let Some(pre) = prebuilt {
        println!("cargo:rerun-if-changed={}", pre.display());
        (pre.join("build"), pre.join("zeek-install"))
    } else {
        // ZEEK_SCRIPT_INSTALL_PATH bakes CMAKE_INSTALL_PREFIX/share/zeek into
        // the install manifest as an absolute path, so the prefix must be set
        // at configure time (cmake --install --prefix cannot redirect it).
        let install_dir = out_dir.join("zeek-install");
        let mut cfg = cmake::Config::new("vendor/zeek");
        // ccache shortens the (rare but huge) full C++ rebuilds and the repeated
        // single-TU shim rebuilds; it is optional.
        if which("ccache").is_some() {
            cfg.define("CMAKE_CXX_COMPILER_LAUNCHER", "ccache")
                .define("CMAKE_C_COMPILER_LAUNCHER", "ccache");
        }
        // Explicit -j for the C++ build: cargo's jobserver is unavailable
        // inside the build script (gmake logs "jobserver unavailable: using
        // -j1"), so the whole tree would otherwise compile single-core. The
        // cmake crate's -j comes from NUM_JOBS; there is no builder API.
        // Single-threaded build script: setting an env var here races nothing.
        unsafe {
            std::env::set_var(
                "NUM_JOBS",
                std::thread::available_parallelism()
                    .map_or(1, std::num::NonZeroUsize::get)
                    .to_string(),
            );
        }
        // The defines shared with .github/zeek-builder.Dockerfile (the prebuilt
        // bundle) live in tools/zeek-cmake.defs so the two build paths cannot
        // drift; only host-derived settings are passed here.
        // Configure-time dependency selection: zeek's USE_SQLITE exclusion
        // is broken upstream — `$<$<BOOL:USE_SQLITE>:...>` sees the literal
        // string (always true) instead of the option value — so the sqlite
        // amalgamation is compiled into every archive regardless. The small
        // explicit patch in patches/zeek fixes the two generator expressions;
        // applied to the submodule working tree (leaves it dirty by design;
        // the pinned sha never changes). Upstream master still has the bug
        // (2026-12); drop this when it is fixed there.
        let zeek_patch = manifest.join("patches/zeek/0001-fix-USE_SQLITE-genex.patch");
        println!("cargo:rerun-if-changed={}", zeek_patch.display());
        let check = Command::new("git")
            .arg("-C")
            .arg(manifest.join("vendor/zeek"))
            .arg("apply")
            .arg("--check")
            .arg(&zeek_patch)
            .status()
            .expect("failed to run git apply --check");
        if check.success() {
            let applied = Command::new("git")
                .arg("-C")
                .arg(manifest.join("vendor/zeek"))
                .arg("apply")
                .arg(&zeek_patch)
                .status()
                .expect("failed to run git apply");
            if !applied.success() {
                panic!("applying {} failed", zeek_patch.display());
            }
        }
        let defs = manifest.join("tools/zeek-cmake.defs");
        println!("cargo:rerun-if-changed={}", defs.display());
        for line in std::fs::read_to_string(&defs)
            .expect("tools/zeek-cmake.defs is unreadable")
            .lines()
        {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .expect("tools/zeek-cmake.defs: expected KEY=VALUE");
            cfg.define(key, value);
        }
        let out = cfg
            .define("CMAKE_INSTALL_PREFIX", &install_dir)
            .no_build_target(true)
            // Explicit -j: cargo's jobserver is unavailable inside the build
            // script (gmake logs "jobserver unavailable: using -j1"), so the
            // whole C++ tree would otherwise compile single-core. The cmake
            // crate's -j comes from NUM_JOBS (there is no builder API).
            .build();
        // The cmake crate's build tree lives under OUT_DIR/build.
        let build_dir = out.join("build");

        let status = Command::new("cmake")
            .arg("--install")
            .arg(&build_dir)
            .status()
            .expect("failed to run cmake --install");

        // Both zeek and broker statically embed sqlite (different versions,
        // same symbols; zeek's USE_SQLITE exclusion is a broken generator
        // expression, see the top of this file). Drop both copies here and
        // in libzeek_lib.a below: their references resolve from the shared
        // sqlite3_cryptop amalgamation compiled at the top of main().
        let broker_archive = find_archive(&build_dir, "libbroker.a")
            .expect("libbroker.a was not built; check the cmake build log");
        strip_sqlite(&broker_archive);
        if !status.success() {
            panic!("cmake --install failed");
        }
        (build_dir, install_dir)
    };

    // The static archive is named libzeek_lib.a (target name zeek_lib).
    let libzeek = find_archive(&build_dir, "libzeek_lib.a")
        .expect("libzeek_lib.a was not built; check the cmake build log");
    // Defense for stale bundles: bundles built before the USE_SQLITE
    // genex patch (patches/zeek) still carry zeek's dead sqlite3.c.o,
    // and it is always pulled in — libzeek_lib.a is whole-archive'd —
    // colliding with our amalgamation at link time. Patched source
    // builds never produce the member, so this is a no-op there.
    // Idempotent on an already-stripped bundle.
    strip_sqlite(&libzeek);
    // The installed tree carries a symlink to the btest data set
    // (share/zeek/tests), which include_dir cannot embed; the embedded
    // tree is a symlink-free copy staged in OUT_DIR instead.
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR is unset"));
    let scripts_dir = out_dir.join("zeek-scripts");
    copy_tree(&install_dir.join("share/zeek"), &scripts_dir);
    // cryptop surfaces zeek reporter errors in the UI; the ssh geolocation
    // policy needs GeoIP mmdb files that ship with neither zeek nor cryptop,
    // so every SSH session would print "Failed to open GeoIP location
    // database". Drop its load from the site config (the only one).
    let local = scripts_dir.join("site/local.zeek");
    let body = std::fs::read_to_string(&local).expect("reading site/local.zeek");
    let body: Vec<&str> = body
        .lines()
        .filter(|line| !line.contains("protocols/ssh/geo-data"))
        .collect();
    std::fs::write(&local, body.join("\n")).expect("writing site/local.zeek");
    println!(
        "cargo:rustc-env=CRYPTOPI_ZEEK_SCRIPTS_SRC={}",
        scripts_dir.display()
    );

    // Shim: the only C++ in the tree.
    let shim = manifest.join("src/sensor/zeek/shim/zeek_shim.cc");
    let mut build = cc::Build::new();
    build
        .file(&shim)
        .cpp(true)
        .std("c++20")
        .include(install_dir.join("include"))
        .include(install_dir.join("include/zeek/3rdparty"))
        .include(manifest.join("vendor/zeek/src"));
    // Zeek's headers trigger hundreds of -Wunused-parameter in their
    // virtual stubs; silence shim-TU warnings entirely (log hygiene).
    build.flag_if_supported("-w");
    build.compile("cryptop_zeek_shim");

    // Link: libzeek_lib.a whole-archive (its global constructors must not
    // be discarded); everything else plain, wrapped in a resolution group
    // for cross-archive dependencies. The paths go into linker scripts
    // (INPUT/GROUP directives) because the argument list would exceed the
    // exec limit. Duplicate basenames (the same third-party library built
    // under several paths) are dropped: with duplicate strong symbols they
    // cannot both be pulled in. So are spicy's debug/test-only runtimes:
    // libhilti-rt-debug.a and libhilti-rt.a define the same symbols, and
    // libdoctest*.a belongs to spicy's unit tests.
    let mut archives: Vec<PathBuf> = Vec::new();
    collect_archives(&build_dir, &mut archives);
    let mut seen_names: Vec<String> = Vec::new();
    let mut deps = String::from("GROUP(\n");
    for archive in &archives {
        let name = archive.file_name().unwrap().to_string_lossy().into_owned();
        let stem = name
            .trim_start_matches("lib")
            .trim_end_matches(".a")
            .to_string();
        if seen_names.contains(&name)
            || seen_names.contains(&format!("lib{stem}-debug.a"))
            || (stem.ends_with("-debug")
                && seen_names.contains(&format!("lib{}.a", &stem[..stem.len() - 6])))
            || stem.contains("doctest")
        {
            continue;
        }
        seen_names.push(name);
        deps.push_str(&format!(" {}\n", archive.display()));
    }
    deps.push_str(")\n");
    // Apple's ld64 knows neither GNU --whole-archive (force_load instead)
    // nor GNU linker scripts (GROUP): there the dep archives are merged
    // into one archive with libtool -static, which ld64 rescans like any
    // other archive, giving the same cross-archive resolution as GROUP.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        let merged = out_dir.join("libzeek_deps.a");
        let mut cmd = Command::new("libtool");
        cmd.arg("-static").arg("-o").arg(&merged);
        for line in deps.lines().filter(|l| l.starts_with(' ')) {
            cmd.arg(line.trim());
        }
        let status = cmd
            .status()
            .unwrap_or_else(|e| panic!("failed to run libtool: {e}"));
        if !status.success() {
            panic!("libtool merge of zeek dependency archives failed");
        }
        println!("cargo:rustc-link-search=native={}", out_dir.display());
        println!("cargo:rustc-link-lib=static=zeek_deps");
        println!("cargo:rustc-link-arg=-force_load");
        println!("cargo:rustc-link-arg={}", libzeek.display());
    } else {
        let link_script = out_dir.join("zeek-deps.ld");
        std::fs::write(&link_script, deps).unwrap();
        println!(
            "cargo:rustc-link-arg=-Wl,--whole-archive,{}",
            libzeek.display()
        );
        println!("cargo:rustc-link-arg=-Wl,--no-whole-archive");
        println!("cargo:rustc-link-arg={}", link_script.display());
    }
    // A bundle may carry system static archives in build/ (the builder
    // copies libpcap.a, libmaxminddb.a); they are already in the linker
    // group above and resolve those symbols, so the dynamic flag would
    // force the consumer to install the matching dev packages. Source
    // builds have no such archives and keep the full list.
    // Apple platforms have no legacy libstdc++; the C++ runtime there is
    // libc++. Linux and friends use libstdc++.
    let cpp = if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        "c++"
    } else {
        "stdc++"
    };
    for lib in ["pcap", "ssl", "crypto", "z", "maxminddb", cpp, "dl"] {
        if build_dir.join(format!("lib{lib}.a")).is_file() {
            continue;
        }
        println!("cargo:rustc-link-lib=dylib={lib}");
    }
}

/// Returns the full path of an executable in PATH, or None.
fn which(exe: &str) -> Option<PathBuf> {
    env::split_paths(&env::var_os("PATH").unwrap_or_default())
        .map(|dir| dir.join(exe))
        .find(|p| p.is_file())
}

/// Delete `sqlite3.c.o` from an archive if present. GNU `ar d` exits 0
/// for a missing member, BSD `ar` (macOS) errors, so list the members
/// first and only delete when they exist. A real `ar` failure is fatal:
/// a surviving zeek/broker sqlite copy collides with our amalgamation.
fn strip_sqlite(archive: &Path) {
    let members = Command::new("ar")
        .arg("t")
        .arg(archive)
        .output()
        .unwrap_or_else(|_| panic!("failed to run ar on {}", archive.display()));
    if !members.status.success() {
        panic!("ar t on {} failed", archive.display());
    }
    let present = members
        .stdout
        .split(|b| *b == b'\n')
        .any(|l| l == b"sqlite3.c.o");
    if !present {
        return;
    }
    let status = Command::new("ar")
        .arg("d")
        .arg(archive)
        .arg("sqlite3.c.o")
        .status()
        .expect("failed to run ar");
    if !status.success() {
        panic!("ar d sqlite3.c.o on {} failed", archive.display());
    }
}

fn find_archive(root: &Path, name: &str) -> Option<PathBuf> {
    let mut hit = None;
    walk(root, &mut |path| {
        if path.file_name().map(|f| f == name).unwrap_or(false) {
            hit = Some(path.to_path_buf());
        }
    });
    hit
}

fn collect_archives(root: &Path, out: &mut Vec<PathBuf>) {
    // Dedupe by file identity: nested subprojects can produce the same
    // archive reachable through several (sometimes symlinked) paths.
    let mut seen: Vec<(u64, u64)> = Vec::new();
    walk(root, &mut |path| {
        if let Some(name) = path.file_name().and_then(|f| f.to_str()) {
            if name.ends_with(".a") && name != "libzeek_lib.a" {
                if let Ok(metadata) = std::fs::metadata(path) {
                    let id = (metadata.dev(), metadata.ino());
                    if seen.contains(&id) {
                        return;
                    }
                    seen.push(id);
                }
                out.push(path.to_path_buf());
            }
        }
    });
    // Deterministic order.
    out.sort();
}

fn walk(dir: &Path, f: &mut impl FnMut(&Path)) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk(&path, f);
        } else {
            f(&path);
        }
    }
}

/// Copy `src` to `dst` recursively, skipping symlinks (include_dir cannot
/// embed them and zeek's tests symlink to the btest data set anyway).
fn copy_tree(src: &Path, dst: &Path) {
    let _ = std::fs::remove_dir_all(dst);
    copy_rec(src, dst, 0);
}

fn copy_rec(src: &Path, dst: &Path, depth: usize) {
    assert!(depth < 16, "copy_tree: tree is deeper than 16 levels");
    let meta = std::fs::symlink_metadata(src).expect("copy_tree: unreadable source");
    if meta.file_type().is_symlink() {
        return;
    }
    if meta.is_dir() {
        std::fs::create_dir_all(dst).expect("copy_tree: cannot create dir");
        for entry in std::fs::read_dir(src)
            .expect("copy_tree: unreadable dir")
            .flatten()
        {
            copy_rec(&entry.path(), &dst.join(entry.file_name()), depth + 1);
        }
    } else {
        std::fs::copy(src, dst).expect("copy_tree: cannot copy file");
    }
}
