//! Source-level memory-safety guardrails.
//!
//! This is not a memory-safety proof. It records the intended unsafe-code
//! footprint so an accidental new `unsafe` block or removed crate-level denial
//! fails a repeatable test. Dynamic checks (Miri, ASan) are separate scripts.

use std::{fs, path::Path};

fn crate_sources(crate_name: &str) -> Vec<std::path::PathBuf> {
    fn walk(root: &Path, files: &mut Vec<std::path::PathBuf>) {
        for entry in fs::read_dir(root).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if path.is_dir() {
                walk(&path, files);
            } else if path.extension().and_then(|value| value.to_str()) == Some("rs") {
                files.push(path);
            }
        }
    }
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut files = Vec::new();
    walk(&crates.join(crate_name).join("src"), &mut files);
    files
}

#[test]
fn unsafe_code_is_confined_to_the_documented_boundary_modules() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let allowed = [
        crates.join("aegis-ffi").join("src").join("lib.rs"),
        crates
            .join("aegis-keymanager")
            .join("src")
            .join("platform")
            .join("windows.rs"),
    ];

    let mut found = Vec::new();
    for entry in fs::read_dir(crates).unwrap() {
        let path = entry.unwrap().path();
        if !path.is_dir() {
            continue;
        }
        let name = path.file_name().unwrap().to_string_lossy();
        if !name.starts_with("aegis-") || name == "aegis-security-tests" {
            continue;
        }
        let src = path.join("src");
        if !src.is_dir() {
            continue;
        }
        for file in crate_sources(&name) {
            let source = fs::read_to_string(&file).unwrap();
            let has_unsafe = source.lines().any(|line| {
                line.contains("unsafe {")
                    || line.contains("unsafe fn")
                    || line.contains("unsafe extern")
            });
            if has_unsafe {
                found.push(file.clone());
                assert!(
                    allowed.contains(&file),
                    "unexpected unsafe code in {}",
                    file.display()
                );
            }
        }
    }

    for expected in allowed {
        assert!(
            found.contains(&expected),
            "expected unsafe boundary {} was not found",
            expected.display()
        );
    }
}

#[test]
fn crates_keep_compile_time_unsafe_denials() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    for crate_name in [
        "aegis-core",
        "aegis-primitives",
        "aegis-kdf",
        "aegis-kem",
        "aegis-file",
        "aegis-format",
        "aegis-message",
        "aegis-stream",
        "aegis-sdk",
    ] {
        let source =
            fs::read_to_string(crates.join(crate_name).join("src").join("lib.rs")).unwrap();
        assert!(
            source.contains("forbid(unsafe_code)"),
            "{crate_name} no longer forbids unsafe code"
        );
    }

    let keymanager =
        fs::read_to_string(crates.join("aegis-keymanager").join("src").join("lib.rs")).unwrap();
    assert!(keymanager.contains("deny(unsafe_code)"));
    let windows = fs::read_to_string(
        crates
            .join("aegis-keymanager")
            .join("src")
            .join("platform")
            .join("windows.rs"),
    )
    .unwrap();
    assert!(windows.contains("allow(unsafe_code)"));

    let ffi = fs::read_to_string(crates.join("aegis-ffi").join("src").join("lib.rs")).unwrap();
    assert!(ffi.contains("deny(unsafe_op_in_unsafe_fn)"));
    assert!(ffi.contains("catch_unwind"));
}
