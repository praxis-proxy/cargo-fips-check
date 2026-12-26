// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! CLI checks for host image probes and reports against the projects under
//! `tests/fixtures/`. The fixtures have no dependencies, so cargo resolves
//! them without a network.

#![allow(
    clippy::tests_outside_test_module,
    clippy::expect_used,
    reason = "an integration test crate is a test module"
)]

use std::{
    path::PathBuf,
    process::{Command, Output},
};

/// Run `cargo-fips-check report --deps-only` in a fixture, the way cargo
/// invokes a plugin.
fn deps_only(fixture: &str) -> Output {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(fixture);
    Command::new(env!("CARGO_BIN_EXE_cargo-fips-check"))
        .args(["fips-check", "report", "--deps-only", "--offline"])
        .current_dir(root)
        .output()
        .expect("the binary under test runs")
}

#[test]
fn a_project_without_cryptography_or_configuration_is_clean() {
    let output = deps_only("clean");
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "no findings is exit 0:\n{text}");
    assert!(text.contains("RESULT: no findings."), "the verdict is clean:\n{text}");
    assert!(
        text.contains("build assessed: workspace default members, default features"),
        "without configuration the default build of the workspace is assessed:\n{text}"
    );
    assert!(
        text.contains("ok    no denied crate in the graph"),
        "the graph was checked, not skipped:\n{text}"
    );
    assert!(
        text.contains("cargo fips-check host-check --image IMAGE --require-certified"),
        "the report points to the deployed module check:\n{text}"
    );
    assert!(
        !text.contains("CMVP #4857"),
        "a dependency report must not identify a historical module as validated:\n{text}"
    );
}

#[test]
fn a_guard_hit_fails_the_report_and_names_the_line() {
    let output = deps_only("legacy-digest");
    let text = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(1), "findings are exit 1:\n{text}");
    assert!(
        text.contains("FAIL  legacy OpenSSL digest API"),
        "the guard fires:\n{text}"
    );
    assert!(text.contains("src/lib.rs:6:"), "the finding names the line:\n{text}");
    assert!(
        text.contains("build assessed: fixture-legacy-digest"),
        "fips-check.toml at the workspace root is read:\n{text}"
    );
}

#[test]
fn a_full_report_without_a_binary_fails_closed() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/clean");
    let output = Command::new(env!("CARGO_BIN_EXE_cargo-fips-check"))
        .args(["report", "--offline"])
        .current_dir(root)
        .output()
        .expect("the binary under test runs");
    let text = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        output.status.code(),
        Some(1),
        "an uninspected binary is a finding:\n{text}"
    );
    assert!(
        text.contains("FAIL  no binary was provided"),
        "and it says why:\n{text}"
    );
}

/// A child-only Podman fixture keeps parallel tests independent of the local image store.
#[cfg(unix)]
fn record_image_probes(dir: &std::path::Path) {
    use std::{fs, os::unix::fs::PermissionsExt as _};

    let podman = dir.join("podman");
    fs::write(
        &podman,
        r#"#!/bin/sh
case "$1" in
    image) echo "$INSPECTED_ID" ;;
    run) echo "$*" >> probes ;;
    *) exit 1 ;;
esac
"#,
    )
    .expect("write Podman fixture");
    fs::set_permissions(podman, fs::Permissions::from_mode(0o700)).expect("make Podman fixture executable");
}

#[cfg(unix)]
#[test]
fn every_image_probe_uses_the_recorded_local_id() {
    let temp = tempfile::tempdir().expect("create fixture directory");
    let image_id = "ab".repeat(32);
    record_image_probes(temp.path());
    // The real host can fail its own checks. The image probes still run.
    Command::new(env!("CARGO_BIN_EXE_cargo-fips-check"))
        .args(["host-check", "--image", "app:latest", "--json", "result.json"])
        .current_dir(temp.path())
        .env("PATH", temp.path())
        .env("INSPECTED_ID", &image_id)
        .output()
        .expect("run host-check");
    check_recorded_identity(temp.path(), &image_id);
    let probes = std::fs::read_to_string(temp.path().join("probes")).expect("read Podman calls");
    assert_eq!(probes.lines().count(), 4, "check release, policy, packages and module");
    for probe in probes.lines() {
        assert!(probe.split_whitespace().any(|arg| arg == image_id), "{probe}");
        assert!(probe.contains("--pull=never"), "{probe}");
        assert!(!probe.contains("app:latest"), "{probe}");
    }
}

/// Operators need both the original tag and the ID it resolved to when a release moves the tag.
#[cfg(unix)]
fn check_recorded_identity(dir: &std::path::Path, image_id: &str) {
    let report = std::fs::read(dir.join("result.json")).expect("read report");
    let document: serde_json::Value = serde_json::from_slice(&report).expect("parse report");
    let facts = document.get("facts").expect("attestation facts");
    assert_eq!(
        facts.get("image.reference").and_then(serde_json::Value::as_str),
        Some("app:latest"),
        "keep the supplied tag"
    );
    assert_eq!(
        facts.get("image.id").and_then(serde_json::Value::as_str),
        Some(image_id),
        "record the inspected ID"
    );
}
