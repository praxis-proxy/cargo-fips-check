// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The report run as a user runs it, against the fixture projects under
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
