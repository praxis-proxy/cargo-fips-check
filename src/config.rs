// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Project configuration: what the report cannot know about a tree by
//! itself.
//!
//! Every setting is optional, and so is the file: without one the report
//! assesses the workspace's default members and scans the whole tree. A
//! `fips-check.toml` at the workspace root (or `--config FILE`) narrows that
//! to the shipped package and its sources, explains where this project's
//! denied crates usually come from, and classifies what its tests may link.
//!
//! ```toml
//! package = "my-proxy"
//! features = "tls,admin-api"
//!
//! [graph.hints.sha2]
//! location = "the 'oauth' feature"
//! fix = "leave 'oauth' out of the FIPS feature set"
//!
//! [guards]
//! source = ["crates"]
//! manifests = ["Cargo.toml", "crates"]
//! build_files = ["Containerfile.fips", "Makefile", ".github"]
//!
//! [test_graph]
//! packages = ["my-proxy", "my-proxy-tls"]
//! watched = ["my-crypto-facade"]
//!
//! [test_graph.test_only]
//! ring = "rcgen generates test certificates and is never a rustls provider"
//! ```

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use serde::Deserialize;

/// The file the report looks for at the workspace root.
pub(crate) const FILE_NAME: &str = "fips-check.toml";

// -----------------------------------------------------------------------------
// Config
// -----------------------------------------------------------------------------

/// The contents of `fips-check.toml`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct Config {
    /// The package that ships (`cargo tree -p`); the workspace's default
    /// members when unset. `--package` overrides it.
    pub(crate) package: Option<String>,
    /// The cargo features the shipped binary is built with, without
    /// defaults. `--features` overrides it.
    pub(crate) features: Option<String>,
    /// Dependency graph settings.
    pub(crate) graph: Graph,
    /// Source guard settings.
    pub(crate) guards: Guards,
    /// Test-graph settings.
    pub(crate) test_graph: TestGraph,
}

/// Settings for the dependency graph section.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct Graph {
    /// Project-specific advice for a denied crate, by crate name; it
    /// replaces the built-in advice in a finding.
    pub(crate) hints: BTreeMap<String, Hint>,
}

/// Where a denied crate comes from in this project and what to do about it.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct Hint {
    /// Where to look.
    pub(crate) location: Option<String>,
    /// What to change.
    pub(crate) fix: Option<String>,
}

/// The paths each source guard scans, relative to the workspace root.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct Guards {
    /// The shipped Rust sources: where enabling a provider or calling the
    /// legacy digest API is a finding.
    pub(crate) source: Vec<String>,
    /// The manifests (and the sources next to them) that could turn on a
    /// vendored OpenSSL.
    pub(crate) manifests: Vec<String>,
    /// The build files of what ships: container files, Makefiles, workflows.
    pub(crate) build_files: Vec<String>,
}

impl Default for Guards {
    fn default() -> Self {
        let everything = || vec![".".to_owned()];
        Self {
            source: everything(),
            manifests: everything(),
            build_files: everything(),
        }
    }
}

/// Settings for the test-graph section; it is skipped without `packages`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct TestGraph {
    /// The packages the FIPS unit tests build, resolved together.
    pub(crate) packages: Vec<String>,
    /// Crates whose features select a crypto backend, on top of the built-in
    /// ones; a test edge may not add a feature to any of them.
    pub(crate) watched: Vec<String>,
    /// Denied crates the test graph may carry, each with the reason it
    /// cannot reach the code under test.
    pub(crate) test_only: BTreeMap<String, String>,
}

// -----------------------------------------------------------------------------
// Loading
// -----------------------------------------------------------------------------

/// Load the configuration: `explicit` when given (it must exist), otherwise
/// `fips-check.toml` under `root` when there is one, otherwise the defaults.
pub(crate) fn load(root: &Path, explicit: Option<&Path>) -> Result<Config, String> {
    let path = explicit.map_or_else(|| root.join(FILE_NAME), Path::to_path_buf);
    if explicit.is_none() && !path.is_file() {
        return Ok(Config::default());
    }
    let text = std::fs::read_to_string(&path).map_err(|err| format!("cannot read {}: {err}", path.display()))?;
    parse(&text).map_err(|err| format!("{}: {err}", path.display()))
}

/// Parse and validate a configuration file.
fn parse(text: &str) -> Result<Config, String> {
    let config: Config = toml::from_str(text).map_err(|err| err.to_string())?;
    match config
        .test_graph
        .test_only
        .iter()
        .find(|(_, reason)| reason.trim().is_empty())
    {
        Some((name, _)) => Err(format!("test_graph.test_only.{name} needs a reason")),
        None => Ok(config),
    }
}

/// The directory the report runs in: `explicit` when given, otherwise the
/// workspace root cargo finds from the current directory, otherwise the
/// current directory itself.
pub(crate) fn root(explicit: Option<&Path>) -> PathBuf {
    explicit
        .map(Path::to_path_buf)
        .or_else(cargo_workspace_root)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// The directory of the workspace manifest, according to cargo.
fn cargo_workspace_root() -> Option<PathBuf> {
    let output = std::process::Command::new("cargo")
        .args(["locate-project", "--workspace", "--message-format", "plain"])
        .output()
        .ok()
        .filter(|output| output.status.success())?;
    let manifest = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    Path::new(&manifest).parent().map(Path::to_path_buf)
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_file_means_the_defaults() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let config = load(dir.path(), None).expect("a missing default file is fine");
        assert!(config.package.is_none(), "no package: the workspace's default members");
        assert_eq!(config.guards.source, ["."], "the whole tree is scanned");
        assert!(config.test_graph.packages.is_empty(), "no test graph to check");
    }

    #[test]
    fn an_explicit_file_must_exist() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let err = load(dir.path(), Some(&dir.path().join("absent.toml"))).expect_err("a named file must exist");
        assert!(err.contains("cannot read"), "the error says why: {err}");
    }

    #[test]
    fn a_file_at_the_root_is_read() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        std::fs::write(
            dir.path().join(FILE_NAME),
            "package = \"app\"\n[guards]\nsource = [\"crates\"]\n[graph.hints.sha2]\nfix = \"drop oauth\"\n",
        )
        .expect("write");
        let config = load(dir.path(), None).expect("a valid file");
        assert_eq!(config.package.as_deref(), Some("app"), "the package is read");
        assert_eq!(config.guards.source, ["crates"], "a set path replaces the default");
        assert_eq!(config.guards.manifests, ["."], "an unset one keeps it");
        let hint = config.graph.hints.get("sha2").expect("the hint is read");
        assert_eq!(hint.fix.as_deref(), Some("drop oauth"), "the fix is read");
        assert!(hint.location.is_none(), "half a hint is allowed");
    }

    #[test]
    fn unknown_keys_and_empty_reasons_are_rejected() {
        let err = parse("pakage = \"app\"\n").expect_err("a typo must not be ignored");
        assert!(err.contains("pakage"), "the error names the key: {err}");
        let reason = parse("[test_graph.test_only]\nring = \" \"\n").expect_err("a reason is required");
        assert!(
            reason.contains("ring needs a reason"),
            "the error names the crate: {reason}"
        );
    }

    #[test]
    fn an_explicit_root_wins() {
        assert_eq!(
            root(Some(Path::new("/somewhere"))),
            Path::new("/somewhere"),
            "no lookup"
        );
    }
}
