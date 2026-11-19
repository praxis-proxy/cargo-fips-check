// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Test-graph section of the report: what the FIPS unit tests compile beyond
//! the shipped binary.
//!
//! Unit tests resolve the product crates with their dev-dependencies, so a
//! dev edge can unify a feature into a crate the binary also links, or add a
//! denied crate that runs next to the code under test. Neither ships, but
//! either can make the tests exercise something other than the FIPS build.
//! Three rules:
//!
//! 1. no test edge may add a feature to a crate whose features choose a crypto backend ([`WATCHED`] plus the project's
//!    `test_graph.watched`); `jsonwebtoken` is the case in point, where a dev edge naming `aws_lc_rs` would install
//!    AWS-LC as the process-wide JWT provider ahead of an OpenSSL one;
//! 2. `aws-lc-rs` and `aws-lc-sys` are never in the test graph, whatever the reason;
//! 3. any other denied crate there must be classified in the project's `test_graph.test_only` with the reason it cannot
//!    reach the code under test.
//!
//! The section needs to know which packages the tests build
//! (`test_graph.packages` in `fips-check.toml`) and is skipped without them.
//!
//! [`WATCHED`]: WATCHED

use std::{
    collections::{BTreeMap, BTreeSet},
    process::Command,
};

use super::{
    config::TestGraph,
    graph::DENIED,
    report::{Context, Finding, Report},
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Crates whose feature set selects a crypto backend, in any project. A test
/// edge that turns on any feature of theirs the binary does not is a finding.
const WATCHED: &[&str] = &["jsonwebtoken", "rustls", "openssl", "openssl-sys"];

/// Denied crates no test may compile: a provider that could be installed
/// process-wide ahead of the one under test.
const NEVER_IN_TESTS: &[&str] = &["aws-lc-rs", "aws-lc-sys"];

// -----------------------------------------------------------------------------
// Section
// -----------------------------------------------------------------------------

/// Append the test-graph section.
pub(crate) fn section(report: &mut Report, context: &Context) {
    report.section(&format!("Unit-test graph ({}, dev edges)", context.feature_label()));
    let settings = &context.config.test_graph;
    if settings.packages.is_empty() {
        report.info("not checked: no test_graph.packages in fips-check.toml");
        return;
    }
    match listings(context, settings) {
        Ok((shipped, tested)) => {
            let findings = check(settings, &shipped, &tested);
            if findings.is_empty() {
                report.ok("test edges add no denied crate beyond the classified ones and unify no crypto feature");
            }
            for finding in findings {
                report.fail(finding);
            }
        },
        Err(error) => report.fail(unchecked(&error)),
    }
}

/// The shipped graph and the graph the unit tests build.
fn listings(context: &Context, settings: &TestGraph) -> Result<(Listing, Listing), String> {
    let package = context
        .package
        .as_deref()
        .ok_or("test_graph.packages is set but no package is named (package in fips-check.toml, or --package)")?;
    let shipped = listing(
        context,
        &context.package_flags(),
        "normal,build",
        &context.feature_flags(),
    )?;
    let tested = listing(
        context,
        &package_flags(&settings.packages),
        "normal,build,dev",
        &qualified_flags(context, package),
    )?;
    Ok((shipped, tested))
}

/// The `-p` arguments for the packages the tests build.
fn package_flags(packages: &[String]) -> Vec<String> {
    packages
        .iter()
        .flat_map(|package| ["-p".to_owned(), package.clone()])
        .collect()
}

/// The assessed features, qualified with the shipped package for a
/// multi-package invocation.
fn qualified_flags(context: &Context, package: &str) -> Vec<String> {
    context.features.as_ref().map_or_else(Vec::new, |features| {
        let qualified = features
            .split(',')
            .filter(|feature| !feature.is_empty())
            .map(|feature| format!("{package}/{feature}"))
            .collect::<Vec<_>>()
            .join(",");
        vec!["--no-default-features".to_owned(), "--features".to_owned(), qualified]
    })
}

/// The finding for a listing cargo could not produce.
fn unchecked(error: &str) -> Finding {
    Finding {
        title: "cargo tree could not list the unit-test graph".to_owned(),
        why: "an unchecked graph is not a clean graph; the check must fail closed".to_owned(),
        location: error.to_owned(),
        fix: "fix the cargo error (run the same cargo tree by hand in the workspace root) and rerun".to_owned(),
    }
}

// -----------------------------------------------------------------------------
// Listing
// -----------------------------------------------------------------------------

/// Every package in a graph with the features it is built with.
type Listing = BTreeMap<String, BTreeSet<String>>;

/// Run `cargo tree` over `edges` and collect each package's features.
fn listing(context: &Context, packages: &[String], edges: &str, feature_flags: &[String]) -> Result<Listing, String> {
    let output = Command::new("cargo")
        .current_dir(&context.root)
        .arg("tree")
        .args(context.cargo_flags())
        .args(packages)
        // Plain output: CARGO_TERM_COLOR=always would wrap the `(*)` marker in escapes `parse` cannot strip.
        .args([
            "-e", edges, "--prefix", "none", "--format", "{p}|{f}", "--color", "never",
        ])
        .args(feature_flags)
        .output()
        .map_err(|err| format!("cargo could not be run: {err}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(stderr
            .lines()
            .find(|line| line.starts_with("error"))
            .unwrap_or("cargo tree failed")
            .to_owned());
    }
    Ok(parse(&String::from_utf8_lossy(&output.stdout)))
}

/// Parse `{p}|{f}` lines: `name vX.Y.Z (source)|feature,feature`.
fn parse(text: &str) -> Listing {
    let mut listing = Listing::new();
    for line in text.lines() {
        let Some((package, features)) = line.trim_end_matches(" (*)").split_once('|') else {
            continue;
        };
        let Some(name) = package.split_whitespace().next() else {
            continue;
        };
        listing.entry(name.to_owned()).or_default().extend(
            features
                .split(',')
                .filter(|feature| !feature.is_empty())
                .map(str::to_owned),
        );
    }
    listing
}

// -----------------------------------------------------------------------------
// Rules
// -----------------------------------------------------------------------------

/// Every rule over the two listings.
fn check(settings: &TestGraph, shipped: &Listing, tested: &Listing) -> Vec<Finding> {
    let mut findings: Vec<Finding> = WATCHED
        .iter()
        .copied()
        .chain(settings.watched.iter().map(String::as_str))
        .filter_map(|name| unified(name, shipped, tested))
        .collect();
    findings.extend(
        DENIED
            .iter()
            .filter(|name| tested.contains_key(**name) && !shipped.contains_key(**name))
            .filter_map(|name| denied_in_tests(settings, name)),
    );
    findings
}

/// A finding when test edges turn on features of `name` the binary lacks.
fn unified(name: &str, shipped: &Listing, tested: &Listing) -> Option<Finding> {
    let in_tests = tested.get(name)?;
    let empty = BTreeSet::new();
    let in_binary = shipped.get(name).unwrap_or(&empty);
    let extra: Vec<&str> = in_tests.difference(in_binary).map(String::as_str).collect();
    (!extra.is_empty()).then(|| Finding {
        title: format!("test edges unify features [{}] into '{name}'", extra.join(", ")),
        why: "a dev-dependency that changes a crypto-selecting crate's features makes the FIPS unit tests run a \
              different backend than the binary ships"
            .to_owned(),
        location: format!("cargo tree -e features,normal,build,dev -i {name} with the same features"),
        fix: format!("declare '{name}' backend-neutral (default-features = false) in every dev-dependency"),
    })
}

/// A finding for a denied crate only the tests compile, unless classified.
fn denied_in_tests(settings: &TestGraph, name: &str) -> Option<Finding> {
    let never = NEVER_IN_TESTS.contains(&name);
    if !never && settings.test_only.contains_key(name) {
        return None;
    }
    Some(Finding {
        title: format!("denied crate '{name}' is in the FIPS unit-test graph"),
        why: if never {
            "AWS-LC can be installed as the process-wide jsonwebtoken or rustls provider ahead of OpenSSL, so the \
             tests would not exercise the FIPS backend"
                .to_owned()
        } else {
            "a denied crate the tests compile can stand in for the code under test; it needs a reviewed reason"
                .to_owned()
        },
        location: format!("cargo tree -e normal,build,dev -i {name} with the same features"),
        fix: if never {
            "remove the dev edge or make it backend-neutral".to_owned()
        } else {
            "remove the dev edge, or classify it under [test_graph.test_only] in fips-check.toml with a reason"
                .to_owned()
        },
    })
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listings_parse_names_and_merge_features() {
        let text = "jsonwebtoken v11.1.0|default,use_pem\nmy-crypto v0.6.0 (/p)|fips\njsonwebtoken v11.1.0|use_pem \
                    (*)\nring v0.17.14|\n";
        let listing = parse(text);
        assert_eq!(
            listing,
            of(&[
                ("jsonwebtoken", &["default", "use_pem"]),
                ("my-crypto", &["fips"]),
                ("ring", &[])
            ])
        );
    }

    #[test]
    fn a_dev_edge_selecting_aws_lc_in_jsonwebtoken_is_a_finding() {
        let shipped = of(&[("jsonwebtoken", &["default", "use_pem"])]);
        let tested = of(&[
            ("jsonwebtoken", &["aws_lc_rs", "default", "use_pem"]),
            ("aws-lc-rs", &[]),
        ]);
        let titles: Vec<String> = check(&settings(), &shipped, &tested)
            .into_iter()
            .map(|finding| finding.title)
            .collect();
        assert!(
            titles
                .iter()
                .any(|title| title.contains("[aws_lc_rs]") && title.contains("'jsonwebtoken'")),
            "the unified backend feature is named: {titles:?}"
        );
        assert!(
            titles
                .iter()
                .any(|title| title.contains("'aws-lc-rs' is in the FIPS unit-test graph")),
            "aws-lc-rs in the test graph is always a finding: {titles:?}"
        );
    }

    #[test]
    fn a_classified_test_only_crate_passes_and_an_unclassified_one_fails() {
        let shipped = of(&[("rustls", &["std"])]);
        let tested = of(&[("rustls", &["std"]), ("ring", &[]), ("sha1", &[])]);
        let titles: Vec<String> = check(&settings(), &shipped, &tested)
            .into_iter()
            .map(|finding| finding.title)
            .collect();
        assert_eq!(
            titles,
            ["denied crate 'sha1' is in the FIPS unit-test graph"],
            "ring is classified, sha1 is not"
        );
    }

    #[test]
    fn a_crate_the_binary_already_ships_is_left_to_the_graph_section() {
        let both = of(&[("sha2", &[])]);
        assert!(
            check(&settings(), &both, &both).is_empty(),
            "graph.rs reports a shipped denied crate"
        );
    }

    #[test]
    fn a_never_rule_cannot_be_classified_away() {
        let mut settings = settings();
        settings
            .test_only
            .insert("aws-lc-rs".to_owned(), "a reason that must not be accepted".to_owned());
        let tested = of(&[("aws-lc-rs", &[])]);
        assert_eq!(
            check(&settings, &Listing::new(), &tested).len(),
            1,
            "aws-lc-rs in the test graph is a finding whatever the configuration says"
        );
    }

    #[test]
    fn a_project_watched_crate_is_checked_like_the_built_in_ones() {
        let shipped = of(&[("my-crypto", &["fips"])]);
        let tested = of(&[("my-crypto", &["default", "fips"])]);
        assert!(
            check(&settings(), &shipped, &tested).is_empty(),
            "an unwatched crate may gain features"
        );
        let mut settings = settings();
        settings.watched.push("my-crypto".to_owned());
        let titles: Vec<String> = check(&settings, &shipped, &tested)
            .into_iter()
            .map(|finding| finding.title)
            .collect();
        assert_eq!(titles, ["test edges unify features [default] into 'my-crypto'"]);
    }

    #[test]
    fn features_are_qualified_for_the_unit_test_packages() {
        let context = Context {
            root: ".".into(),
            package: Some("app".to_owned()),
            features: Some("tls,jwt-fips".to_owned()),
            offline: false,
            config: crate::config::Config::default(),
        };
        assert_eq!(
            qualified_flags(&context, "app"),
            ["--no-default-features", "--features", "app/tls,app/jwt-fips"],
            "each feature names the shipped package"
        );
        assert_eq!(
            package_flags(&["app".to_owned(), "app-tls".to_owned()]),
            ["-p", "app", "-p", "app-tls"],
            "every tested package is resolved together"
        );
    }

    #[test]
    fn the_section_is_skipped_without_packages_and_fails_closed_without_a_package() {
        let mut context = Context {
            root: ".".into(),
            package: None,
            features: None,
            offline: true,
            config: crate::config::Config::default(),
        };
        let mut report = Report::default();
        section(&mut report, &context);
        assert!(!report.failed(), "nothing to check is not a finding");
        assert!(
            report.text().contains("not checked: no test_graph.packages"),
            "and says so"
        );
        context.config.test_graph.packages = vec!["app".to_owned()];
        section(&mut report, &context);
        assert!(
            report.has_finding("could not list the unit-test graph"),
            "tests to check but no shipped package to compare with fails closed"
        );
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    /// Settings that classify ring, as a project with rcgen in its tests would.
    fn settings() -> TestGraph {
        TestGraph {
            test_only: [(
                "ring".to_owned(),
                "rcgen generates test certificates and is never a rustls provider".to_owned(),
            )]
            .into(),
            ..TestGraph::default()
        }
    }

    /// A listing from `(name, features)` pairs.
    fn of(entries: &[(&str, &[&str])]) -> Listing {
        entries
            .iter()
            .map(|(name, features)| {
                (
                    (*name).to_owned(),
                    features.iter().map(|feature| (*feature).to_owned()).collect(),
                )
            })
            .collect()
    }
}
