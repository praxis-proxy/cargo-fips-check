// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

#![forbid(unsafe_code)]

//! `cargo fips-check`: check that a Rust binary does all of its cryptography
//! through the system OpenSSL FIPS module on Red Hat Enterprise Linux.
//!
//! - `report`: assess a build against the rules Red Hat's release scanner (openshift/check-payload) applies to Rust
//!   binaries, with a reason and a pointer for every finding.
//! - `verify-image`: prove that a Red Hat base image is signed by Red Hat before it becomes the base of a FIPS build.
//! - `signature-store`: point podman at Red Hat's signature store on hosts whose podman packaging never did, without
//!   which `verify-image` cannot see the signatures.
//! - `host-check`: attest that this host is in FIPS mode as the module's Security Policy requires, and that a FIPS
//!   image carries a validated build of the module.
//!
//! Everything the tasks need (Red Hat's release key, the signature store
//! location, an OpenSSL configuration that activates the FIPS provider, the
//! list of validated module builds) is compiled in from `assets/`, so nothing
//! depends on host files. What is specific to a project (the package, its
//! features, where its sources are) comes from flags or an optional
//! `fips-check.toml`; see [`config`].

#![allow(
    clippy::arithmetic_side_effects,
    clippy::exit,
    clippy::indexing_slicing,
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::unused_result_ok,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "command-line tooling: it prints, exits with a status, makes best-effort writes, and its tests index \
              fixtures"
)]

mod assets;
mod binary;
mod certified;
mod config;
mod environment;
mod graph;
mod guards;
mod host_check;
mod openpgp;
mod report;
mod signature_store;
mod test_graph;
mod verify_image;

use clap::{Parser, Subcommand};

// -----------------------------------------------------------------------------
// CLI Arguments
// -----------------------------------------------------------------------------

/// The name cargo passes as the first argument to a `cargo-<name>` plugin.
const SUBCOMMAND: &str = "fips-check";

/// CLI arguments for `cargo fips-check`.
#[derive(Parser)]
#[command(name = "cargo-fips-check", bin_name = "cargo fips-check", version, about)]
struct Cli {
    /// The task to run.
    #[command(subcommand)]
    command: Command,
}

/// FIPS tasks.
#[derive(Subcommand)]
enum Command {
    /// Compliance report for a build: dependency graph, binary, source
    /// guards.
    Report(report::Args),

    /// Verify that a digest-pinned registry.access.redhat.com image is
    /// signed by Red Hat.
    VerifyImage(verify_image::Args),

    /// Whether podman knows where Red Hat's image signatures live;
    /// --install adds the entry on hosts whose podman packaging ships none.
    SignatureStore(signature_store::Args),

    /// Attest that this host is in FIPS mode as the module's Security
    /// Policy requires, and that a FIPS image carries a validated module.
    HostCheck(host_check::Args),
}

// -----------------------------------------------------------------------------
// Main
// -----------------------------------------------------------------------------

/// Parse the arguments, whether run as `cargo fips-check ...` (cargo passes
/// the subcommand name first) or as `cargo-fips-check ...`, and dispatch.
fn main() {
    let cli = Cli::parse_from(plugin_args(std::env::args()));
    match cli.command {
        Command::Report(args) => report::run(&args),
        Command::VerifyImage(args) => verify_image::run(&args),
        Command::SignatureStore(args) => signature_store::run(&args),
        Command::HostCheck(args) => host_check::run(&args),
    }
}

/// The arguments without the plugin name cargo inserts after the program.
fn plugin_args(args: impl Iterator<Item = String>) -> Vec<String> {
    args.enumerate()
        .filter(|(index, arg)| !(*index == 1 && arg == SUBCOMMAND))
        .map(|(_, arg)| arg)
        .collect()
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use clap::CommandFactory as _;

    use super::*;

    /// Owned arguments from literals.
    fn args(list: &[&str]) -> impl Iterator<Item = String> {
        list.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>().into_iter()
    }

    #[test]
    fn the_cli_definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn the_plugin_name_cargo_inserts_is_dropped() {
        assert_eq!(
            plugin_args(args(&["cargo-fips-check", "fips-check", "report"])),
            ["cargo-fips-check", "report"],
            "run through cargo"
        );
        assert_eq!(
            plugin_args(args(&["cargo-fips-check", "report", "fips-check"])),
            ["cargo-fips-check", "report", "fips-check"],
            "run directly: only the first argument can be the plugin name"
        );
    }
}
