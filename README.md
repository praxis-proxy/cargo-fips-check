# cargo-fips-check

Check that a Rust binary does all of its cryptography through the system
OpenSSL FIPS module on Red Hat Enterprise Linux, and gate it in CI the way
Red Hat gates its own payloads.

The report runs structural checks on a standard GitHub runner. Run Red Hat's
scanner on the image and use `host-check` to collect runtime evidence on a
FIPS-enabled RHEL host.

Scope: Rust binaries, built on UBI 9, linking the system `libcrypto.so.3`.

## What it checks

`cargo fips-check report` prints a report with a reason, a location and a fix
for every finding, and exits 1 while any remain.

| Section | Check |
|---|---|
| Dependency graph | No crate from the scanner's `rust_denied_crypto` list (`ring`, `aws-lc-rs`, `sha2`, `hmac`, ...) in the shipped package's normal and build graph, for the feature set that ships. |
| Unit-test graph | Dev-dependencies do not switch a crypto-selecting crate (`rustls`, `jsonwebtoken`, `openssl`) to another backend, and add no denied crate without a recorded reason. Needs `test_graph.packages`. |
| Binary | Links the system `libcrypto.so.3` dynamically, defines no symbol of a bundled backend, imports OpenSSL, and carries a cargo-auditable manifest built from cargo's SBOM precursor that lists no denied crate. |
| Source guards | The code never enables a FIPS provider itself, never uses OpenSSL's legacy digest API, never vendors or statically links OpenSSL. |

The denylist and the symbol rules mirror
[openshift/check-payload](https://github.com/openshift/check-payload) (Rust
support, PR 360), so a clean report predicts a clean scan.

## Commands

| Command | Purpose |
|---|---|
| `cargo fips-check report [--deps-only] [-p PACKAGE] [--features LIST] [--offline] [--out FILE] [BINARY]` | The report. `--deps-only` skips the binary checks: seconds, no build, runs anywhere. A full report must be given the binary and runs on Linux. |
| `cargo fips-check verify-image [--pinned-in CONTAINERFILE] REFERENCE` | Refuses a base image that is not digest-pinned, not from `registry.access.redhat.com`, or not signed by Red Hat's release key. `--pinned-in` also checks that the Containerfile consumes that digest (it expects the layout of `templates/Containerfile.fips`). Needs podman and gnupg. |
| `cargo fips-check signature-store [--install]` | Whether podman knows where Red Hat's signatures live. Debian and Ubuntu, GitHub's runners included, ship no entry; `--install` adds one for the current user. |
| `cargo fips-check host-check [--image IMAGE] [--require-certified] [--out FILE] [--json FILE]` | On a RHEL host: attest the kernel flag, the boot parameter, the crypto policy and the module OpenSSL loads; with `--image`, the build of `fips.so` the image carries, looked up against NIST's list. |

On the deployment host, replace `IMAGE` with the deployed image reference.

```console
cargo fips-check host-check --image IMAGE --require-certified --json attestation.json
```

Podman resolves the reference once. Each probe uses that local image ID.
Compare `facts["image.id"]` in `attestation.json` with the deployed image ID.
With `--require-certified`, the host and image module versions must both
match active CMVP certificates in the bundled list.

Provider `3.0.7-cda111b5812c30d4` is covered by active
[CMVP certificate #5573](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5573).
Provider `3.0.7-395c1a240fbfffd8` is listed on historical
[CMVP certificate #4857](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/4857).
Use the [#5573 security policy](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5573.pdf)
to verify the operating environment, package and approved mode.

## Install

```console
cargo install --locked --git https://github.com/praxis-proxy/cargo-fips-check cargo-fips-check
```

It links the system OpenSSL, so it needs the OpenSSL headers (`libssl-dev`,
`openssl-devel`) and `pkg-config`.

## Quick start

In any Rust workspace, with no configuration:

```console
cargo fips-check report --deps-only
```

That alone belongs in a lint job: it stops a pull request from bringing a
denied crate back into the graph.

## Configuration

Everything is optional. A `fips-check.toml` at the workspace root (or
`--config FILE`) tells the report what it cannot know by itself:

```toml
# The package that ships and the features it ships with (no defaults).
# --package and --features override these.
package = "my-app"
features = "tls,admin-api"

# Where this project's denied crates usually come from. Replaces the built-in
# advice in a finding.
[graph.hints.sha2]
location = "the 'oauth' feature"
fix = "leave 'oauth' out of the FIPS feature set"

# What each guard scans, relative to the workspace root. Default: everything.
[guards]
source = ["crates"]                               # .rs files
manifests = ["Cargo.toml", "crates"]              # .toml files
build_files = ["Containerfile.fips", "Makefile", ".github"]

# The packages the FIPS unit tests build. Without it the section is skipped.
[test_graph]
packages = ["my-app", "my-app-tls"]
watched = ["my-crypto-facade"]                    # on top of rustls, jsonwebtoken, openssl

# Denied crates the tests may link, each with why it cannot reach the code
# under test. aws-lc-rs can never be listed.
[test_graph.test_only]
ring = "rcgen generates test certificates and is never a rustls provider"
```

Unknown keys are an error, so a typo cannot silently disable a check.

## Building the binary

Red Hat's scanner finds pure-Rust cryptography through the crate list
`cargo auditable` embeds in the binary, and fails on a denied crate's name
alone. On a stable toolchain that list comes from `cargo metadata`, which
names crates the build never compiled (weak features, workspace-wide feature
unification). Cargo's SBOM precursor is exact, so build with it:

```console
RUSTC_BOOTSTRAP=1 CARGO_BUILD_SBOM=true cargo auditable -Zsbom \
    --config 'env.RUSTC_BOOTSTRAP.value="-1"' \
    --config 'env.RUSTC_BOOTSTRAP.force=true' \
    build --release -p my-app --no-default-features --features tls,admin-api
```

`RUSTC_BOOTSTRAP=1` lets a stable cargo accept `-Z`; the two overrides give
rustc and every build script `-1`, which forbids unstable features, so the
compiled code is the stable code. The report fails a manifest that was not
built this way.

[`templates/Containerfile.fips`](templates/Containerfile.fips) is a complete
recipe: Red Hat's toolchain on UBI 9, this build, a `report` stage and a
runtime image on `ubi-minimal`.

## GitHub Action

The action runs the whole hosted gate: dependency report, signed and pinned
base images, the full report inside UBI, the runtime image, a smoke run, and
Red Hat's scanner with warnings fatal.

```yaml
jobs:
  fips:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@v7
      - uses: praxis-proxy/cargo-fips-check@main   # pin a commit
        with:
          base-images: |
            registry.access.redhat.com/ubi9/ubi@sha256:...
            registry.access.redhat.com/ubi9/ubi-minimal@sha256:...
          smoke: podman run --rm "$IMAGE" --version
```

It expects a `Containerfile.fips` with `report` and `runtime` stages (the
template's layout); every stage name, the image name and each step can be
changed or turned off through inputs, listed in [`action.yml`](action.yml).
`save-image` writes the scanned image to an archive, so a later job (a RHEL
host in FIPS mode, for instance) can test that exact image.

## Bundled data

Compiled in from `assets/`, so nothing depends on host files:

| File | Purpose |
|---|---|
| `redhat-release-key-2.asc` | Red Hat, Inc. (release key 2), from `https://access.redhat.com/security/data/fd431d51.txt`. `verify-image` recomputes its fingerprint (`567E 347A D004 4ADE 55BA 8A5F 199E 2F91 FD43 1D51`) on every run. |
| `registry.access.redhat.com.yaml` | The `registries.d` entry naming Red Hat's signature store. |
| `fips-provider.cnf` | An `OPENSSL_CONF` that activates the RHEL FIPS provider for one process. Test infrastructure only: an application must never enable FIPS itself. |
| `certified-modules.json` | The builds of Red Hat's FIPS provider module and their standing at NIST. Re-verify when a UBI pin or a RHEL release changes. |

## Status

Extracted from the FIPS tooling of [Praxis](https://github.com/praxis-proxy/praxis).
The scanner revision the action pins is an unmerged check-payload pull
request; it moves forward once Rust support is released.

## License

Apache-2.0
