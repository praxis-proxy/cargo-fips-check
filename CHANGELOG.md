# Changelog

## [Unreleased]

### Fixed

- Recognize the RHEL 9 OpenSSL FIPS provider build `3.0.7-cda111b5812c30d4`
  under active CMVP certificate #5573 and report the earlier build under
  historical certificate #4857.
- Point build reports to the runtime module check on the deployment host.
- Run all `host-check` image probes against the recorded local image ID,
  even if a tag changes during the check.
