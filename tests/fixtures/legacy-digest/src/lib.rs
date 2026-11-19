//! A crate that would hash through OpenSSL's legacy digest API; the source
//! guard must name this file. Never compiled: the fixture has no dependency.

/// A digest that bypasses the provider.
pub fn digest(data: &[u8]) -> [u8; 32] {
    openssl::sha::sha256(data)
}
