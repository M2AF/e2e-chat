//! Vault Chat wire types shared by the client and server.
//!
//! Placeholder: the wire format is defined in `docs/PROTOCOL.md` (phase 0.2)
//! and implemented in phase 1.1.

/// Version of this crate, as set in `Cargo.toml`.
pub fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crate_version_matches_manifest() {
        assert_eq!(crate_version(), env!("CARGO_PKG_VERSION"));
        assert!(!crate_version().is_empty());
    }
}
