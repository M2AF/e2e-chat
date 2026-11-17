//! Vault Chat client core.
//!
//! Placeholder: identity, OpenMLS groups, the encrypted local store and
//! safety numbers arrive in phase 1.1. No crypto lives here yet.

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
