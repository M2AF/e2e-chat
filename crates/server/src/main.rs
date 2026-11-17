//! Vault Chat relay and delivery service.
//!
//! Placeholder: prints its version and exits. The axum server arrives in
//! phase 2.1. It opens no sockets and touches no files yet.

fn version_line() -> String {
    format!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"))
}

fn main() {
    println!("{}", version_line());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_line_names_package_and_version() {
        assert_eq!(
            version_line(),
            format!("vault-server {}", env!("CARGO_PKG_VERSION"))
        );
    }
}
