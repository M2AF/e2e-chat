//! Vault Chat desktop shell.
//!
//! Placeholder: opens the window and registers no commands. The bridge to
//! `vault-core` arrives in phase 3.1.

/// Builds and runs the Tauri application. Blocks until the app exits.
pub fn run() {
    tauri::Builder::default()
        .run(tauri::generate_context!())
        .expect("error while running Vault Chat");
}

#[cfg(test)]
mod tests {
    //! Guards on the shipped security config, so a later change that loosens
    //! it fails `cargo test` instead of slipping through.

    use serde_json::Value;

    const TAURI_CONF: &str = include_str!("../tauri.conf.json");
    const DEFAULT_CAPABILITY: &str = include_str!("../capabilities/default.json");

    fn parse(json: &str) -> Value {
        serde_json::from_str(json).expect("config must be valid JSON")
    }

    /// True if a CSP source refers to anything other than the app itself,
    /// Tauri IPC, inline data or (dev only) the local Vite server.
    fn is_remote_source(src: &str, allow_localhost: bool) -> bool {
        let local = [
            "'self'",
            "'none'",
            "'unsafe-inline'",
            "data:",
            "blob:",
            "ipc:",
            "http://ipc.localhost",
        ];
        if local.contains(&src) {
            return false;
        }
        if allow_localhost
            && (src.starts_with("http://localhost:") || src.starts_with("ws://localhost:"))
        {
            return false;
        }
        true
    }

    fn assert_csp_is_local(csp: &str, allow_localhost: bool) {
        assert!(!csp.trim().is_empty(), "CSP must not be empty");
        for directive in csp.split(';').map(str::trim).filter(|d| !d.is_empty()) {
            let mut parts = directive.split_whitespace();
            let name = parts.next().unwrap_or_default();
            for src in parts {
                assert!(
                    !is_remote_source(src, allow_localhost),
                    "CSP directive `{name}` allows non-local source `{src}`"
                );
            }
        }
    }

    #[test]
    fn csp_is_set_and_has_no_remote_sources() {
        let conf = parse(TAURI_CONF);
        let security = &conf["app"]["security"];
        let csp = security["csp"]
            .as_str()
            .expect("app.security.csp must be a string");
        assert_csp_is_local(csp, false);
        assert!(csp.contains("default-src 'self'"));
        assert!(csp.contains("object-src 'none'"));
        assert!(
            !csp.contains("'unsafe-inline'"),
            "production CSP must not allow inline code"
        );
        assert!(
            !csp.contains("'unsafe-eval'"),
            "production CSP must not allow eval"
        );

        let dev_csp = security["devCsp"]
            .as_str()
            .expect("app.security.devCsp must be a string");
        assert_csp_is_local(dev_csp, true);
        assert!(!dev_csp.contains("'unsafe-eval'"));
    }

    #[test]
    fn default_capability_grants_no_shell_or_fs() {
        let cap = parse(DEFAULT_CAPABILITY);
        let permissions = cap["permissions"]
            .as_array()
            .expect("permissions must be an array");
        for permission in permissions {
            let id = permission
                .as_str()
                .or_else(|| permission["identifier"].as_str())
                .expect("permission must have an identifier");
            assert!(
                !id.starts_with("shell:") && !id.starts_with("fs:"),
                "UI capability must not grant `{id}`"
            );
        }
    }

    #[test]
    fn has_no_remote_frontend() {
        let conf = parse(TAURI_CONF);
        let dist = conf["build"]["frontendDist"]
            .as_str()
            .expect("frontendDist must be a path");
        assert!(
            !dist.contains("://"),
            "frontendDist must be local, got `{dist}`"
        );
    }
}
