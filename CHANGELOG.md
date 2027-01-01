# Changelog

All notable changes to `sampati-plugin-google-workspace` are documented in this file.

## 0.2.0 (2027-01-01)

- Rewritten in Rust on the Sampati Plugin SDK (`sampati-sdk` v0.1.4-beta); the plugin now ships as a native binary (`bin/sampati-plugin-google-workspace`, `runtime: "binary"`) instead of a Node.js script.
- Behaviour is unchanged from 0.1.0: same manifest fields, config and secret names, RS256 service account JWT signing and OAuth2 token exchange, health check, evidence records, error handling, and secret redaction.
- Declared `allowed_hosts: ["admin.googleapis.com", "oauth2.googleapis.com"]` in the manifest.
- Build with `cargo build --release` and copy the binary into `bin/`; run tests with `cargo test`.

## 0.1.0 (2026-12-28)

- Initial release implementing Sampati Plugin SDK v1 stdio protocol (`google.workspace`).
- Zero external runtime dependencies with pure Node.js RS256 JWT assertion signing (`node:crypto`).
- Collects 2SV/MFA enrollment and enforcement, dormant users, group inventory, Drive sharing event counts, and admin audit log metadata.
