# Security Policy

## Reporting a Vulnerability

If you discover a security issue in `sampati-plugin-google-workspace`, please report it privately to **contact@vayuxsystems.com** rather than opening a public GitHub issue.

## Security Guarantees

- Read-only Google Admin SDK scopes only — never mutates users, groups, or settings.
- Ships as a native Rust binary built on the Sampati Plugin SDK; no install-time lifecycle scripts.
- Secrets (`service_account_private_key`) are read exclusively from the per-invocation `context.secrets` map over stdin, used only to sign the RS256 OAuth2 JWT assertion locally, and redacted from all evidence records and error messages.
- No Gmail messages, Calendar entries, or Drive file contents are collected — only configuration metadata and audit event counts.
