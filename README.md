<p align="center"><img src="https://raw.githubusercontent.com/Sampati-Plugins/.github/main/assets/sampati-banner.png" alt="Sampati — Compliance, Proven. 55+ verified plugins." width="100%"></p>

# sampati-plugin-google-workspace — Google Workspace

Official MIT-licensed Sampati platform plugin (`google.workspace`) for **Google Workspace** — collects read-only 2SV/MFA, user inventory, group, Drive sharing, and admin audit-log evidence.

## Features

- **Native Rust binary** — built on the Sampati Plugin SDK (`sampati-sdk` v0.1.4-beta), no Node.js runtime required.
- **Read-only by design** — uses only the three read-only Admin SDK scopes below, via a service account with domain-wide delegation.
- **RS256 JWT auth** — signs the OAuth2 JWT bearer assertion locally with the service account RSA private key (PKCS#8 or PKCS#1 PEM, with or without literal `\n` escapes) and exchanges it at Google's token endpoint.
- **Frozen v1 protocol** — emits schema-valid `EvidenceRecord` payloads with SHA-256 `content_hash` and automatic secret redaction.
- **Graceful partial collection** — reports `collection_status: "partial"` with clear `collection_error` when the groups or Reports API endpoints return HTTP 403/404.

## Evidence Types Emitted

| Evidence Type | Source | Normalized Key Fields |
|---|---|---|
| `identity_config` | Directory users, admin flags, 2SV enrollment/enforcement, last login | `mfa_enabled_for_admins`, `account_inventory_current`, `dormant_account_count`, `authentication_policy_enforced` |
| `access_control_config` | Directory groups and Drive sharing audit events | `privileged_access_restricted`, `access_control_policy_enforced` |
| `logging_config` | Admin audit log activity | `central_logging_active`, `security_monitoring_active`, `logs_available_for_monitoring` |
| `security_config` | Overall Workspace security posture | `mfa_enabled_for_admins`, `security_logging_enabled`, `log_monitoring_enabled` |

## Quickstart

Build the plugin binary and place it where `manifest.yaml` expects it:

```bash
cargo build --release
mkdir -p bin
cp target/release/sampati-plugin-google-workspace bin/
```

Run the test suite with:

```bash
cargo test
```

The binary speaks the Sampati Plugin SDK v1 stdio protocol: it reads one
JSON request (`manifest`, `health_check`, or `collect`) from stdin and
writes one JSON response to stdout.

See [docs/SETUP.md](docs/SETUP.md) for Google Cloud service account and Domain-Wide Delegation setup.

## License

MIT — © VayuX Systems LLP

---

<sub>The Google Workspace name is a trademark of its owner. Sampati is not affiliated with or endorsed by Google Workspace.</sub>
