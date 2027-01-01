# Google Workspace Plugin Setup Guide (Least Privilege)

This plugin collects **read-only** security configuration metadata from a single Google Workspace account. It never reads Gmail messages, Calendar entries, or Drive file contents — metadata and event counts only.

## 0. Build the Plugin Binary

```bash
cargo build --release
mkdir -p bin
cp target/release/sampati-plugin-google-workspace bin/
```

The plugin only talks to `admin.googleapis.com` and `oauth2.googleapis.com` (declared in `allowed_hosts` in `manifest.yaml`).

## 1. Create a Service Account

1. In **Google Cloud Console**, create a service account (no IAM roles required) and generate an RSA JSON key.
2. Note the `client_id` (unique numeric ID), `client_email`, and `private_key`.

## 2. Grant Domain-Wide Delegation (Read-Only Scopes Only)

In **Google Admin Console → Security → Access and data control → API controls → Domain-wide delegation**, add the service account `client_id` with **only** these three read-only OAuth scopes:

- `https://www.googleapis.com/auth/admin.directory.user.readonly`
- `https://www.googleapis.com/auth/admin.directory.group.readonly`
- `https://www.googleapis.com/auth/admin.reports.audit.readonly`

## 3. Configure in Sampati CE

| Field | Required | Description |
|---|---|---|
| `customer_id` | No | Defaults to `my_customer`, or use the `C0...` customer ID. |
| `admin_email` | Yes | Workspace admin email impersonated via domain-wide delegation. |
| `service_account_email` | Yes | Service account `client_email` with domain-wide delegation enabled. |
| `api_base_url` | No | Defaults to `https://admin.googleapis.com`. |
| `token_url` | No | Defaults to `https://oauth2.googleapis.com/token`. |
| `dormant_days` | No | Defaults to `90` (range `7–365`). |
| `service_account_private_key` | Yes (secret) | RSA private key PEM for signing RS256 OAuth2 JWT assertions. Stored encrypted and never logged. The PEM may contain literal `\n` escapes, as in Google's service account JSON key. |

## Known Limitations

- No Gmail message bodies, Calendar entries, or Drive file contents are read — metadata and event counts only.
- Reports API audit logs are subject to Google Workspace retention windows and plan availability; when the Reports API returns HTTP 403/404 the plugin records `collection_status: "partial"` honestly rather than assuming pass/fail.
