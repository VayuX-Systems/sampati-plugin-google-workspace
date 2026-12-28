# Google Workspace Plugin Setup Guide (Least Privilege)

1. In **Google Cloud Console**, create a service account (no IAM roles required) and generate an RSA JSON key.
2. Note the `client_id` (unique numeric ID), `client_email`, and `private_key`.
3. In **Google Admin Console → Security → Access and data control → API controls → Domain-wide delegation**, add the service account `client_id` with **only** these three read-only OAuth scopes:
   - `https://www.googleapis.com/auth/admin.directory.user.readonly`
   - `https://www.googleapis.com/auth/admin.directory.group.readonly`
   - `https://www.googleapis.com/auth/admin.reports.audit.readonly`
4. Configure `admin_email`, `service_account_email`, and `service_account_private_key` (PEM) in Sampati CE.

## Known Limitations

- No Gmail message bodies, Calendar entries, or Drive file contents are read — metadata and event counts only.
- Reports API audit logs are subject to Google Workspace retention windows and plan availability.
