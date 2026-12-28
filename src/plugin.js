import { fileURLToPath } from "node:url";
import { createGoogleWorkspaceClient } from "./client.js";
import { buildEvidenceRecord, sanitizeErrorMessage, servePlatformPlugin } from "./sdk.js";

export const PLUGIN_ID = "google.workspace";

export function getManifest() {
  return {
    schema_version: "1.0.0",
    id: PLUGIN_ID,
    name: "Google Workspace",
    version: "0.1.0",
    plugin_type: "platform",
    sdk_version: ">=0.1.0,<0.2.0",
    runtime: "node",
    entrypoint: "src/plugin.js",
    command: ["node", "src/plugin.js"],
    description:
      "Official Sampati platform plugin for Google Workspace — collects read-only 2SV/MFA, user inventory, group, Drive sharing, and admin audit-log evidence.",
    author: "VayuX Systems LLP",
    license: "MIT",
    homepage: "https://github.com/VayuX-Systems/sampati-plugin-google-workspace",
    permissions: [
      { scope: "https://www.googleapis.com/auth/admin.directory.user.readonly", reason: "Inventory users, admin flags, 2SV enrollment/enforcement, and last login timestamps.", read_only: true },
      { scope: "https://www.googleapis.com/auth/admin.directory.group.readonly", reason: "Count directory groups for access control visibility.", read_only: true },
      { scope: "https://www.googleapis.com/auth/admin.reports.audit.readonly", reason: "Read admin and Drive external sharing audit event metadata.", read_only: true },
    ],
    provides_evidence_types: [
      "identity_config",
      "access_control_config",
      "logging_config",
      "security_config",
    ],
    config_schema: [
      { name: "customer_id", label: "Google Workspace Customer ID", type: "string", description: "Use 'my_customer' for the primary Workspace account or the C0... customer ID.", required: false, default: "my_customer" },
      { name: "admin_email", label: "Delegated Admin Email", type: "string", description: "Workspace admin email impersonated via domain-wide delegation.", required: true, placeholder: "admin@example.com" },
      { name: "service_account_email", label: "Service Account Email", type: "string", description: "Google Cloud service account client_email with domain-wide delegation enabled.", required: true, placeholder: "sampati@project.iam.gserviceaccount.com" },
      { name: "api_base_url", label: "Admin SDK Base URL", type: "url", description: "Google Admin SDK API root URL.", required: false, default: "https://admin.googleapis.com" },
      { name: "token_url", label: "OAuth2 Token URL", type: "url", description: "Google OAuth2 token exchange URL.", required: false, default: "https://oauth2.googleapis.com/token" },
      { name: "dormant_days", label: "Dormant Account Threshold (Days)", type: "integer", description: "Flag active users with no login beyond this many days.", required: false, default: 90, min_value: 7, max_value: 365 },
      { name: "service_account_private_key", label: "Service Account Private Key (PEM)", type: "secret", description: "RSA private key PEM for signing RS256 OAuth2 JWT assertions. Never logged or stored.", required: true, secret: true },
    ],
  };
}

export function createGoogleWorkspacePlugin(fetchImpl = globalThis.fetch) {
  function buildClient(ctx) {
    const customerId = String(ctx.config?.customer_id ?? "my_customer").trim() || "my_customer";
    const adminEmail = String(ctx.config?.admin_email ?? "").trim();
    const serviceAccountEmail = String(ctx.config?.service_account_email ?? "").trim();
    const privateKeyPem = String(ctx.secrets?.service_account_private_key ?? "").trim();
    if (!adminEmail || !serviceAccountEmail || !privateKeyPem) {
      throw new Error("Missing required admin_email, service_account_email, or service_account_private_key");
    }
    const client = createGoogleWorkspaceClient({
      customerId,
      adminEmail,
      serviceAccountEmail,
      privateKeyPem,
      apiBaseUrl: ctx.config?.api_base_url,
      tokenUrl: ctx.config?.token_url,
      fetchImpl,
    });
    return { client, customerId, secretValues: [privateKeyPem] };
  }

  return {
    manifest: getManifest,

    async healthCheck(ctx) {
      try {
        const { client, customerId } = buildClient(ctx);
        const users = await client.listUsers();
        return {
          ok: true,
          message: `Connected to Google Workspace (${customerId})`,
          details: { customer_id: customerId, user_count: users.length },
        };
      } catch (err) {
        return { ok: false, message: sanitizeErrorMessage(err, Object.values(ctx.secrets ?? {})) };
      }
    },

    async collect(ctx) {
      const { client, customerId, secretValues } = buildClient(ctx);
      const dormantDays = Math.max(7, Math.min(365, Number(ctx.config?.dormant_days ?? 90)));
      const dormantCutoffMs = Date.now() - dormantDays * 24 * 60 * 60 * 1000;
      const records = [];
      const errors = [];

      const users = await client.listUsers();
      const activeUsers = users.filter((u) => !u.suspended);
      const admins = activeUsers.filter((u) => u.isAdmin || u.isDelegatedAdmin);
      const adminsWith2sv = admins.filter((u) => u.isEnrolledIn2Sv);
      const usersEnforced2sv = activeUsers.filter((u) => u.isEnforcedIn2Sv);
      const dormantUsers = activeUsers.filter((u) =>
        u.lastLoginTime ? Date.parse(u.lastLoginTime) < dormantCutoffMs : false,
      );
      const adminMfaOk = admins.length === 0 || adminsWith2sv.length === admins.length;

      const idRaw = ctx.sanitize({
        customer_id: customerId,
        total_users: users.length,
        active_users: activeUsers.length,
        suspended_users: users.length - activeUsers.length,
        admin_count: admins.length,
        admins_enrolled_in_2sv: adminsWith2sv.length,
        users_enforced_in_2sv: usersEnforced2sv.length,
        dormant_account_count: dormantUsers.length,
      });

      records.push(
        buildEvidenceRecord({
          evidence_type: "identity_config",
          resource_id: `gws:customer:${customerId}:identity`,
          resource_name: `Google Workspace ${customerId} identity & 2SV`,
          source_plugin_id: PLUGIN_ID,
          collection_status: "complete",
          raw: idRaw,
          normalized: {
            ...idRaw,
            mfa_enabled_for_admins: adminMfaOk,
            account_inventory_current: true,
            dormant_account_count: dormantUsers.length,
            identity_lifecycle_managed: dormantUsers.length === 0,
            authentication_policy_enforced: adminMfaOk && usersEnforced2sv.length === activeUsers.length,
          },
        }),
      );

      let acStatus = "complete";
      const acErrs = [];
      const groupsRes = await client.listGroups().catch((e) => {
        acErrs.push(sanitizeErrorMessage(e, secretValues));
        return { ok: false, status: 500, data: null };
      });
      const groupCount = groupsRes.ok && Array.isArray(groupsRes.data?.groups) ? groupsRes.data.groups.length : null;
      if (!groupsRes.ok) {
        acStatus = "partial";
        if (acErrs.length === 0) acErrs.push(`Groups HTTP ${groupsRes.status}`);
      }

      const driveRes = await client.listDriveAuditEvents().catch((e) => {
        acErrs.push(sanitizeErrorMessage(e, secretValues));
        return { ok: false, status: 500, data: null };
      });
      let externalShareEvents = null;
      if (driveRes.ok && Array.isArray(driveRes.data?.items)) {
        externalShareEvents = driveRes.data.items.filter((item) =>
          (item.events ?? []).some((ev) => String(ev.name ?? "").includes("external") || String(ev.name ?? "").includes("share")),
        ).length;
      } else {
        acStatus = "partial";
        acErrs.push(`Drive audit HTTP ${driveRes.status}`);
      }

      const acError = acErrs.length > 0 ? acErrs.join("; ") : null;
      if (acError) errors.push(`AccessControl: ${acError}`);

      const acRaw = ctx.sanitize({
        customer_id: customerId,
        group_count: groupCount,
        admin_count: admins.length,
        recent_drive_share_events: externalShareEvents,
      });
      records.push(
        buildEvidenceRecord({
          evidence_type: "access_control_config",
          resource_id: `gws:customer:${customerId}:access`,
          resource_name: `Google Workspace ${customerId} access & sharing`,
          source_plugin_id: PLUGIN_ID,
          collection_status: acStatus,
          collection_error: acError,
          raw: acRaw,
          normalized: {
            ...acRaw,
            privileged_access_restricted: admins.length <= Math.max(2, Math.ceil(activeUsers.length * 0.2)),
            access_control_policy_enforced: adminMfaOk,
          },
        }),
      );

      let logStatus = "complete";
      let logError = null;
      const adminAuditRes = await client.listAdminAuditEvents().catch((e) => {
        logStatus = "partial";
        logError = sanitizeErrorMessage(e, secretValues);
        return { ok: false, status: 500, data: null };
      });
      const adminAuditCount = adminAuditRes.ok && Array.isArray(adminAuditRes.data?.items)
        ? adminAuditRes.data.items.length
        : null;
      if (!adminAuditRes.ok) {
        logStatus = "partial";
        logError = logError ?? `Admin audit HTTP ${adminAuditRes.status}`;
        errors.push(`AuditLogs: ${logError}`);
      }

      const logRaw = ctx.sanitize({
        customer_id: customerId,
        recent_admin_audit_event_count: adminAuditCount,
        drive_audit_available: driveRes.ok,
      });
      records.push(
        buildEvidenceRecord({
          evidence_type: "logging_config",
          resource_id: `gws:customer:${customerId}:audit-logs`,
          resource_name: `Google Workspace ${customerId} audit logs`,
          source_plugin_id: PLUGIN_ID,
          collection_status: logStatus,
          collection_error: logError,
          raw: logRaw,
          normalized: {
            ...logRaw,
            central_logging_active: adminAuditRes.ok,
            security_monitoring_active: adminAuditRes.ok,
            logs_available_for_monitoring: adminAuditRes.ok,
          },
        }),
      );

      records.push(
        buildEvidenceRecord({
          evidence_type: "security_config",
          resource_id: `gws:customer:${customerId}:posture`,
          resource_name: `Google Workspace ${customerId} security posture`,
          source_plugin_id: PLUGIN_ID,
          collection_status: [acStatus, logStatus].includes("partial") ? "partial" : "complete",
          raw: ctx.sanitize({
            customer_id: customerId,
            admin_mfa_enforced: adminMfaOk,
            audit_logging_active: adminAuditRes.ok,
            dormant_account_count: dormantUsers.length,
          }),
          normalized: {
            mfa_enabled_for_admins: adminMfaOk,
            security_logging_enabled: adminAuditRes.ok,
            log_monitoring_enabled: adminAuditRes.ok,
          },
        }),
      );

      return {
        status: records.some((r) => r.collection_status === "partial") ? "partial" : "complete",
        records,
        errors,
      };
    },
  };
}

export const plugin = createGoogleWorkspacePlugin();

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  await servePlatformPlugin(plugin);
}
