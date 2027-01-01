use std::collections::BTreeMap;

use chrono::Utc;
use sampati_sdk::protocol::BoxFut;
use sampati_sdk::{
    redact_string, CollectContext, CollectionStatus, ConfigField, ConfigFieldType, EvidenceBatch,
    EvidenceRecord, HealthCheckResult, PermissionDecl, PlatformPlugin, PluginManifest, PluginType,
    RuntimeKind, V1_SCHEMA_VERSION,
};
use serde_json::{json, Map, Value};

use crate::client::GoogleWorkspaceClient;

pub const PLUGIN_ID: &str = "google.workspace";
pub const PLUGIN_VERSION: &str = "0.2.0";

fn base_config_field() -> ConfigField {
    ConfigField {
        name: String::new(),
        label: String::new(),
        field_type: ConfigFieldType::String,
        description: String::new(),
        required: false,
        secret: false,
        default: None,
        placeholder: None,
        options: Vec::new(),
        min_value: None,
        max_value: None,
    }
}

pub fn get_manifest() -> PluginManifest {
    PluginManifest {
        schema_version: V1_SCHEMA_VERSION.to_string(),
        id: PLUGIN_ID.to_string(),
        name: "Google Workspace".to_string(),
        version: PLUGIN_VERSION.to_string(),
        plugin_type: PluginType::Platform,
        sdk_version: ">=0.1.0,<0.2.0".to_string(),
        entrypoint: "bin/sampati-plugin-google-workspace".to_string(),
        command: vec!["./bin/sampati-plugin-google-workspace".to_string()],
        runtime: Some(RuntimeKind::Binary),
        description: "Official Sampati platform plugin for Google Workspace — collects read-only 2SV/MFA, user inventory, group, Drive sharing, and admin audit-log evidence.".to_string(),
        author: "VayuX Systems LLP".to_string(),
        license: "MIT".to_string(),
        homepage: Some("https://github.com/VayuX-Systems/sampati-plugin-google-workspace".to_string()),
        is_reference_fixture: false,
        permissions: vec![
            PermissionDecl {
                scope: "https://www.googleapis.com/auth/admin.directory.user.readonly".to_string(),
                reason: "Inventory users, admin flags, 2SV enrollment/enforcement, and last login timestamps.".to_string(),
                read_only: true,
            },
            PermissionDecl {
                scope: "https://www.googleapis.com/auth/admin.directory.group.readonly".to_string(),
                reason: "Count directory groups for access control visibility.".to_string(),
                read_only: true,
            },
            PermissionDecl {
                scope: "https://www.googleapis.com/auth/admin.reports.audit.readonly".to_string(),
                reason: "Read admin and Drive external sharing audit event metadata.".to_string(),
                read_only: true,
            },
        ],
        allowed_hosts: vec![
            "admin.googleapis.com".to_string(),
            "oauth2.googleapis.com".to_string(),
        ],
        provides_evidence_types: vec![
            "identity_config".to_string(),
            "access_control_config".to_string(),
            "logging_config".to_string(),
            "security_config".to_string(),
        ],
        requires_evidence_types: Vec::new(),
        provides_common_controls: Vec::new(),
        provides_controls: Vec::new(),
        mapping_file: None,
        common_controls_version: None,
        framework: None,
        framework_version: None,
        config_schema: vec![
            ConfigField {
                name: "customer_id".to_string(),
                label: "Google Workspace Customer ID".to_string(),
                field_type: ConfigFieldType::String,
                description: "Use 'my_customer' for the primary Workspace account or the C0... customer ID.".to_string(),
                required: false,
                default: Some(json!("my_customer")),
                ..base_config_field()
            },
            ConfigField {
                name: "admin_email".to_string(),
                label: "Delegated Admin Email".to_string(),
                field_type: ConfigFieldType::String,
                description: "Workspace admin email impersonated via domain-wide delegation.".to_string(),
                required: true,
                placeholder: Some("admin@example.com".to_string()),
                ..base_config_field()
            },
            ConfigField {
                name: "service_account_email".to_string(),
                label: "Service Account Email".to_string(),
                field_type: ConfigFieldType::String,
                description: "Google Cloud service account client_email with domain-wide delegation enabled.".to_string(),
                required: true,
                placeholder: Some("sampati@project.iam.gserviceaccount.com".to_string()),
                ..base_config_field()
            },
            ConfigField {
                name: "api_base_url".to_string(),
                label: "Admin SDK Base URL".to_string(),
                field_type: ConfigFieldType::Url,
                description: "Google Admin SDK API root URL.".to_string(),
                required: false,
                default: Some(json!("https://admin.googleapis.com")),
                ..base_config_field()
            },
            ConfigField {
                name: "token_url".to_string(),
                label: "OAuth2 Token URL".to_string(),
                field_type: ConfigFieldType::Url,
                description: "Google OAuth2 token exchange URL.".to_string(),
                required: false,
                default: Some(json!("https://oauth2.googleapis.com/token")),
                ..base_config_field()
            },
            ConfigField {
                name: "dormant_days".to_string(),
                label: "Dormant Account Threshold (Days)".to_string(),
                field_type: ConfigFieldType::Integer,
                description: "Flag active users with no login beyond this many days.".to_string(),
                required: false,
                default: Some(json!(90)),
                min_value: Some(7),
                max_value: Some(365),
                ..base_config_field()
            },
            ConfigField {
                name: "service_account_private_key".to_string(),
                label: "Service Account Private Key (PEM)".to_string(),
                field_type: ConfigFieldType::Secret,
                description: "RSA private key PEM for signing RS256 OAuth2 JWT assertions. Never logged or stored.".to_string(),
                required: true,
                secret: true,
                ..base_config_field()
            },
        ],
    }
}

struct BuiltClient {
    client: GoogleWorkspaceClient,
    customer_id: String,
    secret_values: Vec<String>,
}

fn config_string(ctx: &CollectContext, name: &str) -> Option<String> {
    ctx.config
        .get(name)
        .and_then(Value::as_str)
        .map(str::to_string)
}

/// JavaScript `String(value ?? "")` for scalar config values.
fn js_string(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Number(number)) => number.to_string(),
        Some(Value::Bool(flag)) => flag.to_string(),
        _ => String::new(),
    }
}

fn build_client(ctx: &CollectContext) -> Result<BuiltClient, String> {
    let customer_id = {
        let raw = match ctx.config.get("customer_id") {
            None | Some(Value::Null) => "my_customer".to_string(),
            value => js_string(value),
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            "my_customer".to_string()
        } else {
            trimmed.to_string()
        }
    };
    let admin_email = js_string(ctx.config.get("admin_email")).trim().to_string();
    let service_account_email = js_string(ctx.config.get("service_account_email"))
        .trim()
        .to_string();
    let private_key_pem = ctx
        .secrets
        .get("service_account_private_key")
        .map(|value| value.trim().to_string())
        .unwrap_or_default();
    if admin_email.is_empty() || service_account_email.is_empty() || private_key_pem.is_empty() {
        return Err(
            "Missing required admin_email, service_account_email, or service_account_private_key"
                .to_string(),
        );
    }
    let api_base_url = config_string(ctx, "api_base_url");
    let token_url = config_string(ctx, "token_url");
    let client = GoogleWorkspaceClient::new(
        customer_id.clone(),
        admin_email,
        service_account_email,
        private_key_pem.clone(),
        api_base_url.as_deref(),
        token_url.as_deref(),
    )?;
    Ok(BuiltClient {
        client,
        customer_id,
        secret_values: vec![private_key_pem],
    })
}

fn truncate(value: &str, max_len: usize) -> String {
    value.chars().take(max_len).collect()
}

/// Equivalent of the JavaScript SDK `sanitizeErrorMessage`: redact known
/// secrets and secret-shaped strings, then truncate to 1000 characters.
fn sanitize_error_message(message: &str, known_secrets: &[String]) -> String {
    let known: Vec<&str> = known_secrets.iter().map(String::as_str).collect();
    truncate(&redact_string(message, &known), 1000)
}

fn secret_values(ctx: &CollectContext) -> Vec<String> {
    ctx.secrets.values().cloned().collect()
}

/// The Rust SDK redacts every sensitive-named key regardless of value type,
/// while the JavaScript SDK only redacted string values. Derived evidence
/// fields must keep their type and value for evidence parity, so
/// non-string values are restored after sanitising. Nested strings stay
/// redacted exactly as the SDK left them.
fn restore_non_string_values(original: &Value, sanitized: &Value) -> Value {
    match (original, sanitized) {
        (Value::Object(original_map), Value::Object(sanitized_map)) => {
            let mut restored = Map::new();
            for (key, original_value) in original_map {
                let value = match sanitized_map.get(key) {
                    Some(sanitized_value) => {
                        restore_non_string_values(original_value, sanitized_value)
                    }
                    None => original_value.clone(),
                };
                restored.insert(key.clone(), value);
            }
            Value::Object(restored)
        }
        (Value::Array(original_items), Value::Array(sanitized_items)) => Value::Array(
            original_items
                .iter()
                .zip(sanitized_items.iter())
                .map(|(original_item, sanitized_item)| {
                    restore_non_string_values(original_item, sanitized_item)
                })
                .collect(),
        ),
        (Value::String(_), sanitized_value) => sanitized_value.clone(),
        (original_value, _) => original_value.clone(),
    }
}

fn sanitize_payload(ctx: &CollectContext, payload: &Value) -> Value {
    restore_non_string_values(payload, &ctx.sanitize(payload))
}

/// JavaScript truthiness for JSON values.
fn is_truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_f64().is_some_and(|n| n != 0.0),
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Array(_)) | Some(Value::Object(_)) => true,
    }
}

/// JavaScript `Number(value)` for scalar JSON values.
fn js_number(value: Option<&Value>) -> f64 {
    match value {
        Some(Value::Number(number)) => number.as_f64().unwrap_or(f64::NAN),
        Some(Value::Bool(flag)) => {
            if *flag {
                1.0
            } else {
                0.0
            }
        }
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                0.0
            } else {
                trimmed.parse::<f64>().unwrap_or(f64::NAN)
            }
        }
        Some(Value::Null) => 0.0,
        _ => f64::NAN,
    }
}

fn value_to_map(value: Value) -> BTreeMap<String, Value> {
    match value {
        Value::Object(map) => map.into_iter().collect(),
        _ => BTreeMap::new(),
    }
}

/// JavaScript `{ ...raw, ...extra }` object spread.
fn merge_normalized(raw: &Value, extra: Value) -> Value {
    let mut merged = match raw {
        Value::Object(map) => map.clone(),
        _ => Map::new(),
    };
    if let Value::Object(extra_map) = extra {
        for (key, value) in extra_map {
            merged.insert(key, value);
        }
    }
    Value::Object(merged)
}

fn build_record(
    evidence_type: &str,
    resource_id: String,
    resource_name: String,
    collection_status: CollectionStatus,
    collection_error: Option<String>,
    raw: Value,
    normalized: Value,
) -> EvidenceRecord {
    EvidenceRecord {
        schema_version: V1_SCHEMA_VERSION.to_string(),
        evidence_type: truncate(evidence_type, 128),
        resource_id: truncate(&resource_id, 256),
        resource_name: truncate(&resource_name, 256),
        source_plugin_id: truncate(PLUGIN_ID, 128),
        collection_status,
        collected_at: Utc::now(),
        raw: value_to_map(raw),
        normalized: value_to_map(normalized),
        collection_error: collection_error.map(|error| truncate(&error, 1000)),
        content_hash: None,
    }
    .with_computed_hash()
}

/// JavaScript `Date.parse` for the RFC 3339 timestamps the Directory API
/// returns; unparseable values yield `None` (NaN comparisons are false).
fn parse_login_time_ms(value: Option<&Value>) -> Option<i64> {
    let text = value.and_then(Value::as_str)?;
    chrono::DateTime::parse_from_rfc3339(text)
        .ok()
        .map(|parsed| parsed.timestamp_millis())
}

async fn do_health_check(ctx: &CollectContext) -> Result<HealthCheckResult, String> {
    let built = build_client(ctx)?;
    let users = built
        .client
        .list_users()
        .await
        .map_err(|err| err.to_string())?;
    let mut details = BTreeMap::new();
    details.insert("customer_id".to_string(), json!(built.customer_id));
    details.insert("user_count".to_string(), json!(users.len()));
    Ok(HealthCheckResult {
        ok: true,
        message: format!("Connected to Google Workspace ({})", built.customer_id),
        details,
    })
}

async fn do_collect(ctx: &CollectContext) -> Result<EvidenceBatch, String> {
    let built = build_client(ctx)?;
    let client = &built.client;
    let customer_id = built.customer_id.clone();
    let secret_values = built.secret_values.clone();
    let dormant_days_raw = match ctx.config.get("dormant_days") {
        None | Some(Value::Null) => 90.0,
        value => js_number(value),
    };
    // JavaScript `Math.max(7, Math.min(365, NaN))` stays NaN, which makes
    // every dormant comparison false; preserve that instead of clamping.
    let dormant_days = if dormant_days_raw.is_nan() {
        f64::NAN
    } else {
        dormant_days_raw.clamp(7.0, 365.0)
    };
    let dormant_cutoff_ms =
        Utc::now().timestamp_millis() as f64 - dormant_days * 24.0 * 60.0 * 60.0 * 1000.0;
    let mut records: Vec<EvidenceRecord> = Vec::new();
    let mut errors: Vec<String> = Vec::new();

    let users = client.list_users().await.map_err(|err| err.to_string())?;
    let active_users: Vec<&Value> = users
        .iter()
        .filter(|user| !is_truthy(user.get("suspended")))
        .collect();
    let admins: Vec<&Value> = active_users
        .iter()
        .copied()
        .filter(|user| is_truthy(user.get("isAdmin")) || is_truthy(user.get("isDelegatedAdmin")))
        .collect();
    let admins_with_2sv = admins
        .iter()
        .filter(|user| is_truthy(user.get("isEnrolledIn2Sv")))
        .count();
    let users_enforced_2sv = active_users
        .iter()
        .filter(|user| is_truthy(user.get("isEnforcedIn2Sv")))
        .count();
    let dormant_users = active_users
        .iter()
        .filter(|user| {
            is_truthy(user.get("lastLoginTime"))
                && parse_login_time_ms(user.get("lastLoginTime"))
                    .is_some_and(|login_ms| (login_ms as f64) < dormant_cutoff_ms)
        })
        .count();
    let admin_mfa_ok = admins.is_empty() || admins_with_2sv == admins.len();

    let identity_raw = sanitize_payload(
        ctx,
        &json!({
            "customer_id": customer_id,
            "total_users": users.len(),
            "active_users": active_users.len(),
            "suspended_users": users.len() - active_users.len(),
            "admin_count": admins.len(),
            "admins_enrolled_in_2sv": admins_with_2sv,
            "users_enforced_in_2sv": users_enforced_2sv,
            "dormant_account_count": dormant_users,
        }),
    );
    let identity_normalized = merge_normalized(
        &identity_raw,
        json!({
            "mfa_enabled_for_admins": admin_mfa_ok,
            "account_inventory_current": true,
            "dormant_account_count": dormant_users,
            "identity_lifecycle_managed": dormant_users == 0,
            "authentication_policy_enforced": admin_mfa_ok
                && users_enforced_2sv == active_users.len(),
        }),
    );
    records.push(build_record(
        "identity_config",
        format!("gws:customer:{customer_id}:identity"),
        format!("Google Workspace {customer_id} identity & 2SV"),
        CollectionStatus::Complete,
        None,
        identity_raw,
        identity_normalized,
    ));

    let mut access_status = CollectionStatus::Complete;
    let mut access_errors: Vec<String> = Vec::new();
    let groups_response = match client.list_groups().await {
        Ok(response) => response,
        Err(err) => {
            access_errors.push(sanitize_error_message(&err.to_string(), &secret_values));
            crate::client::ApiResponse {
                ok: false,
                status: 500,
                data: None,
            }
        }
    };
    let group_count: Option<usize> = match &groups_response.data {
        Some(data) if groups_response.ok => data
            .get("groups")
            .and_then(Value::as_array)
            .map(|groups| groups.len()),
        _ => None,
    };
    if !groups_response.ok {
        access_status = CollectionStatus::Partial;
        if access_errors.is_empty() {
            access_errors.push(format!("Groups HTTP {}", groups_response.status));
        }
    }

    let drive_response = match client.list_drive_audit_events().await {
        Ok(response) => response,
        Err(err) => {
            access_errors.push(sanitize_error_message(&err.to_string(), &secret_values));
            crate::client::ApiResponse {
                ok: false,
                status: 500,
                data: None,
            }
        }
    };
    let mut external_share_events: Option<usize> = None;
    let drive_items = match &drive_response.data {
        Some(data) if drive_response.ok => data.get("items").and_then(Value::as_array),
        _ => None,
    };
    match drive_items {
        Some(items) => {
            external_share_events = Some(
                items
                    .iter()
                    .filter(|item| {
                        item.get("events")
                            .and_then(Value::as_array)
                            .is_some_and(|events| {
                                events.iter().any(|event| {
                                    let name = match event.get("name") {
                                        Some(Value::String(text)) => text.clone(),
                                        Some(Value::Number(number)) => number.to_string(),
                                        Some(Value::Bool(flag)) => flag.to_string(),
                                        _ => String::new(),
                                    };
                                    name.contains("external") || name.contains("share")
                                })
                            })
                    })
                    .count(),
            );
        }
        None => {
            access_status = CollectionStatus::Partial;
            access_errors.push(format!("Drive audit HTTP {}", drive_response.status));
        }
    }

    let access_error = if access_errors.is_empty() {
        None
    } else {
        Some(access_errors.join("; "))
    };
    if let Some(error) = &access_error {
        errors.push(format!("AccessControl: {error}"));
    }

    let access_raw = sanitize_payload(
        ctx,
        &json!({
            "customer_id": customer_id,
            "group_count": group_count,
            "admin_count": admins.len(),
            "recent_drive_share_events": external_share_events,
        }),
    );
    let access_normalized = merge_normalized(
        &access_raw,
        json!({
            "privileged_access_restricted": admins.len()
                <= std::cmp::max(2, (active_users.len() as f64 * 0.2).ceil() as usize),
            "access_control_policy_enforced": admin_mfa_ok,
        }),
    );
    records.push(build_record(
        "access_control_config",
        format!("gws:customer:{customer_id}:access"),
        format!("Google Workspace {customer_id} access & sharing"),
        access_status.clone(),
        access_error,
        access_raw,
        access_normalized,
    ));

    let mut log_status = CollectionStatus::Complete;
    let mut log_error: Option<String> = None;
    let admin_audit_response = match client.list_admin_audit_events().await {
        Ok(response) => response,
        Err(err) => {
            log_status = CollectionStatus::Partial;
            log_error = Some(sanitize_error_message(&err.to_string(), &secret_values));
            crate::client::ApiResponse {
                ok: false,
                status: 500,
                data: None,
            }
        }
    };
    let admin_audit_count: Option<usize> = match &admin_audit_response.data {
        Some(data) if admin_audit_response.ok => data
            .get("items")
            .and_then(Value::as_array)
            .map(|items| items.len()),
        _ => None,
    };
    if !admin_audit_response.ok {
        log_status = CollectionStatus::Partial;
        let message = log_error
            .clone()
            .unwrap_or_else(|| format!("Admin audit HTTP {}", admin_audit_response.status));
        errors.push(format!("AuditLogs: {message}"));
        log_error = Some(message);
    }

    let log_raw = sanitize_payload(
        ctx,
        &json!({
            "customer_id": customer_id,
            "recent_admin_audit_event_count": admin_audit_count,
            "drive_audit_available": drive_response.ok,
        }),
    );
    let log_normalized = merge_normalized(
        &log_raw,
        json!({
            "central_logging_active": admin_audit_response.ok,
            "security_monitoring_active": admin_audit_response.ok,
            "logs_available_for_monitoring": admin_audit_response.ok,
        }),
    );
    records.push(build_record(
        "logging_config",
        format!("gws:customer:{customer_id}:audit-logs"),
        format!("Google Workspace {customer_id} audit logs"),
        log_status.clone(),
        log_error,
        log_raw,
        log_normalized,
    ));

    let posture_status =
        if access_status == CollectionStatus::Partial || log_status == CollectionStatus::Partial {
            CollectionStatus::Partial
        } else {
            CollectionStatus::Complete
        };
    let posture_raw = sanitize_payload(
        ctx,
        &json!({
            "customer_id": customer_id,
            "admin_mfa_enforced": admin_mfa_ok,
            "audit_logging_active": admin_audit_response.ok,
            "dormant_account_count": dormant_users,
        }),
    );
    records.push(build_record(
        "security_config",
        format!("gws:customer:{customer_id}:posture"),
        format!("Google Workspace {customer_id} security posture"),
        posture_status,
        None,
        posture_raw,
        json!({
            "mfa_enabled_for_admins": admin_mfa_ok,
            "security_logging_enabled": admin_audit_response.ok,
            "log_monitoring_enabled": admin_audit_response.ok,
        }),
    ));

    let overall_status = if records
        .iter()
        .any(|record| record.collection_status == CollectionStatus::Partial)
    {
        CollectionStatus::Partial
    } else {
        CollectionStatus::Complete
    };

    Ok(EvidenceBatch {
        status: overall_status,
        records,
        errors,
    })
}

pub struct GoogleWorkspacePlugin;

impl PlatformPlugin for GoogleWorkspacePlugin {
    fn manifest(&self) -> PluginManifest {
        get_manifest()
    }

    fn health_check<'a>(&'a self, context: &'a CollectContext) -> BoxFut<'a, HealthCheckResult> {
        Box::pin(async move {
            match do_health_check(context).await {
                Ok(result) => Ok(result),
                Err(message) => Ok(HealthCheckResult {
                    ok: false,
                    message: sanitize_error_message(&message, &secret_values(context)),
                    details: BTreeMap::new(),
                }),
            }
        })
    }

    fn collect<'a>(&'a self, context: &'a CollectContext) -> BoxFut<'a, EvidenceBatch> {
        Box::pin(async move {
            do_collect(context)
                .await
                .map_err(|message| sanitize_error_message(&message, &secret_values(context)))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex, OnceLock};

    use sampati_sdk::{find_secret_leaks, parse_protocol_request, ProtocolMethod};

    use super::*;
    use crate::client::test_support::{generate_test_key, spawn_mock_server};

    const ACCESS_TOKEN: &str = "gws-tok-mock";

    fn test_pem() -> &'static str {
        static PEM: OnceLock<String> = OnceLock::new();
        PEM.get_or_init(|| generate_test_key(2048).0)
    }

    fn mock_handler(deny_reports: bool) -> impl Fn(&str) -> (u16, String) {
        move |path: &str| {
            if path == "/token" {
                return (200, json!({ "access_token": ACCESS_TOKEN }).to_string());
            }
            if path.contains("/admin/directory/v1/users") {
                let now = Utc::now().to_rfc3339();
                return (
                    200,
                    json!({
                        "users": [
                            {
                                "isAdmin": true,
                                "isEnrolledIn2Sv": true,
                                "isEnforcedIn2Sv": true,
                                "suspended": false,
                                "lastLoginTime": now,
                            },
                            {
                                "isAdmin": false,
                                "isEnrolledIn2Sv": true,
                                "isEnforcedIn2Sv": true,
                                "suspended": false,
                                "lastLoginTime": now,
                            },
                        ],
                    })
                    .to_string(),
                );
            }
            if path.contains("/admin/directory/v1/groups") {
                return (200, json!({ "groups": [{ "id": "g1" }] }).to_string());
            }
            if path.contains("/applications/drive") {
                return if deny_reports {
                    (403, "Forbidden".to_string())
                } else {
                    (
                        200,
                        json!({ "items": [{ "events": [{ "name": "change_user_access" }] }] })
                            .to_string(),
                    )
                };
            }
            if path.contains("/applications/admin") {
                return if deny_reports {
                    (403, "Forbidden".to_string())
                } else {
                    (200, json!({ "items": [{ "id": "a1" }] }).to_string())
                };
            }
            (404, "Not Found".to_string())
        }
    }

    fn make_context(base_url: &str, extra_config: Value, with_key: bool) -> CollectContext {
        let mut config = BTreeMap::new();
        config.insert("api_base_url".to_string(), json!(base_url));
        config.insert("token_url".to_string(), json!(format!("{base_url}/token")));
        config.insert("admin_email".to_string(), json!("admin@acme.in"));
        config.insert(
            "service_account_email".to_string(),
            json!("sa@acme.iam.gserviceaccount.com"),
        );
        if let Value::Object(extra) = extra_config {
            for (key, value) in extra {
                config.insert(key, value);
            }
        }
        let mut secrets = HashMap::new();
        if with_key {
            secrets.insert(
                "service_account_private_key".to_string(),
                test_pem().to_string(),
            );
        }
        CollectContext {
            instance_id: "i1".to_string(),
            org_id: "o1".to_string(),
            entity_id: "e1".to_string(),
            config,
            secrets,
        }
    }

    fn spawn_mock(deny_reports: bool) -> (String, Arc<Mutex<Vec<String>>>) {
        spawn_mock_server(mock_handler(deny_reports))
    }

    #[test]
    fn manifest_declares_read_only_workspace_scopes_and_no_secret_defaults() {
        let manifest = GoogleWorkspacePlugin.manifest();
        assert_eq!(manifest.id, "google.workspace");
        assert_eq!(manifest.plugin_type, PluginType::Platform);
        assert_eq!(manifest.version, "0.2.0");
        assert_eq!(manifest.runtime, Some(RuntimeKind::Binary));
        assert_eq!(manifest.entrypoint, "bin/sampati-plugin-google-workspace");
        assert_eq!(
            manifest.command,
            vec!["./bin/sampati-plugin-google-workspace"]
        );
        assert_eq!(
            manifest.allowed_hosts,
            vec!["admin.googleapis.com", "oauth2.googleapis.com"]
        );
        assert!(manifest.permissions.iter().all(|p| p.read_only));
        assert!(manifest
            .config_schema
            .iter()
            .filter(|field| field.secret)
            .all(|field| field.default.is_none()));
        let dormant_days = manifest
            .config_schema
            .iter()
            .find(|field| field.name == "dormant_days")
            .expect("dormant_days field");
        assert_eq!(dormant_days.default, Some(json!(90)));
        assert_eq!(dormant_days.min_value, Some(7));
        assert_eq!(dormant_days.max_value, Some(365));
    }

    #[tokio::test]
    async fn health_check_succeeds_and_handles_missing_key() {
        let (base_url, _requests) = spawn_mock(false);
        let ok_result = GoogleWorkspacePlugin
            .health_check(&make_context(&base_url, json!({}), true))
            .await
            .expect("health check");
        assert!(ok_result.ok);
        assert_eq!(
            ok_result.message,
            "Connected to Google Workspace (my_customer)"
        );
        assert_eq!(ok_result.details.get("user_count"), Some(&json!(2)));

        let fail_result = GoogleWorkspacePlugin
            .health_check(&make_context(&base_url, json!({}), false))
            .await
            .expect("health check without key");
        assert!(!fail_result.ok);
        assert_eq!(
            fail_result.message,
            "Missing required admin_email, service_account_email, or service_account_private_key"
        );
    }

    #[tokio::test]
    async fn collect_signs_jwt_gathers_complete_evidence_and_leaks_zero_secrets() {
        let (base_url, requests) = spawn_mock(false);
        let ctx = make_context(&base_url, json!({}), true);
        let batch = GoogleWorkspacePlugin.collect(&ctx).await.expect("collect");
        assert_eq!(batch.status, CollectionStatus::Complete);
        assert_eq!(batch.records.len(), 4);
        assert!(batch.errors.is_empty());

        for record in &batch.records {
            assert_eq!(record.source_plugin_id, "google.workspace");
            let hash = record.content_hash.as_deref().expect("content hash");
            assert_eq!(hash.len(), 64);
            assert!(hash
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
            let record_value = serde_json::to_value(record).expect("record json");
            assert_eq!(
                find_secret_leaks(&record_value, &[test_pem(), ACCESS_TOKEN]),
                Vec::<String>::new()
            );
        }

        let identity = batch
            .records
            .iter()
            .find(|r| r.evidence_type == "identity_config")
            .expect("identity record");
        assert_eq!(identity.resource_id, "gws:customer:my_customer:identity");
        assert_eq!(identity.normalized["mfa_enabled_for_admins"], json!(true));
        assert_eq!(identity.normalized["total_users"], json!(2));
        assert_eq!(identity.normalized["admin_count"], json!(1));
        assert_eq!(
            identity.normalized["authentication_policy_enforced"],
            json!(true)
        );
        assert_eq!(identity.normalized["dormant_account_count"], json!(0));

        let access = batch
            .records
            .iter()
            .find(|r| r.evidence_type == "access_control_config")
            .expect("access record");
        assert_eq!(access.normalized["group_count"], json!(1));
        assert_eq!(access.normalized["recent_drive_share_events"], json!(0));
        assert_eq!(
            access.normalized["privileged_access_restricted"],
            json!(true)
        );

        let logging = batch
            .records
            .iter()
            .find(|r| r.evidence_type == "logging_config")
            .expect("logging record");
        assert_eq!(
            logging.normalized["recent_admin_audit_event_count"],
            json!(1)
        );
        assert_eq!(logging.normalized["central_logging_active"], json!(true));

        let posture = batch
            .records
            .iter()
            .find(|r| r.evidence_type == "security_config")
            .expect("posture record");
        assert_eq!(posture.normalized["mfa_enabled_for_admins"], json!(true));
        assert_eq!(posture.normalized["security_logging_enabled"], json!(true));

        // One signed JWT exchange, then read-only GETs with the bearer token.
        let recorded = requests.lock().expect("requests");
        let token_requests: Vec<&String> = recorded
            .iter()
            .filter(|request| request.starts_with("POST /token"))
            .collect();
        assert_eq!(token_requests.len(), 1);
        assert!(token_requests[0].contains("assertion="));
        for request in recorded.iter().filter(|r| r.starts_with("GET ")) {
            assert!(request
                .to_ascii_lowercase()
                .contains(&format!("authorization: bearer {ACCESS_TOKEN}")));
        }
    }

    #[tokio::test]
    async fn collect_degrades_to_partial_when_reports_api_returns_403() {
        let (base_url, _requests) = spawn_mock(true);
        let ctx = make_context(&base_url, json!({}), true);
        let batch = GoogleWorkspacePlugin.collect(&ctx).await.expect("collect");
        assert_eq!(batch.status, CollectionStatus::Partial);

        let logging = batch
            .records
            .iter()
            .find(|r| r.evidence_type == "logging_config")
            .expect("logging record");
        assert_eq!(logging.collection_status, CollectionStatus::Partial);
        assert_eq!(
            logging.collection_error.as_deref(),
            Some("Admin audit HTTP 403")
        );
        assert_eq!(
            logging.normalized["recent_admin_audit_event_count"],
            Value::Null
        );

        let access = batch
            .records
            .iter()
            .find(|r| r.evidence_type == "access_control_config")
            .expect("access record");
        assert_eq!(access.collection_status, CollectionStatus::Partial);
        assert_eq!(
            access.collection_error.as_deref(),
            Some("Drive audit HTTP 403")
        );

        let posture = batch
            .records
            .iter()
            .find(|r| r.evidence_type == "security_config")
            .expect("posture record");
        assert_eq!(posture.collection_status, CollectionStatus::Partial);
        assert!(batch
            .errors
            .iter()
            .any(|error| error.contains("AccessControl: Drive audit HTTP 403")));
        assert!(batch
            .errors
            .iter()
            .any(|error| error.contains("AuditLogs: Admin audit HTTP 403")));
    }

    #[tokio::test]
    async fn collect_flags_dormant_users_and_admins_without_2sv() {
        let (base_url, _requests) = spawn_mock_server(|path| {
            if path == "/token" {
                return (200, json!({ "access_token": ACCESS_TOKEN }).to_string());
            }
            if path.contains("/admin/directory/v1/users") {
                return (
                    200,
                    json!({
                        "users": [
                            {
                                "isAdmin": true,
                                "isEnrolledIn2Sv": false,
                                "isEnforcedIn2Sv": false,
                                "suspended": false,
                                "lastLoginTime": "2020-01-01T00:00:00.000Z",
                            },
                            {
                                "isAdmin": false,
                                "isEnrolledIn2Sv": true,
                                "isEnforcedIn2Sv": true,
                                "suspended": true,
                                "lastLoginTime": "2020-01-01T00:00:00.000Z",
                            },
                        ],
                    })
                    .to_string(),
                );
            }
            if path.contains("/admin/directory/v1/groups") {
                return (200, json!({ "groups": [] }).to_string());
            }
            if path.contains("/applications/") {
                return (
                    200,
                    json!({ "items": [{ "events": [{ "name": "external_share" }] }] }).to_string(),
                );
            }
            (404, "Not Found".to_string())
        });
        let ctx = make_context(&base_url, json!({ "dormant_days": 90 }), true);
        let batch = GoogleWorkspacePlugin.collect(&ctx).await.expect("collect");
        let identity = batch
            .records
            .iter()
            .find(|r| r.evidence_type == "identity_config")
            .expect("identity record");
        assert_eq!(identity.normalized["mfa_enabled_for_admins"], json!(false));
        assert_eq!(identity.normalized["dormant_account_count"], json!(1));
        assert_eq!(
            identity.normalized["identity_lifecycle_managed"],
            json!(false)
        );
        assert_eq!(identity.normalized["suspended_users"], json!(1));
        let access = batch
            .records
            .iter()
            .find(|r| r.evidence_type == "access_control_config")
            .expect("access record");
        assert_eq!(access.normalized["recent_drive_share_events"], json!(1));
    }

    #[tokio::test]
    async fn stdio_protocol_handler_handles_manifest_and_collect_methods() {
        let manifest_request =
            parse_protocol_request(r#"{"protocol_version":"1.0.0","method":"manifest"}"#)
                .expect("manifest request");
        assert_eq!(manifest_request.method, ProtocolMethod::Manifest);
        assert_eq!(GoogleWorkspacePlugin.manifest().id, "google.workspace");

        let (base_url, _requests) = spawn_mock(false);
        let collect_request = parse_protocol_request(
            &json!({
                "protocol_version": "1.0.0",
                "method": "collect",
                "context": {
                    "instance_id": "i1",
                    "org_id": "o1",
                    "entity_id": "e1",
                    "config": {
                        "api_base_url": base_url,
                        "token_url": format!("{base_url}/token"),
                        "admin_email": "admin@acme.in",
                        "service_account_email": "sa@acme.iam.gserviceaccount.com",
                    },
                    "secrets": { "service_account_private_key": test_pem() },
                },
            })
            .to_string(),
        )
        .expect("collect request");
        assert_eq!(collect_request.method, ProtocolMethod::Collect);
        let ctx = collect_request.context.expect("collect context");
        let batch = GoogleWorkspacePlugin.collect(&ctx).await.expect("collect");
        assert_eq!(batch.status, CollectionStatus::Complete);
    }
}
