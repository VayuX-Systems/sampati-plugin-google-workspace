use std::collections::HashSet;
use std::fmt;
use std::sync::Mutex;
use std::time::Duration;

use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::{Pkcs1v15Sign, RsaPrivateKey};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const DEFAULT_API_BASE_URL: &str = "https://admin.googleapis.com";
pub const DEFAULT_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";

const USER_AGENT: &str = "sampati-plugin-google-workspace/0.2.0";
const REQUEST_TIMEOUT: Duration = Duration::from_millis(8000);
const MAX_ATTEMPTS: u32 = 3;
const RETRY_BASE_DELAY_MS: u64 = 150;
const RETRY_MAX_DELAY_MS: u64 = 2000;
const MAX_USER_PAGES: usize = 5;

const SCOPES: &str = "https://www.googleapis.com/auth/admin.directory.user.readonly \
                      https://www.googleapis.com/auth/admin.directory.group.readonly \
                      https://www.googleapis.com/auth/admin.reports.audit.readonly";

#[derive(Debug, Clone)]
pub struct ApiError {
    message: String,
    retryable: bool,
}

impl ApiError {
    fn new(message: String, retryable: bool) -> Self {
        Self { message, retryable }
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ApiError {}

pub type ApiResult<T> = Result<T, ApiError>;

#[derive(Debug, Clone)]
pub struct ApiResponse {
    pub ok: bool,
    pub status: u16,
    pub data: Option<Value>,
}

/// Mirrors the JavaScript SDK `normalizeBaseUrl`: fall back when the raw
/// value is missing or empty, trim whitespace and trailing slashes, and
/// only accept http/https URLs.
pub fn normalize_base_url(raw_url: Option<&str>, fallback: &str) -> Result<String, String> {
    let source = match raw_url {
        Some(value) if !value.is_empty() => value,
        _ => fallback,
    };
    let candidate = source.trim().trim_end_matches('/');
    let Some((scheme, rest)) = candidate.split_once("://") else {
        return Err(format!("Invalid URL: {candidate}"));
    };
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return Err(format!("Unsupported URL protocol '{scheme}:'"));
    }
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if host.is_empty() {
        return Err(format!("Invalid URL: {candidate}"));
    }
    Ok(candidate.to_string())
}

/// Percent-encodes a value the way JavaScript `encodeURIComponent` does:
/// everything except `A-Z a-z 0-9 - _ . ! ~ * ' ( )` is escaped.
pub fn encode_uri_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'_'
            | b'.'
            | b'!'
            | b'~'
            | b'*'
            | b'\''
            | b'('
            | b')' => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Base64url encoding without padding, as used by JWT (RFC 7515).
pub fn base64_url_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[(triple >> 18) as usize & 63] as char);
        out.push(ALPHABET[(triple >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[(triple >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[triple as usize & 63] as char);
        }
    }
    out
}

fn parse_private_key(private_key_pem: &str) -> Result<RsaPrivateKey, String> {
    // Google service account JSON keys carry the PEM with literal `\n`
    // escapes; the JavaScript client unescaped them before signing.
    let normalized = private_key_pem.replace("\\n", "\n");
    let parsed = if normalized.contains("BEGIN RSA PRIVATE KEY") {
        RsaPrivateKey::from_pkcs1_pem(&normalized)
            .map_err(|err| err.to_string())
            .or_else(|_| RsaPrivateKey::from_pkcs8_pem(&normalized).map_err(|err| err.to_string()))
    } else {
        RsaPrivateKey::from_pkcs8_pem(&normalized)
            .map_err(|err| err.to_string())
            .or_else(|_| RsaPrivateKey::from_pkcs1_pem(&normalized).map_err(|err| err.to_string()))
    };
    parsed.map_err(|err| format!("Failed to parse service account private key PEM: {err}"))
}

/// Builds the RS256-signed JWT assertion for Google's OAuth2 JWT bearer
/// grant with domain-wide delegation, mirroring the JavaScript client:
/// `iss` is the service account, `sub` the delegated admin, and the
/// assertion is valid for one hour.
pub fn build_signed_jwt(
    service_account_email: &str,
    private_key_pem: &str,
    admin_email: &str,
    token_url: &str,
    now_sec: i64,
) -> Result<String, String> {
    let header = base64_url_encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    let claim_json = format!(
        "{{\"iss\":{},\"sub\":{},\"scope\":{},\"aud\":{},\"iat\":{},\"exp\":{}}}",
        serde_json::to_string(service_account_email).unwrap_or_default(),
        serde_json::to_string(admin_email).unwrap_or_default(),
        serde_json::to_string(SCOPES).unwrap_or_default(),
        serde_json::to_string(token_url).unwrap_or_default(),
        now_sec,
        now_sec + 3600,
    );
    let claim = base64_url_encode(claim_json.as_bytes());
    let signing_input = format!("{header}.{claim}");
    let private_key = parse_private_key(private_key_pem)?;
    let hashed = Sha256::digest(signing_input.as_bytes());
    let signature = private_key
        .sign(Pkcs1v15Sign::new::<Sha256>(), &hashed)
        .map_err(|err| format!("Failed to sign OAuth2 JWT assertion: {err}"))?;
    Ok(format!("{signing_input}.{}", base64_url_encode(&signature)))
}

fn http_error(status: u16, label: &str, body_text: &str) -> ApiError {
    let snippet: String = body_text.chars().take(200).collect();
    let message = if snippet.is_empty() {
        format!("{label} failed with HTTP {status}")
    } else {
        format!("{label} failed with HTTP {status}: {snippet}")
    };
    ApiError::new(message, status == 429 || status >= 500)
}

pub struct GoogleWorkspaceClient {
    customer_id: String,
    admin_email: String,
    service_account_email: String,
    private_key_pem: String,
    base_url: String,
    token_url: String,
    http: reqwest::Client,
    cached_token: Mutex<Option<String>>,
}

impl GoogleWorkspaceClient {
    pub fn new(
        customer_id: String,
        admin_email: String,
        service_account_email: String,
        private_key_pem: String,
        api_base_url: Option<&str>,
        token_url: Option<&str>,
    ) -> Result<Self, String> {
        let base_url = normalize_base_url(api_base_url, DEFAULT_API_BASE_URL)?;
        let token_url = normalize_base_url(token_url, DEFAULT_TOKEN_URL)?;
        let http = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            // The JavaScript client used `redirect: "error"`: never follow
            // redirects with the Authorization header attached.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| err.to_string())?;
        Ok(Self {
            customer_id,
            admin_email,
            service_account_email,
            private_key_pem,
            base_url,
            token_url,
            http,
            cached_token: Mutex::new(None),
        })
    }

    async fn get_access_token(&self) -> ApiResult<String> {
        if let Ok(guard) = self.cached_token.lock() {
            if let Some(token) = guard.as_ref() {
                return Ok(token.clone());
            }
        }
        let now_sec = chrono::Utc::now().timestamp();
        let assertion = build_signed_jwt(
            &self.service_account_email,
            &self.private_key_pem,
            &self.admin_email,
            &self.token_url,
            now_sec,
        )
        .map_err(|err| ApiError::new(err, false))?;
        let response = self
            .http
            .post(&self.token_url)
            .header(reqwest::header::USER_AGENT, USER_AGENT)
            .form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                ("assertion", assertion.as_str()),
            ])
            .send()
            .await
            .map_err(|err| ApiError::new(err.to_string(), err.is_timeout()))?;
        let status = response.status().as_u16();
        if !response.status().is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(http_error(status, "Google OAuth2 JWT exchange", &body));
        }
        let data = response
            .json::<Value>()
            .await
            .map_err(|err| ApiError::new(err.to_string(), false))?;
        let token = data
            .get("access_token")
            .and_then(Value::as_str)
            .filter(|token| !token.is_empty())
            .ok_or_else(|| {
                ApiError::new(
                    "Google OAuth2 response missing access_token".to_string(),
                    false,
                )
            })?
            .to_string();
        if let Ok(mut guard) = self.cached_token.lock() {
            *guard = Some(token.clone());
        }
        Ok(token)
    }

    async fn request_json_once(
        &self,
        path: &str,
        token: &str,
        allow_statuses: &[u16],
    ) -> ApiResult<ApiResponse> {
        let url = format!(
            "{}{}{}",
            self.base_url,
            if path.starts_with('/') { "" } else { "/" },
            path
        );
        let response = self
            .http
            .get(&url)
            .header(reqwest::header::ACCEPT, "application/json")
            .header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"))
            .header(reqwest::header::USER_AGENT, USER_AGENT)
            .send()
            .await
            .map_err(|err| {
                // The JavaScript retry policy only retried aborts (timeouts)
                // and HTTP 429/5xx responses, not other network errors.
                let retryable = err.is_timeout();
                ApiError::new(err.to_string(), retryable)
            })?;
        let status = response.status().as_u16();
        if allow_statuses.contains(&status) {
            return Ok(ApiResponse {
                ok: false,
                status,
                data: None,
            });
        }
        if !response.status().is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(http_error(
                status,
                &format!("Google Admin API {url}"),
                &body,
            ));
        }
        let data = response
            .json::<Value>()
            .await
            .map_err(|err| ApiError::new(err.to_string(), false))?;
        Ok(ApiResponse {
            ok: true,
            status,
            data: Some(data),
        })
    }

    async fn request_json(&self, path: &str, allow_statuses: &[u16]) -> ApiResult<ApiResponse> {
        let token = self.get_access_token().await?;
        let mut attempt: u32 = 1;
        loop {
            match self.request_json_once(path, &token, allow_statuses).await {
                Ok(response) => return Ok(response),
                Err(err) => {
                    if attempt >= MAX_ATTEMPTS || !err.retryable {
                        return Err(err);
                    }
                    let delay_ms =
                        (RETRY_BASE_DELAY_MS * 2u64.pow(attempt - 1)).min(RETRY_MAX_DELAY_MS);
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    attempt += 1;
                }
            }
        }
    }

    /// Lists directory users with the same cursor pagination, loop
    /// detection, and page cap as the JavaScript SDK `paginateCursor`.
    pub async fn list_users(&self) -> ApiResult<Vec<Value>> {
        let mut items: Vec<Value> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut cursor: Option<String> = None;

        for _ in 0..MAX_USER_PAGES {
            let token_param = match &cursor {
                Some(cursor) => format!("&pageToken={}", encode_uri_component(cursor)),
                None => String::new(),
            };
            let response = self
                .request_json(
                    &format!(
                        "/admin/directory/v1/users?customer={}&projection=basic&maxResults=200{}",
                        encode_uri_component(&self.customer_id),
                        token_param
                    ),
                    &[],
                )
                .await?;
            let data = response.data.unwrap_or(Value::Null);
            if let Some(users) = data.get("users").and_then(Value::as_array) {
                items.extend(users.iter().cloned());
            }
            let next_cursor = match data.get("nextPageToken") {
                Some(Value::String(text)) if !text.is_empty() => Some(text.clone()),
                Some(Value::Number(number)) => Some(number.to_string()),
                Some(Value::Bool(flag)) => Some(flag.to_string()),
                _ => None,
            };
            let Some(next_cursor) = next_cursor else {
                return Ok(items);
            };
            if !seen.insert(next_cursor.clone()) {
                return Err(ApiError::new(
                    format!("Pagination loop detected on cursor '{next_cursor}'"),
                    false,
                ));
            }
            cursor = Some(next_cursor);
        }

        Err(ApiError::new(
            format!("Pagination exceeded maxPages={MAX_USER_PAGES}"),
            false,
        ))
    }

    pub async fn list_groups(&self) -> ApiResult<ApiResponse> {
        self.request_json(
            &format!(
                "/admin/directory/v1/groups?customer={}&maxResults=200",
                encode_uri_component(&self.customer_id)
            ),
            &[403, 404],
        )
        .await
    }

    pub async fn list_admin_audit_events(&self) -> ApiResult<ApiResponse> {
        self.request_json(
            "/admin/reports/v1/activity/users/all/applications/admin?maxResults=50",
            &[403, 404],
        )
        .await
    }

    pub async fn list_drive_audit_events(&self) -> ApiResult<ApiResponse> {
        self.request_json(
            "/admin/reports/v1/activity/users/all/applications/drive?maxResults=50",
            &[403, 404],
        )
        .await
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    /// Spawns a tiny local HTTP server. The handler receives the request
    /// path (including query string) and returns (status, JSON body).
    /// Returns the base URL to inject via config and the raw requests
    /// (request line, headers, and body) received so far.
    pub fn spawn_mock_server<F>(handler: F) -> (String, Arc<Mutex<Vec<String>>>)
    where
        F: Fn(&str) -> (u16, String) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
        let port = listener.local_addr().expect("mock server addr").port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        let handler = Arc::new(handler);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let handler = Arc::clone(&handler);
                let recorded = Arc::clone(&recorded);
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(match stream.try_clone() {
                        Ok(cloned) => cloned,
                        Err(_) => return,
                    });
                    let mut raw_request = String::new();
                    let mut request_line = String::new();
                    if reader.read_line(&mut request_line).is_err() {
                        return;
                    }
                    raw_request.push_str(&request_line);
                    let mut content_length: usize = 0;
                    loop {
                        let mut line = String::new();
                        match reader.read_line(&mut line) {
                            Ok(0) => break,
                            Ok(_) => {
                                let done = line == "\r\n" || line == "\n";
                                if let Some((name, value)) = line.split_once(':') {
                                    if name.trim().eq_ignore_ascii_case("content-length") {
                                        content_length = value.trim().parse().unwrap_or_default();
                                    }
                                }
                                raw_request.push_str(&line);
                                if done {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    if content_length > 0 {
                        let mut body = vec![0u8; content_length];
                        if reader.read_exact(&mut body).is_ok() {
                            raw_request.push_str(&String::from_utf8_lossy(&body));
                        }
                    }
                    if let Ok(mut guard) = recorded.lock() {
                        guard.push(raw_request);
                    }
                    let path = request_line
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/")
                        .to_string();
                    let (status, body) = handler(&path);
                    let response = format!(
                        "HTTP/1.1 {status} Mock\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes());
                    let _ = stream.flush();
                });
            }
        });
        (format!("http://127.0.0.1:{port}"), requests)
    }

    /// Generates a throwaway RSA keypair for tests and returns
    /// (private key PKCS#8 PEM, private key) so tests can also verify
    /// signatures with the matching public key.
    pub fn generate_test_key(bits: usize) -> (String, rsa::RsaPrivateKey) {
        use rsa::pkcs8::{EncodePrivateKey, LineEnding};
        let private_key =
            rsa::RsaPrivateKey::new(&mut rand::thread_rng(), bits).expect("generate test key");
        let pem = private_key
            .to_pkcs8_pem(LineEnding::LF)
            .expect("encode test key pem")
            .to_string();
        (pem, private_key)
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{generate_test_key, spawn_mock_server};
    use super::*;
    use rsa::RsaPublicKey;

    fn base64_url_decode(input: &str) -> Vec<u8> {
        fn value(byte: u8) -> u8 {
            match byte {
                b'A'..=b'Z' => byte - b'A',
                b'a'..=b'z' => byte - b'a' + 26,
                b'0'..=b'9' => byte - b'0' + 52,
                b'-' => 62,
                b'_' => 63,
                _ => panic!("invalid base64url byte"),
            }
        }
        let bytes: Vec<u8> = input.bytes().map(value).collect();
        let mut out = Vec::new();
        for chunk in bytes.chunks(4) {
            let mut triple: u32 = 0;
            for (index, byte) in chunk.iter().enumerate() {
                triple |= u32::from(*byte) << (18 - 6 * index);
            }
            out.push((triple >> 16) as u8);
            if chunk.len() > 2 {
                out.push((triple >> 8) as u8);
            }
            if chunk.len() > 3 {
                out.push(triple as u8);
            }
        }
        out
    }

    #[test]
    fn normalize_base_url_defaults_and_trims() {
        assert_eq!(
            normalize_base_url(None, DEFAULT_API_BASE_URL).expect("default"),
            DEFAULT_API_BASE_URL
        );
        assert_eq!(
            normalize_base_url(Some(""), DEFAULT_TOKEN_URL).expect("empty"),
            DEFAULT_TOKEN_URL
        );
        assert_eq!(
            normalize_base_url(
                Some("https://admin.googleapis.com///"),
                DEFAULT_API_BASE_URL
            )
            .expect("trailing slashes"),
            DEFAULT_API_BASE_URL
        );
    }

    #[test]
    fn normalize_base_url_rejects_unsupported_protocol() {
        let err = normalize_base_url(Some("ftp://admin.googleapis.com"), DEFAULT_API_BASE_URL)
            .expect_err("ftp must be rejected");
        assert_eq!(err, "Unsupported URL protocol 'ftp:'");
    }

    #[test]
    fn encode_uri_component_matches_encode_uri_component() {
        assert_eq!(encode_uri_component("my_customer"), "my_customer");
        assert_eq!(encode_uri_component("a/b c"), "a%2Fb%20c");
        assert_eq!(encode_uri_component("tok+en="), "tok%2Ben%3D");
    }

    #[test]
    fn base64_url_encode_has_no_padding_or_standard_alphabet() {
        assert_eq!(base64_url_encode(b""), "");
        assert_eq!(base64_url_encode(b"f"), "Zg");
        assert_eq!(base64_url_encode(b"fo"), "Zm8");
        assert_eq!(base64_url_encode(b"foo"), "Zm9v");
        assert_eq!(base64_url_encode(&[0xfb, 0xff]), "-_8");
    }

    #[test]
    fn signed_jwt_verifies_with_public_key_and_carries_delegation_claims() {
        let (pem, private_key) = generate_test_key(2048);
        let jwt = build_signed_jwt(
            "sa@acme.iam.gserviceaccount.com",
            &pem,
            "admin@acme.in",
            DEFAULT_TOKEN_URL,
            1_700_000_000,
        )
        .expect("sign jwt");
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);

        let header: Value =
            serde_json::from_slice(&base64_url_decode(parts[0])).expect("header json");
        assert_eq!(header["alg"], "RS256");
        assert_eq!(header["typ"], "JWT");

        let claims: Value =
            serde_json::from_slice(&base64_url_decode(parts[1])).expect("claims json");
        assert_eq!(claims["iss"], "sa@acme.iam.gserviceaccount.com");
        assert_eq!(claims["sub"], "admin@acme.in");
        assert_eq!(claims["aud"], DEFAULT_TOKEN_URL);
        assert_eq!(claims["iat"], 1_700_000_000);
        assert_eq!(claims["exp"], 1_700_003_600);
        let scope = claims["scope"].as_str().expect("scope claim");
        assert!(scope.contains("admin.directory.user.readonly"));
        assert!(scope.contains("admin.directory.group.readonly"));
        assert!(scope.contains("admin.reports.audit.readonly"));

        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let hashed = Sha256::digest(signing_input.as_bytes());
        let signature = base64_url_decode(parts[2]);
        RsaPublicKey::from(&private_key)
            .verify(Pkcs1v15Sign::new::<Sha256>(), &hashed, &signature)
            .expect("signature must verify with the public key");

        // The same key with literal `\n` escapes (as stored in Google's
        // service account JSON) and in PKCS#1 form signs identically:
        // RS256 PKCS#1 v1.5 signatures are deterministic.
        let escaped_pem = pem.replace('\n', "\\n");
        let jwt_escaped = build_signed_jwt(
            "sa@acme.iam.gserviceaccount.com",
            &escaped_pem,
            "admin@acme.in",
            DEFAULT_TOKEN_URL,
            1_700_000_000,
        )
        .expect("sign jwt with escaped pem");
        assert_eq!(jwt_escaped, jwt);

        use rsa::pkcs1::EncodeRsaPrivateKey;
        let pkcs1_pem = private_key
            .to_pkcs1_pem(rsa::pkcs8::LineEnding::LF)
            .expect("encode pkcs1 pem")
            .to_string();
        let jwt_pkcs1 = build_signed_jwt(
            "sa@acme.iam.gserviceaccount.com",
            &pkcs1_pem,
            "admin@acme.in",
            DEFAULT_TOKEN_URL,
            1_700_000_000,
        )
        .expect("sign jwt with pkcs1 pem");
        assert_eq!(jwt_pkcs1, jwt);
    }

    #[test]
    fn signed_jwt_rejects_invalid_private_key_pem() {
        let err = build_signed_jwt(
            "sa@acme.iam.gserviceaccount.com",
            "not a pem",
            "admin@acme.in",
            DEFAULT_TOKEN_URL,
            1_700_000_000,
        )
        .expect_err("invalid pem must fail");
        assert!(err.contains("Failed to parse service account private key PEM"));
        assert!(!err.contains("not a pem"));
    }

    fn make_client(base_url: &str, pem: &str) -> GoogleWorkspaceClient {
        GoogleWorkspaceClient::new(
            "my_customer".to_string(),
            "admin@acme.in".to_string(),
            "sa@acme.iam.gserviceaccount.com".to_string(),
            pem.to_string(),
            Some(base_url),
            Some(&format!("{base_url}/token")),
        )
        .expect("client")
    }

    #[tokio::test]
    async fn token_exchange_is_cached_and_users_paginate() {
        let (pem, _key) = generate_test_key(1024);
        let (base_url, requests) = spawn_mock_server(|path| {
            if path == "/token" {
                return (200, r#"{"access_token":"gws-tok-mock"}"#.to_string());
            }
            if path.contains("/admin/directory/v1/users") && path.contains("pageToken=page2") {
                return (
                    200,
                    r#"{"users":[{"primaryEmail":"b@acme.in"}]}"#.to_string(),
                );
            }
            if path.contains("/admin/directory/v1/users") {
                return (
                    200,
                    r#"{"users":[{"primaryEmail":"a@acme.in"}],"nextPageToken":"page2"}"#
                        .to_string(),
                );
            }
            (404, r#"{"error":"not found"}"#.to_string())
        });
        let client = make_client(&base_url, &pem);
        let users = client.list_users().await.expect("list users");
        assert_eq!(users.len(), 2);
        // Second call reuses the cached access token.
        let users_again = client.list_users().await.expect("list users again");
        assert_eq!(users_again.len(), 2);

        let recorded = requests.lock().expect("requests");
        let token_requests: Vec<&String> = recorded
            .iter()
            .filter(|request| request.starts_with("POST /token"))
            .collect();
        assert_eq!(token_requests.len(), 1, "token must be cached");
        let token_body = token_requests[0];
        assert!(
            token_body.contains("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer")
        );
        assert!(token_body.contains("assertion="));
        let assertion = token_body
            .split("assertion=")
            .nth(1)
            .expect("assertion in body")
            .trim();
        assert_eq!(assertion.split('.').count(), 3);
        for request in recorded.iter().filter(|r| r.starts_with("GET ")) {
            let lower = request.to_ascii_lowercase();
            assert!(lower.contains("authorization: bearer gws-tok-mock"));
            assert!(lower.contains("accept: application/json"));
        }
    }

    #[tokio::test]
    async fn token_exchange_http_error_matches_javascript_message() {
        let (pem, _key) = generate_test_key(1024);
        let (base_url, _requests) =
            spawn_mock_server(|_path| (400, r#"{"error":"invalid_grant"}"#.to_string()));
        let client = make_client(&base_url, &pem);
        let err = client.list_users().await.expect_err("400 must fail");
        assert!(err
            .to_string()
            .contains("Google OAuth2 JWT exchange failed with HTTP 400"));
        assert!(err.to_string().contains("invalid_grant"));
    }

    #[tokio::test]
    async fn token_exchange_missing_access_token_fails() {
        let (pem, _key) = generate_test_key(1024);
        let (base_url, _requests) =
            spawn_mock_server(|_path| (200, r#"{"token_type":"Bearer"}"#.to_string()));
        let client = make_client(&base_url, &pem);
        let err = client.list_users().await.expect_err("missing token");
        assert_eq!(
            err.to_string(),
            "Google OAuth2 response missing access_token"
        );
    }

    #[tokio::test]
    async fn allowed_status_returns_not_ok_without_error() {
        let (pem, _key) = generate_test_key(1024);
        let (base_url, _requests) = spawn_mock_server(|path| {
            if path == "/token" {
                (200, r#"{"access_token":"gws-tok-mock"}"#.to_string())
            } else {
                (403, "Forbidden".to_string())
            }
        });
        let client = make_client(&base_url, &pem);
        let response = client.list_groups().await.expect("allowed status");
        assert!(!response.ok);
        assert_eq!(response.status, 403);
        assert!(response.data.is_none());
    }

    #[tokio::test]
    async fn server_errors_are_retried_three_times() {
        let (pem, _key) = generate_test_key(1024);
        let (base_url, requests) = spawn_mock_server(|path| {
            if path == "/token" {
                (200, r#"{"access_token":"gws-tok-mock"}"#.to_string())
            } else {
                (500, r#"{"error":"boom"}"#.to_string())
            }
        });
        let client = make_client(&base_url, &pem);
        let err = client.list_users().await.expect_err("500 must fail");
        assert!(err.to_string().contains("failed with HTTP 500"));
        let recorded = requests.lock().expect("requests");
        let user_requests = recorded
            .iter()
            .filter(|request| request.starts_with("GET "))
            .count();
        assert_eq!(user_requests, 3);
    }

    #[tokio::test]
    async fn pagination_loop_is_detected() {
        let (pem, _key) = generate_test_key(1024);
        let (base_url, _requests) = spawn_mock_server(|path| {
            if path == "/token" {
                (200, r#"{"access_token":"gws-tok-mock"}"#.to_string())
            } else {
                (200, r#"{"users":[],"nextPageToken":"same"}"#.to_string())
            }
        });
        let client = make_client(&base_url, &pem);
        let err = client.list_users().await.expect_err("loop must fail");
        assert!(err.to_string().contains("Pagination loop detected"));
    }
}
