import { createSign } from "node:crypto";
import { httpError, normalizeBaseUrl, paginateCursor, retryAsync, safeFetch } from "./sdk.js";

const SCOPES = [
  "https://www.googleapis.com/auth/admin.directory.user.readonly",
  "https://www.googleapis.com/auth/admin.directory.group.readonly",
  "https://www.googleapis.com/auth/admin.reports.audit.readonly",
].join(" ");

function base64Url(input) {
  return Buffer.from(input)
    .toString("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

export function buildSignedJwt({ serviceAccountEmail, privateKeyPem, adminEmail, tokenUrl }) {
  const nowSec = Math.floor(Date.now() / 1000);
  const header = base64Url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const claim = base64Url(
    JSON.stringify({
      iss: serviceAccountEmail,
      sub: adminEmail,
      scope: SCOPES,
      aud: tokenUrl,
      iat: nowSec,
      exp: nowSec + 3600,
    }),
  );
  const signingInput = `${header}.${claim}`;
  const signer = createSign("RSA-SHA256");
  signer.update(signingInput);
  signer.end();
  const normalizedPem = privateKeyPem.replace(/\\n/g, "\n");
  const signature = base64Url(signer.sign(normalizedPem));
  return `${signingInput}.${signature}`;
}

export function createGoogleWorkspaceClient({
  customerId = "my_customer",
  adminEmail,
  serviceAccountEmail,
  privateKeyPem,
  apiBaseUrl = "https://admin.googleapis.com",
  tokenUrl = "https://oauth2.googleapis.com/token",
  fetchImpl = globalThis.fetch,
  timeoutMs = 8000,
}) {
  const baseUrl = normalizeBaseUrl(apiBaseUrl, "https://admin.googleapis.com");
  const oauthUrl = normalizeBaseUrl(tokenUrl, "https://oauth2.googleapis.com/token");
  let cachedToken = null;

  async function getAccessToken() {
    if (cachedToken) return cachedToken;
    const assertion = buildSignedJwt({
      serviceAccountEmail,
      privateKeyPem,
      adminEmail,
      tokenUrl: oauthUrl,
    });
    const body = new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion,
    }).toString();

    const res = await safeFetch(
      oauthUrl,
      {
        method: "POST",
        timeoutMs,
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body,
      },
      fetchImpl,
    );
    if (!res.ok) {
      const text = await res.text().catch(() => "");
      throw httpError(res.status, "Google OAuth2 JWT exchange", text);
    }
    const data = await res.json();
    if (!data?.access_token) throw new Error("Google OAuth2 response missing access_token");
    cachedToken = data.access_token;
    return cachedToken;
  }

  async function requestJson(path, { allowStatuses = [] } = {}) {
    const token = await getAccessToken();
    const url = `${baseUrl}${path.startsWith("/") ? "" : "/"}${path}`;
    return retryAsync(async () => {
      const res = await safeFetch(
        url,
        {
          method: "GET",
          timeoutMs,
          headers: { Accept: "application/json", Authorization: `Bearer ${token}` },
        },
        fetchImpl,
      );
      if (allowStatuses.includes(res.status)) {
        return { ok: false, status: res.status, data: null };
      }
      if (!res.ok) {
        const text = await res.text().catch(() => "");
        throw httpError(res.status, `Google Admin API ${url}`, text);
      }
      return { ok: true, status: res.status, data: await res.json() };
    });
  }

  return {
    listUsers: () =>
      paginateCursor(async (cursor) => {
        const tokenParam = cursor ? `&pageToken=${encodeURIComponent(cursor)}` : "";
        const res = await requestJson(
          `/admin/directory/v1/users?customer=${encodeURIComponent(customerId)}&projection=basic&maxResults=200${tokenParam}`,
        );
        return [Array.isArray(res.data?.users) ? res.data.users : [], res.data?.nextPageToken ?? null];
      }, { maxPages: 5 }),
    listGroups: () =>
      requestJson(`/admin/directory/v1/groups?customer=${encodeURIComponent(customerId)}&maxResults=200`, {
        allowStatuses: [403, 404],
      }),
    listAdminAuditEvents: () =>
      requestJson("/admin/reports/v1/activity/users/all/applications/admin?maxResults=50", {
        allowStatuses: [403, 404],
      }),
    listDriveAuditEvents: () =>
      requestJson("/admin/reports/v1/activity/users/all/applications/drive?maxResults=50", {
        allowStatuses: [403, 404],
      }),
  };
}
