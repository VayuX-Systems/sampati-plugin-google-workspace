import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { test } from "node:test";
import { createGoogleWorkspacePlugin } from "../src/plugin.js";
import { createCollectContext, findSecretLeaks } from "../src/sdk.js";

const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const PEM = privateKey.export({ type: "pkcs8", format: "pem" }).toString();

function makeMockFetch({ denyReports = false } = {}) {
  return async (url) => {
    const u = String(url);
    if (u.includes("oauth2.googleapis.com/token")) {
      return new Response(JSON.stringify({ access_token: "gws-tok-mock" }), { status: 200 });
    }
    if (u.includes("/admin/directory/v1/users")) {
      return new Response(JSON.stringify({
        users: [
          { isAdmin: true, isEnrolledIn2Sv: true, isEnforcedIn2Sv: true, suspended: false, lastLoginTime: new Date().toISOString() },
          { isAdmin: false, isEnrolledIn2Sv: true, isEnforcedIn2Sv: true, suspended: false, lastLoginTime: new Date().toISOString() },
        ],
      }), { status: 200 });
    }
    if (u.includes("/admin/directory/v1/groups")) {
      return new Response(JSON.stringify({ groups: [{ id: "g1" }] }), { status: 200 });
    }
    if (u.includes("/applications/drive")) {
      return denyReports
        ? new Response("Forbidden", { status: 403 })
        : new Response(JSON.stringify({ items: [{ events: [{ name: "change_user_access" }] }] }), { status: 200 });
    }
    if (u.includes("/applications/admin")) {
      return denyReports
        ? new Response("Forbidden", { status: 403 })
        : new Response(JSON.stringify({ items: [{ id: "a1" }] }), { status: 200 });
    }
    return new Response("Not Found", { status: 404 });
  };
}

test("manifest declares read-only Workspace scopes and no secret defaults", () => {
  const m = createGoogleWorkspacePlugin().manifest();
  assert.equal(m.id, "google.workspace");
  assert.ok(m.permissions.every((p) => p.read_only === true));
  assert.ok(m.config_schema.filter((f) => f.secret).every((f) => f.default === undefined));
});

test("collect signs JWT, gathers complete evidence, and leaks zero secrets", async () => {
  const plugin = createGoogleWorkspacePlugin(makeMockFetch());
  const batch = await plugin.collect(createCollectContext({
    config: { admin_email: "admin@acme.in", service_account_email: "sa@acme.iam.gserviceaccount.com" },
    secrets: { service_account_private_key: PEM },
  }));
  assert.equal(batch.status, "complete");
  assert.equal(batch.records.length, 4);
  for (const rec of batch.records) {
    assert.match(rec.content_hash, /^[0-9a-f]{64}$/);
    assert.deepEqual(findSecretLeaks(rec, [PEM, "gws-tok-mock"]), []);
  }
  assert.equal(batch.records.find((r) => r.evidence_type === "identity_config").normalized.mfa_enabled_for_admins, true);
});

test("collect degrades to partial when reports API returns 403", async () => {
  const plugin = createGoogleWorkspacePlugin(makeMockFetch({ denyReports: true }));
  const batch = await plugin.collect(createCollectContext({
    config: { admin_email: "admin@acme.in", service_account_email: "sa@acme.iam.gserviceaccount.com" },
    secrets: { service_account_private_key: PEM },
  }));
  assert.equal(batch.status, "partial");
  assert.equal(batch.records.find((r) => r.evidence_type === "logging_config").collection_status, "partial");
});
