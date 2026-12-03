import test from "node:test";
import assert from "node:assert/strict";

import {
  createWorkerHandler,
  gameIndexFilename,
  signSessionToken,
  verifySessionToken,
} from "../src/index.js";

class MemoryKV {
  constructor() {
    this.map = new Map();
  }
  async get(key) {
    return this.map.has(key) ? this.map.get(key) : null;
  }
  async put(key, value) {
    this.map.set(key, String(value));
  }
  async delete(key) {
    this.map.delete(key);
  }
}

function makeEnv(overrides = {}) {
  return {
    AUTH_KV: new MemoryKV(),
    SIMSIMA_PACKS_REPO: "ishak10123/Simsima-Community-Packs",
    SIMSIMA_PACKS_BRANCH: "main",
    SIMSIMA_STAGING_RELEASE_ID: "466711260",
    SIMSIMA_ADMIN_GITHUB_IDS: "206228427",
    SIMSIMA_MAX_PACK_BYTES: "16777216",
    SIMSIMA_GITHUB_CLIENT_ID: "Iv23testclientid",
    SIMSIMA_GITHUB_CLIENT_SECRET: "super-secret-gh-oauth",
    SIMSIMA_SESSION_SECRET: "session-signing-secret-0123456789abcdef",
    SIMSIMA_REPO_TOKEN: "ghp_test_repo_token",
    ...overrides,
  };
}

test("gameIndexFilename produces URL-safe deterministic filename matching Python", async () => {
  const filename = await gameIndexFilename("steam:2442460");
  assert.ok(filename.startsWith("steam-2442460-"));
  assert.ok(filename.endsWith(".json"));
  assert.equal(filename.includes(":"), false);
  assert.equal(filename.includes("%"), false);
  assert.equal(filename, await gameIndexFilename("steam:2442460"));
  assert.notEqual(filename, await gameIndexFilename("steam:1466640"));
});

test("HMAC session signing supports Arabic display names, tamper rejection, and KV revocation", async () => {
  const kv = new MemoryKV();
  const secret = "session-signing-secret-0123456789abcdef";
  const now = Math.floor(Date.now() / 1000);
  const token = await signSessionToken(
    {
      jti: "tok_123",
      iat: now,
      exp: now + 3600,
      author_id: "gh_350765816",
      github_user_id: 350765816,
      github_login: "ishak10245-crypto",
      display_name: "أحمد العربي",
      trust_tier: "trusted",
    },
    secret
  );
  const verified = await verifySessionToken(token, secret, kv);
  assert.equal(verified.display_name, "أحمد العربي");
  assert.equal(verified.github_user_id, 350765816);

  const tampered = token.slice(0, -4) + "AAAA";
  assert.equal(await verifySessionToken(tampered, secret, kv), null);

  await kv.put("revoked:tok_123", "1");
  assert.equal(await verifySessionToken(token, secret, kv), null);
});

test("GitHub OAuth start -> callback -> poll completes cleanly with single-use pickup and logout revocation", async () => {
  const env = makeEnv();
  const worker = createWorkerHandler({
    fetchImpl: async (url) => {
      const urlStr = String(url);
      if (urlStr === "https://github.com/login/oauth/access_token") {
        return new Response(JSON.stringify({ access_token: "ghu_upstream_temp" }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (urlStr === "https://api.github.com/user") {
        return new Response(
          JSON.stringify({
            id: 555777,
            login: "translator_one",
            name: "مترجم الأول",
            avatar_url: "https://avatars.githubusercontent.com/u/555777",
          }),
          { status: 200, headers: { "content-type": "application/json" } }
        );
      }
      if (urlStr.endsWith("/config/authors.json")) {
        return new Response(
          JSON.stringify({ schema_version: 1, authors: { "555777": { trust_tier: "trusted" } } }),
          { status: 200 }
        );
      }
      if (urlStr.endsWith("/index/authors/gh_555777.json")) {
        return new Response(JSON.stringify({ packs: [{ pack_id: "pk_1" }] }), { status: 200 });
      }
      throw new Error(`Unexpected URL: ${urlStr}`);
    },
  });

  const startRes = await worker.fetch(
    new Request("https://gw.example.workers.dev/v1/auth/github/start", { method: "POST" }),
    env
  );
  assert.equal(startRes.status, 200);
  const startData = await startRes.json();
  const authUrl = new URL(startData.authorize_url);
  const state = authUrl.searchParams.get("state");
  assert.ok(state);

  const cbRes = await worker.fetch(
    new Request(
      `https://gw.example.workers.dev/v1/auth/github/callback?code=gh_code_abc&state=${encodeURIComponent(
        state
      )}`
    ),
    env
  );
  assert.equal(cbRes.status, 200);
  assert.ok((await cbRes.text()).includes("@translator_one"));

  const pollRes = await worker.fetch(
    new Request("https://gw.example.workers.dev/v1/auth/github/poll", {
      method: "POST",
      body: JSON.stringify({
        flow_id: startData.flow_id,
        poll_secret: startData.poll_secret,
      }),
    }),
    env
  );
  const pollData = await pollRes.json();
  assert.equal(pollData.status, "completed");
  assert.equal(pollData.author.github_login, "translator_one");
  assert.equal(pollData.author.trust_tier, "trusted");

  // Single-use pickup: second poll sees expired
  const secondPoll = await (
    await worker.fetch(
      new Request("https://gw.example.workers.dev/v1/auth/github/poll", {
        method: "POST",
        body: JSON.stringify({
          flow_id: startData.flow_id,
          poll_secret: startData.poll_secret,
        }),
      }),
      env
    )
  ).json();
  assert.equal(secondPoll.status, "expired");

  // GET /v1/me returns author + packs
  const meRes = await worker.fetch(
    new Request("https://gw.example.workers.dev/v1/me", {
      headers: { Authorization: `Bearer ${pollData.access_token}` },
    }),
    env
  );
  assert.equal(meRes.status, 200);
  const meData = await meRes.json();
  assert.equal(meData.packs.length, 1);

  // Logout revokes token cleanly
  const outRes = await worker.fetch(
    new Request("https://gw.example.workers.dev/v1/auth/logout", {
      method: "POST",
      headers: { Authorization: `Bearer ${pollData.access_token}` },
    }),
    env
  );
  assert.equal(outRes.status, 200);
  const afterLogoutMe = await worker.fetch(
    new Request("https://gw.example.workers.dev/v1/me", {
      headers: { Authorization: `Bearer ${pollData.access_token}` },
    }),
    env
  );
  assert.equal(afterLogoutMe.status, 401);
});

test("listGamePacks returns empty list on 404 and filters target_lang on 200", async () => {
  const env = makeEnv();
  const worker = createWorkerHandler({
    fetchImpl: async (url) => {
      if (String(url).includes("not-found")) {
        return new Response("Not Found", { status: 404 });
      }
      return new Response(
        JSON.stringify({
          packs: [
            { pack_id: "pk_ar", target_lang: "ar" },
            { pack_id: "pk_fr", target_lang: "fr" },
          ],
        }),
        { status: 200 }
      );
    },
  });

  const missingRes = await worker.fetch(
    new Request("https://gw.example.workers.dev/v1/games/not-found%3A999/packs"),
    env
  );
  assert.equal(missingRes.status, 200);
  assert.deepEqual((await missingRes.json()).packs, []);

  const hitRes = await worker.fetch(
    new Request("https://gw.example.workers.dev/v1/games/steam%3A2442460/packs?target_lang=ar"),
    env
  );
  assert.equal(hitRes.status, 200);
  const hitData = await hitRes.json();
  assert.equal(hitData.packs.length, 1);
  assert.equal(hitData.packs[0].pack_id, "pk_ar");
});

test("publishSubmission streams asset to staging release and dispatches workflow with ownership guard", async () => {
  const env = makeEnv();
  const calls = [];
  const worker = createWorkerHandler({
    fetchImpl: async (url, init = {}) => {
      const urlStr = String(url);
      calls.push({ url: urlStr, method: init.method || "GET", body: init.body });
      if (urlStr.endsWith("/config/authors.json")) {
        return new Response(
          JSON.stringify({ schema_version: 1, authors: { "2002": { trust_tier: "trusted" } } }),
          { status: 200 }
        );
      }
      if (urlStr.includes("/contents/packs/pk_owned/metadata.json")) {
        return new Response(
          JSON.stringify({
            pack_id: "pk_owned",
            latest_version: 2,
            author: { github_user_id: 2002 },
          }),
          { status: 200 }
        );
      }
      if (urlStr.includes("/releases/466711260/assets")) {
        // Consume stream like real network upload
        const buf = await new Response(init.body).arrayBuffer();
        assert.ok(buf.byteLength > 0);
        return new Response(JSON.stringify({ id: 99001 }), { status: 201 });
      }
      if (urlStr.endsWith("/dispatches")) {
        return new Response(null, { status: 204 });
      }
      if (urlStr.endsWith("/issues")) {
        return new Response(JSON.stringify({ number: 7, html_url: "https://github.com/x/issues/7" }), {
          status: 201,
        });
      }
      return new Response("Not Found", { status: 404 });
    },
  });

  const now = Math.floor(Date.now() / 1000);
  const ownerToken = await signSessionToken(
    {
      jti: "j_owner",
      iat: now,
      exp: now + 3600,
      author_id: "gh_2002",
      github_user_id: 2002,
      github_login: "trusteduser",
      display_name: "Trusted User",
      trust_tier: "trusted",
    },
    env.SIMSIMA_SESSION_SECRET
  );
  const thiefToken = await signSessionToken(
    {
      jti: "j_thief",
      iat: now,
      exp: now + 3600,
      author_id: "gh_3003",
      github_user_id: 3003,
      github_login: "thief",
      display_name: "Other",
      trust_tier: "new",
    },
    env.SIMSIMA_SESSION_SECRET
  );

  // Hijack attempt on pk_owned must return 403 BEFORE uploading asset
  const badForm = new FormData();
  badForm.set("file", new File([JSON.stringify({ hello: 1 })], "pack.json", { type: "application/json" }));
  badForm.set("release_notes", "hijack");
  const hijackRes = await worker.fetch(
    new Request("https://gw.example.workers.dev/v1/packs/pk_owned/versions", {
      method: "POST",
      headers: { Authorization: `Bearer ${thiefToken}` },
      body: badForm,
    }),
    env
  );
  assert.equal(hijackRes.status, 403);

  // Owner updating pk_owned succeeds (202 queued)
  const goodForm = new FormData();
  goodForm.set("file", new File([JSON.stringify({ format: "simsima.translation_pack" })], "pack.json", { type: "application/json" }));
  goodForm.set("release_notes", "تحديث جديد");
  const okRes = await worker.fetch(
    new Request("https://gw.example.workers.dev/v1/packs/pk_owned/versions", {
      method: "POST",
      headers: { Authorization: `Bearer ${ownerToken}` },
      body: goodForm,
    }),
    env
  );
  assert.equal(okRes.status, 202);
  const okData = await okRes.json();
  assert.equal(okData.status, "queued");
  assert.equal(okData.latest_version, 3);
  assert.equal(okData.published_immediately, true);

  const dispatchCall = calls.find((c) => c.url.endsWith("/dispatches"));
  assert.ok(dispatchCall);
  const dispatchPayload = JSON.parse(dispatchCall.body);
  assert.equal(dispatchPayload.event_type, "simsima-pack-submit");
  assert.equal(dispatchPayload.client_payload.asset_id, 99001);
  assert.equal(dispatchPayload.client_payload.pack_id, "pk_owned");

  // Report pack opens GitHub Issue cleanly
  const repRes = await worker.fetch(
    new Request("https://gw.example.workers.dev/v1/packs/pk_owned/report", {
      method: "POST",
      headers: { Authorization: `Bearer ${ownerToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ reason: "نص غير مترجم", details: "القائمة", version_number: 2 }),
    }),
    env
  );
  assert.equal(repRes.status, 200);
  const repData = await repRes.json();
  assert.equal(repData.issue_number, 7);
});

test("new contributor sees published_immediately=true when auto_publish_new_authors is enabled", async () => {
  const env = makeEnv();
  const worker = createWorkerHandler({
    fetchImpl: async (url, init = {}) => {
      const urlStr = String(url);
      if (urlStr.endsWith("/config/authors.json")) {
        return new Response(
          JSON.stringify({ schema_version: 1, auto_publish_new_authors: true, authors: {} }),
          { status: 200 }
        );
      }
      if (urlStr.includes("/releases/466711260/assets")) {
        await new Response(init.body).arrayBuffer();
        return new Response(JSON.stringify({ id: 99002 }), { status: 201 });
      }
      if (urlStr.endsWith("/dispatches")) {
        return new Response(null, { status: 204 });
      }
      return new Response("Not Found", { status: 404 });
    },
  });

  const now = Math.floor(Date.now() / 1000);
  const newToken = await signSessionToken(
    {
      jti: "j_newuser",
      iat: now,
      exp: now + 3600,
      author_id: "gh_4004",
      github_user_id: 4004,
      github_login: "newauthor",
      display_name: "New Author",
      trust_tier: "new",
    },
    env.SIMSIMA_SESSION_SECRET
  );

  const form = new FormData();
  form.set("title", "تعريب مساهم جديد");
  form.set(
    "file",
    new File([JSON.stringify({ format: "simsima.translation_pack" })], "pack.json", {
      type: "application/json",
    })
  );
  const res = await worker.fetch(
    new Request("https://gw.example.workers.dev/v1/packs", {
      method: "POST",
      headers: { Authorization: `Bearer ${newToken}` },
      body: form,
    }),
    env
  );
  assert.equal(res.status, 202);
  const data = await res.json();
  assert.equal(data.status, "queued");
  assert.equal(data.published_immediately, true);
  assert.ok(String(data.message || "").includes("خلال ثوان"));
});
