import test from "node:test";
import assert from "node:assert/strict";
import { readFile, readdir } from "node:fs/promises";
import { Miniflare } from "miniflare";
import { createWorkerHandler } from "../src/index.js";

const origin = "https://community.example";
const payload = {
  format: "simsima.translation_pack",
  pack_schema_version: 1,
  game: { game_id: "demo", title: "Demo" },
  entries: [{ source_raw: "Hi", target_logical: "مرحبا" }],
};

test("two accounts, immutable versions, private downloads, revocation and public mirror", async (t) => {
  const mf = new Miniflare({
    modules: true,
    script: "export default {fetch(){return new Response('ok')}}",
    d1Databases: ["PROJECTS"],
    kvNamespaces: ["AUTH_KV"],
  });
  t.after(() => mf.dispose());
  const env = await mf.getBindings();
  Object.assign(env, {
    SIMSIMA_GITHUB_CLIENT_ID: "fixture",
    SIMSIMA_GITHUB_CLIENT_SECRET: "fixture",
    SIMSIMA_SESSION_SECRET: "only-a-local-test-signing-key",
    SUPABASE_URL: "https://trial.supabase.co",
    SUPABASE_BUCKET: "private-test",
    SUPABASE_STORAGE_KEY: "sb_secret_test-fixture",
  });
  let identity = 1;
  let cachedPacks = [];
  const objects = new Map();
  let storageUnavailable = false;
  let publicBucket = false;
  const worker = createWorkerHandler({
    fetchImpl: async (input, init) => {
      const url = String(input);
      if (url.startsWith(env.SUPABASE_URL + "/")) {
        const headers = new Headers(init.headers);
        assert.equal(headers.get("apikey"), env.SUPABASE_STORAGE_KEY);
        assert.equal(headers.has("authorization"), false);
        assert.equal(init.redirect, "error");
        if (storageUnavailable) return new Response(null, { status: 503 });
        const path = new URL(url).pathname;
        if (path === "/storage/v1/bucket/private-test") return Response.json({ id: "private-test", public: publicBucket });
        if (init.method === "DELETE") {
          assert.equal(path, "/storage/v1/object/private-test");
          for (const key of JSON.parse(init.body).prefixes) objects.delete(key);
          return Response.json([]);
        }
        const prefix = init.method === "POST"
          ? "/storage/v1/object/private-test/" : "/storage/v1/object/authenticated/private-test/";
        assert.ok(path.startsWith(prefix));
        const key = path.slice(prefix.length);
        assert.match(key, /^versions\/[a-f0-9-]{36}$/);
        if (init.method === "POST") {
          assert.equal(headers.get("x-upsert"), "false");
          assert.ok(!objects.has(key));
          objects.set(key, new Uint8Array(init.body));
          return Response.json({ Key: key });
        }
        return objects.has(key) ? new Response(objects.get(key)) : new Response(null, { status: 404 });
      }
      if (url.endsWith("/index/catalog.json"))
        return Response.json({
          games: cachedPacks.length
            ? [
                {
                  game_name: "Old public name",
                  game_id: "demo",
                  packs_count: 1,
                },
              ]
            : [],
        });
      if (url.includes("/index/games/"))
        return Response.json({ packs: cachedPacks });
      if (url.includes("access_token"))
        return Response.json({ access_token: "fixture" });
      if (url.endsWith("/user"))
        return Response.json({ id: identity, login: "user" + identity });
      if (url.endsWith("authors.json"))
        return Response.json({ auto_publish_new_authors: true, authors: {} });
      throw new Error("Unexpected upstream request");
    },
  });
  const call = (path, method = "GET", body, cookie = "", extra = {}) =>
    worker.fetch(
      new Request(origin + path, {
        method,
        headers: {
          origin,
          cookie,
          "content-type": "application/json",
          ...extra,
        },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      }),
      env,
      { waitUntil() {} },
    );
  const cookieOf = (response) =>
    response.headers.get("set-cookie").split(";")[0];
  async function login(id) {
    identity = id;
    const start = await call("/v2/auth/start", "POST");
    assert.equal(start.status, 200);
    const flow = cookieOf(start);
    const state = new URL((await start.json()).authorize_url).searchParams.get(
      "state",
    );
    assert.equal(
      (await call("/v1/auth/github/callback?state=" + state + "&code=fixture"))
        .status,
      200,
    );
    const finish = await call("/v2/auth/poll", "POST", undefined, flow);
    assert.equal((await finish.clone().json()).status, "completed");
    assert.match(finish.headers.get("set-cookie"), /HttpOnly/);
    assert.notEqual(
      (await call("/v2/auth/poll", "POST", undefined, flow)).headers.has(
        "set-cookie",
      ),
      true,
    );
    return cookieOf(finish);
  }
  assert.notEqual((await call("/v2/projects")).status, 404);
  const migrations = new URL("../migrations/", import.meta.url);
  for (const name of (await readdir(migrations)).sort()) {
    const schema = await readFile(new URL(name, migrations), "utf8");
    await env.PROJECTS.batch(
      schema
        .split(/^-- statement\s*$/m)
        .map((sql) => env.PROJECTS.prepare(sql.trim())),
    );
  }
  const alice = await login(21),
    bob = await login(22);
  const created = await call(
    "/v2/projects",
    "POST",
    { title: "Secret project", game_id: "demo" },
    alice,
  );
  assert.equal(created.status, 201);
  const { id } = await created.json(),
    path = "/v2/projects/" + id;
  const upload = (pack, key) =>
    call(path + "/versions", "POST", pack, alice, { "Idempotency-Key": key });
  storageUnavailable = true;
  assert.equal((await upload(payload, "first-upload")).status, 503);
  assert.deepEqual((await (await call(path, "GET", undefined, alice)).json()).versions, []);
  storageUnavailable = false;
  publicBucket = true;
  assert.equal((await upload(payload, "first-upload")).status, 503);
  assert.equal(objects.size, 0);
  publicBucket = false;
  assert.equal((await upload(payload, "first-upload")).status, 201);
  const [firstKey, original] = objects.entries().next().value;
  objects.set(firstKey, new Uint8Array(original.length));
  assert.equal((await call(path + "/versions/1/file", "GET", undefined, alice)).status, 503);
  objects.set(firstKey, original);
  assert.equal((await upload(payload, "first-upload")).status, 200);
  assert.equal(
    (await upload({ ...payload, game: { game_id: "other" } }, "wrong-game"))
      .status,
    422,
  );
  assert.equal(
    (
      await upload(
        { ...payload, entries: [{ source_raw: "hi", target_logical: "ﺍ" }] },
        "shaped-arabic",
      )
    ).status,
    422,
  );
  assert.deepEqual(
    (await (await call("/v2/projects", "GET", undefined, bob)).json()).projects,
    [],
  );
  for (const cookie of ["", bob])
    assert.equal(
      (await call(path + "/versions/1/file", "GET", undefined, cookie)).status,
      404,
    );
  assert.equal(
    (await call(path, "PATCH", { title: "Other" }, bob)).status,
    404,
  );
  assert.equal((await call(path, "DELETE", undefined, bob)).status, 404);
  assert.equal(
    (
      await call(path, "PATCH", { title: "Other" }, alice, {
        origin: "https://elsewhere.example",
      })
    ).status,
    403,
  );
  assert.deepEqual((await (await call("/v2/publications")).json()).items, []);
  const share = await (
    await call(
      path + "/visibility",
      "POST",
      { visibility: "unlisted", version: 1 },
      alice,
    )
  ).json();
  const shared = () => call("/v2/shared", "POST", { token: share.token });
  assert.equal((await shared()).status, 200);
  const rotated = await (await call(path + "/visibility", "POST",
    { visibility: "unlisted", version: 1 }, alice)).json();
  assert.notEqual(rotated.token, share.token);
  assert.equal((await shared()).status, 404);
  const currentLink = () => call("/v2/shared", "POST", { token: rotated.token });
  assert.equal((await currentLink()).status, 200);
  assert.equal(
    (await call(path + "/versions/1/file", "GET", undefined, bob)).status,
    404,
  );
  assert.equal(
    (await call(path + "/visibility", "POST", { visibility: "private" }, alice))
      .status,
    200,
  );
  assert.equal((await shared()).status, 404);
  assert.equal((await currentLink()).status, 404);
  assert.equal((await call(path + "/visibility", "POST",
    { visibility: "public", version: 1, public_consent: true }, bob)).status, 404);
  assert.equal((await call(path + "/visibility", "POST",
    { visibility: "public", version: 1 }, alice)).status, 422);
  assert.equal(
    (
      await call(
        path + "/visibility",
        "POST",
        { visibility: "public", version: 1, public_consent: true },
        alice,
      )
    ).status,
    200,
  );
  assert.equal(
    (
      await upload(
        {
          ...payload,
          entries: [{ source_raw: "Unpublished", target_logical: "خاص" }],
        },
        "second-upload",
      )
    ).status,
    201,
  );
  assert.equal((await call(path + "/versions/2/file")).status, 404);
  assert.equal((await call(path + "/versions/1/file")).status, 200);
  const feed = await (await call("/v2/publications")).json();
  assert.equal(
    (await (await call("/v2/game?game=demo")).json()).packs[0].title,
    "Secret project",
  );
  assert.equal(
    (await (await call("/v2/catalog")).json()).games[0].packs_count,
    1,
  );
  cachedPacks = [
    {
      pack_id: id,
      title: "Old public name",
      latest_version: { version_number: 1 },
    },
  ];
  assert.equal(feed.items[0].version, 1);
  const exportFile = await (
    await call(path + "/export", "GET", undefined, alice)
  ).json();
  assert.equal(exportFile.versions.length, 2);
  assert.equal(
    exportFile.versions[0].pack.entries[0].source_raw,
    "Unpublished",
  );
  assert.equal(
    (await call(path + "/export", "GET", undefined, bob)).status,
    404,
  );
  const retries = await Promise.all([
    upload(payload, "parallel-key"),
    upload(payload, "parallel-key"),
  ]);
  assert.deepEqual(retries.map((r) => r.status).sort(), [200, 201]);
  const entries = await (await call(path, "GET", undefined, alice)).json();
  assert.equal(entries.versions.length, 3);
  env.COMMUNITY_READ_ONLY = "true";
  assert.equal((await call(path, "DELETE", undefined, alice)).status, 503);
  assert.equal(
    (await call(path + "/export", "GET", undefined, alice)).status,
    200,
  );
  delete env.COMMUNITY_READ_ONLY;
  assert.equal((await call(path, "DELETE", undefined, alice)).status, 200);
  await env.PROJECTS.prepare("UPDATE file_gc SET due=0").run();
  let cleanup;
  const schedule = () => worker.scheduled({}, env, {waitUntil(task) { cleanup = task; }});
  storageUnavailable = true;
  await schedule();
  await assert.rejects(cleanup);
  assert.ok(objects.size > 0);
  storageUnavailable = false;
  await schedule();
  await cleanup;
  assert.equal(objects.size, 0);
  assert.equal((await env.PROJECTS.prepare("SELECT COUNT(*) AS n FROM file_gc").first()).n, 0);
  assert.equal((await call(path + "/versions/1/file")).status, 404);
  assert.deepEqual((await (await call("/v2/game?game=demo")).json()).packs, []);
  assert.deepEqual((await (await call("/v2/catalog")).json()).games, []);
  assert.deepEqual((await (await call("/v1/games/demo/packs")).json()).packs, []);
  assert.equal((await call("/v1/packs/"+id+"/download?version=1")).status,404);
  assert.deepEqual((await (await call("/v2/publications")).json()).items, [
    { id, withdrawn: true },
  ]);
  assert.equal(
    (await call("/v2/auth/logout", "POST", undefined, alice)).status,
    200,
  );
  assert.equal(
    (await call("/v2/projects", "GET", undefined, alice)).status,
    401,
  );
});
