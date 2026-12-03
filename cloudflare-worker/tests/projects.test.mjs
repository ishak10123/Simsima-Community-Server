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
    r2Buckets: ["FILES"],
    kvNamespaces: ["AUTH_KV"],
  });
  t.after(() => mf.dispose());
  const env = await mf.getBindings();
  Object.assign(env, {
    SIMSIMA_GITHUB_CLIENT_ID: "fixture",
    SIMSIMA_GITHUB_CLIENT_SECRET: "fixture",
    SIMSIMA_SESSION_SECRET: "only-a-local-test-signing-key",
  });
  let identity = 1;
  let cachedPacks = [];
  const worker = createWorkerHandler({
    fetchImpl: async (input) => {
      const url = String(input);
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
  assert.equal((await upload(payload, "first-upload")).status, 201);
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
