import { InputError, readLimited, validatePack } from "./pack.js";
import { privateFiles } from "./storage.js";

const now = () => Math.floor(Date.now() / 1000);
const json = (body, status = 200, headers = {}) =>
  Response.json(body, {
    status,
    headers: {
      "cache-control": "no-store",
      "referrer-policy": "no-referrer",
      "x-content-type-options": "nosniff",
      ...headers,
    },
  });
const fail = (message, status) => {
  throw new InputError(message, status);
};
const missing = () => fail("العنصر غير متاح.", 404);
const cookie = (request, key) =>
  (request.headers.get("cookie") || "")
    .split(/;\s*/)
    .find((x) => x.startsWith(key + "="))
    ?.slice(key.length + 1) || "";
const setCookie = (key, value, age) =>
  key +
  "=" +
  value +
  "; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=" +
  age;
const sessionName = "__Host-simsima";
const flowName = "__Host-community-flow";
const hex = (buffer) =>
  Array.from(new Uint8Array(buffer), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("");
const random = () => hex(crypto.getRandomValues(new Uint8Array(32)));
const digest = async (bytes) =>
  hex(
    await crypto.subtle.digest(
      "SHA-256",
      typeof bytes === "string" ? new TextEncoder().encode(bytes) : bytes,
    ),
  );
const titleOf = (value) => {
  if (
    typeof value !== "string" ||
    value.trim().length < 2 ||
    value.length > 160
  )
    fail("عنوان المشروع بين حرفين و160 حرفًا.", 422);
  return value.trim();
};

async function authorOf(request, db) {
  const token = cookie(request, sessionName);
  if (!/^[a-f0-9]{64}$/.test(token)) return null;
  return db
    .prepare(
      "SELECT owner,login FROM web_sessions WHERE hash=? AND expiry>unixepoch()",
    )
    .bind(await digest(token))
    .first();
}

async function webAuth(path, request, env, handlers) {
  if (path === "start") {
    const result = await handlers.start(request, env);
    if (!result.ok)
      return json({ detail: "تعذر بدء تسجيل الدخول." }, result.status);
    const flow = await result.json();
    return json({ authorize_url: flow.authorize_url }, 200, {
      "set-cookie": setCookie(
        flowName,
        flow.flow_id + "." + flow.poll_secret,
        900,
      ),
    });
  }
  if (path === "logout") {
    await env.PROJECTS.prepare("DELETE FROM web_sessions WHERE hash=?")
      .bind(await digest(cookie(request, sessionName)))
      .run();
    return json({ ok: true }, 200, {
      "set-cookie": setCookie(sessionName, "", 0),
    });
  }
  const [flow_id, poll_secret] = cookie(request, flowName).split(".");
  if (!flow_id || !poll_secret) return json({ status: "expired" });
  const polled = await handlers.poll(
    new Request(request.url, {
      method: "POST",
      body: JSON.stringify({ flow_id, poll_secret }),
    }),
    env,
  );
  if (!polled.ok) return json({ status: "expired" });
  const state = await polled.json();
  if (state.status !== "completed") return json({ status: state.status });
  const token = random();
  const result = await env.PROJECTS.prepare(
    "INSERT OR IGNORE INTO web_sessions(hash,flow,owner,login,expiry) VALUES(?,?,?,?,?)",
  )
    .bind(
      await digest(token),
      flow_id,
      state.author.github_user_id,
      state.author.github_login,
      now() + 28800,
    )
    .run();
  if (!result.meta.changes) return json({ status: "expired" });
  return json({ status: "completed" }, 200, {
    "set-cookie": setCookie(sessionName, token, 28800),
  });
}

async function versionBytes(files, version) {
  const file = await files.get(version.object_key);
  const bytes = new Uint8Array(await file.arrayBuffer());
  if (bytes.length !== version.bytes || await digest(bytes) !== version.digest)
    fail("تعذر التحقق من سلامة ملف الإصدار.", 503);
  return bytes;
}

async function fileResponse(files, version) {
  return new Response(await versionBytes(files, version), {
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "content-disposition":
        'attachment; filename="simsima-v' + version.number + '.json"',
      "referrer-policy": "no-referrer",
      "x-content-type-options": "nosniff",
      "x-simsima-pack-sha256": version.digest,
    },
  });
}

async function addVersion(request, env, project, files) {
  const key = request.headers.get("idempotency-key") || "";
  if (!/^[A-Za-z0-9_-]{8,80}$/.test(key)) fail("معرّف طلب الرفع غير صالح.", 400);
  const bytes = validatePack(
    await readLimited(request, 2 * 1024 * 1024),
    project.game_id,
  );
  const hash = await digest(bytes);
  const db = env.PROJECTS;
  const previous = () =>
    db
      .prepare(
        "SELECT number,digest FROM versions WHERE project=? AND request_id=?",
      )
      .bind(project.id, key)
      .first();
  const replay = (row) =>
    row.digest === hash ? json(row) : fail("معرّف الطلب يخص ملفًا آخر.", 409);
  const old = await previous();
  if (old) return replay(old);
  const quota = await db.prepare(
    "INSERT INTO upload_usage(owner,day,attempts) VALUES(?,unixepoch()/86400,1) ON CONFLICT(owner,day) DO UPDATE SET attempts=attempts+1 WHERE attempts<30 RETURNING attempts"
  ).bind(project.owner).first();
  if (!quota) fail("بلغت حد محاولات الرفع اليومية. يمكنك تنزيل أعمالك أو تصديرها.", 429);
  const objectKey = "versions/" + crypto.randomUUID();
  await db
    .prepare("INSERT INTO file_gc(object_key,due) VALUES(?,unixepoch()+3600)")
    .bind(objectKey)
    .run();
  await files.put(objectKey, bytes);
  try {
    const [insert, , existing] = await db.batch([
      db
        .prepare(
          "INSERT INTO versions(project,number,object_key,digest,bytes,request_id,created) SELECT ?,coalesce(max(number),0)+1,?,?,?,?,? FROM versions WHERE project=? ON CONFLICT(project,request_id) DO NOTHING RETURNING number,digest",
        )
        .bind(
          project.id,
          objectKey,
          hash,
          bytes.length,
          key,
          new Date().toISOString(),
          project.id,
        ),
      db.prepare("DELETE FROM file_gc WHERE object_key=? AND EXISTS (SELECT 1 FROM versions WHERE object_key=?)").bind(objectKey,objectKey),
      db.prepare("SELECT number,digest FROM versions WHERE project=? AND request_id=?").bind(project.id,key),
    ]);
    return insert.results.length ? json(insert.results[0], 201) : replay(existing.results[0]);
  } catch (error) {
    const row = await previous();
    if (row) return replay(row);
    throw error;
  }
}

async function notifyMirror(env, ctx, fetchImpl) {
  if (!env.SIMSIMA_REPO_TOKEN || !ctx?.waitUntil) return;
  const repo = env.SIMSIMA_PACKS_REPO || "ishak10123/Simsima-Community-Packs";
  ctx.waitUntil(
    fetchImpl("https://api.github.com/repos/" + repo + "/dispatches", {
      method: "POST",
      headers: {
        authorization: "Bearer " + env.SIMSIMA_REPO_TOKEN,
        "user-agent": "Simsima",
        "content-type": "application/json",
      },
      body: JSON.stringify({ event_type: "simsima-sync-public" }),
    }).catch(() => {}),
  );
}

async function setVisibility(request, env, project, ctx, services) {
  const body = await readLimited(request, 2048);
  const visibility = body?.visibility;
  if (!["private", "unlisted", "public"].includes(visibility))
    fail("مستوى خصوصية غير صالح.", 422);
  const version = visibility === "private" ? null : body.version;
  if (
    visibility !== "private" &&
    (!Number.isSafeInteger(version) ||
      !(await env.PROJECTS.prepare(
        "SELECT 1 FROM versions WHERE project=? AND number=?",
      )
        .bind(project.id, version)
        .first()))
  )
    missing();
  if (visibility === "public") {
    if (body.public_consent !== true)
      fail("يلزم تأكيد النشر العام على GitHub.", 422);
    await services.allowPublic(project.owner, env);
  }
  const token = visibility === "unlisted" ? random() : null;
  const statements = [
    env.PROJECTS.prepare(
      "UPDATE projects SET visibility=?,selected=?,link_hash=?,link_expiry=? WHERE id=? AND owner=? RETURNING id",
    ).bind(
      visibility,
      version,
      token ? await digest(token) : null,
      token ? now() + 7 * 86400 : null,
      project.id,
      project.owner,
    ),
  ];
  if (visibility === "public")
    statements.push(
      env.PROJECTS.prepare(
        "INSERT OR IGNORE INTO public_history(id) SELECT id FROM projects WHERE id=? AND visibility='public'",
      ).bind(project.id),
    );
  const [updated] = await env.PROJECTS.batch(statements);
  if (!updated.results.length) missing();
  if (visibility === "public" || project.visibility === "public")
    await notifyMirror(env, ctx, services.fetchImpl);
  return json({ visibility, version, ...(token ? { token } : {}) });
}

async function publications(db, after) {
  const rows = await db
    .prepare(
      `SELECT h.id,p.title,p.game_id,p.login,p.owner,p.selected AS version,
    v.digest,v.created FROM public_history h LEFT JOIN projects p ON p.id=h.id AND p.visibility='public'
    LEFT JOIN versions v ON v.project=p.id AND v.number=p.selected WHERE h.id>? ORDER BY h.id LIMIT 100`,
    )
    .bind(after)
    .all();
  const items = rows.results.map((row) =>
    row.version ? row : { id: row.id, withdrawn: true },
  );
  return json({ items, next: items.length === 100 ? items.at(-1).id : null });
}

async function projectExport(files, project, versions) {
  const encode = new TextEncoder();
  const meta = {
    format: "simsima.community_project",
    schema_version: 1,
    title: project.title,
    game_id: project.game_id,
  };
  async function* chunks() {
    yield encode.encode(JSON.stringify(meta).slice(0, -1) + ',"versions":[');
    for (const [i, v] of versions.entries()) {
      const info = { number: v.number, sha256: v.digest, created: v.created };
      yield encode.encode(
        (i ? "," : "") + JSON.stringify(info).slice(0, -1) + ',"pack":',
      );
      yield await versionBytes(files, v);
      yield encode.encode("}");
    }
    yield encode.encode("]}");
  }
  const it = chunks();
  const stream = new ReadableStream({
    async pull(ctrl) {
      const v = await it.next();
      if (v.done) ctrl.close();
      else ctrl.enqueue(v.value);
    },
    cancel() {
      return it.return();
    },
  });
  return new Response(stream, {
    headers: {
      "content-type": "application/json",
      "content-disposition": 'attachment; filename="simsima-project.json"',
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
    },
  });
}

export async function cleanupFiles(env, fetchImpl) {
  const db = env.PROJECTS;
  await db.prepare("DELETE FROM upload_usage WHERE day<unixepoch()/86400").run();
  await db.prepare("DELETE FROM web_sessions WHERE expiry<unixepoch()").run();
  if (env.COMMUNITY_READ_ONLY === "true") return;
  const { results } = await db
    .prepare("SELECT object_key FROM file_gc WHERE due<=unixepoch() LIMIT 50")
    .all();
  for (const { object_key } of results) {
    await privateFiles(env, fetchImpl).delete(object_key);
    await db
      .prepare("DELETE FROM file_gc WHERE object_key=?")
      .bind(object_key)
      .run();
  }
}

export async function projectApi(request, env, ctx, services) {
  const url = new URL(request.url),
    path = url.pathname,
    method = request.method,
    db = env.PROJECTS;
  try {
    if (!db) fail("تخزين المجتمع غير متاح حاليًا.", 503);
    if (method !== "GET" && request.headers.get("origin") !== url.origin)
      fail("مصدر الطلب غير مسموح.", 403);
    if (
      env.COMMUNITY_READ_ONLY === "true" &&
      method !== "GET" &&
      path.startsWith("/v2/projects")
    )
      fail("الكتابة متوقفة للصيانة. يمكنك تنزيل إصداراتك وتصديرها.", 503);
    const auth = path.match(/^\/v2\/auth\/(start|poll|logout)$/);
    if (auth && method === "POST")
      return await webAuth(auth[1], request, env, services);
    if (path === "/v2/publications" && method === "GET")
      return await publications(db, url.searchParams.get("after") || "");
    if (path === "/v2/shared" && method === "POST") {
      const body = await readLimited(request, 1024);
      if (!/^[a-f0-9]{64}$/.test(body?.token || "")) missing();
      const v = await db
        .prepare(
          "SELECT v.* FROM projects p JOIN versions v ON v.project=p.id AND v.number=p.selected WHERE p.visibility='unlisted' AND p.link_hash=? AND p.link_expiry>unixepoch()",
        )
        .bind(await digest(body.token))
        .first();
      if (!v) missing();
      return await fileResponse(privateFiles(env, services.fetchImpl), v);
    }
    const author = await authorOf(request, db);
    if (path === "/v2/me" && method === "GET")
      return json({ user: author?.login || null });
    if (path === "/v2/projects") {
      if (!author) fail("سجّل الدخول أولًا.", 401);
      if (method === "GET") {
        const rows = await db
          .prepare(
            "SELECT id,title,game_id,visibility,selected,created FROM projects WHERE owner=? ORDER BY created DESC",
          )
          .bind(author.owner)
          .all();
        return json({ projects: rows.results });
      }
      if (method === "POST") {
        const data = await readLimited(request, 2048);
        const title = titleOf(data?.title),
          game = data?.game_id;
        if (
          typeof game !== "string" ||
          !game.trim() ||
          game.length > 160 ||
          /[\x00-\x1f]/.test(game)
        )
          fail("معرّف اللعبة غير صالح.", 422);
        const id = "sc_" + crypto.randomUUID().replaceAll("-", "");
        await db
          .prepare(
            "INSERT INTO projects(id,owner,login,title,game_id,created) VALUES(?,?,?,?,?,?)",
          )
          .bind(
            id,
            author.owner,
            author.login,
            title,
            game.trim(),
            new Date().toISOString(),
          )
          .run();
        return json({ id }, 201);
      }
    }
    const match = path.match(
      /^\/v2\/projects\/(sc_[0-9a-f]{32})(?:\/(versions|visibility|export))?(?:\/(\d{1,8})\/file)?$/,
    );
    if (!match) missing();
    const [, id, action, number] = match;
    const project = await db
      .prepare("SELECT * FROM projects WHERE id=?")
      .bind(id)
      .first();
    if (!project) missing();
    const owner = author?.owner === project.owner;
    if (action === "versions" && number && method === "GET") {
      if (
        !owner &&
        !(
          project.visibility === "public" && project.selected === Number(number)
        )
      )
        missing();
      const v = await db
        .prepare("SELECT * FROM versions WHERE project=? AND number=?")
        .bind(id, Number(number))
        .first();
      if (!v) missing();
      return await fileResponse(privateFiles(env, services.fetchImpl), v);
    }
    if (!owner || number) missing();
    if (!action && method === "DELETE") {
      await db
        .prepare("DELETE FROM projects WHERE id=? AND owner=?")
        .bind(id, author.owner)
        .run();
      await notifyMirror(env, ctx, services.fetchImpl);
      return json({ ok: true });
    }
    if (!action && method === "PATCH") {
      const data = await readLimited(request, 1024);
      await db
        .prepare("UPDATE projects SET title=? WHERE id=? AND owner=?")
        .bind(titleOf(data?.title), id, author.owner)
        .run();
      if (project.visibility === "public")
        await notifyMirror(env, ctx, services.fetchImpl);
      return json({ ok: true });
    }
    if (action === "versions" && method === "POST")
      return await addVersion(request, env, project, privateFiles(env, services.fetchImpl));
    if (action === "visibility" && method === "POST")
      return await setVisibility(request, env, project, ctx, services);
    if (method === "GET" && (!action || action === "export")) {
      const { results } = await db
        .prepare("SELECT * FROM versions WHERE project=? ORDER BY number DESC")
        .bind(id)
        .all();
      if (action === "export")
        return await projectExport(privateFiles(env, services.fetchImpl), project, results);
      return json({
        title: project.title,
        game_id: project.game_id,
        visibility: project.visibility,
        selected: project.selected,
        versions: results.map(({ number, digest, bytes, created }) => ({
          number,
          digest,
          bytes,
          created,
        })),
      });
    }
    missing();
  } catch (error) {
    if (error instanceof InputError)
      return json({ detail: error.message }, error.status);
    if (/(?:project|version) quota/.test(error?.message || ""))
      return json({ detail: "بلغت حصة التخزين أو الإصدارات." }, 429);
    return json({ detail: "تعذرت العملية. يمكنك إعادة المحاولة." }, 503);
  }
}
