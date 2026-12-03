// Run explicitly before promoting a Worker version. Only the new random fixture is removed.
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { privateFiles } from "../src/storage.js";

const config = await readFile(new URL("../wrangler.toml", import.meta.url), "utf8");
function setting(name) {
  const value = config.match(new RegExp('^' + name + ' = "([^"]+)"$', "m"))?.[1];
  assert.ok(value, "Missing storage setting: " + name);
  return value;
}
const env = {
  SUPABASE_URL: setting("SUPABASE_URL"),
  SUPABASE_BUCKET: setting("SUPABASE_BUCKET"),
  SUPABASE_STORAGE_KEY: process.env.SUPABASE_STORAGE_KEY,
};
const files = privateFiles(env, fetch);
const key = "versions/" + randomUUID();
const content = new TextEncoder().encode(JSON.stringify({ test: "simsima-storage", id: randomUUID() }));
const base = env.SUPABASE_URL + "/storage/v1/object/";
try {
  await files.put(key, content);
  const downloaded = await files.get(key);
  assert.deepEqual(new Uint8Array(await downloaded.arrayBuffer()), content);
  for (const route of ["public/", "authenticated/"]) {
    const denied = await fetch(base + route + env.SUPABASE_BUCKET + "/" + key, {redirect:"error"});
    assert.ok([400, 401, 403, 404].includes(denied.status), "Anonymous storage read was not denied");
    await denied.body?.cancel();
  }
} finally {
  await files.delete(key);
}
const missing = await fetch(base + "authenticated/" + env.SUPABASE_BUCKET + "/" + key, {
  headers: {apikey: env.SUPABASE_STORAGE_KEY}, redirect: "error",
});
const result = await missing.json();
assert.ok([400, 404].includes(missing.status) &&
  (Number(result.statusCode) === 404 || ["NoSuchKey", "not_found"].includes(result.code)),
  "Deleted fixture must be absent from private storage");
console.log("Private bucket, upload, byte comparison, anonymous denial, and deletion verified.");
