import { InputError } from "./pack.js";

// The client only receives bytes from the Worker, never the backend key or a storage URL.
export function privateFiles(env, fetchImpl) {
  const origin = env.SUPABASE_URL;
  const bucket = env.SUPABASE_BUCKET;
  const secret = env.SUPABASE_STORAGE_KEY;
  if (!/^https:\/\/[a-z0-9-]+\.supabase\.co$/.test(origin || "") ||
      !/^[a-z0-9][a-z0-9_-]{0,62}$/.test(bucket || "") ||
      !secret?.startsWith("sb_secret_")) {
    throw new InputError("تخزين المجتمع غير متاح حاليًا.", 503);
  }
  const objectPath = "object/" + bucket;
  function versionKey(key) {
    if (!/^versions\/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(key))
      throw new Error("Invalid stored version key");
    return key;
  }
  async function request(path, method = "GET", options = {}) {
    const response = await fetchImpl(origin + "/storage/v1/" + path, {
      method,
      redirect: "error",
      cache: "no-store",
      headers: { apikey: secret, ...options.headers },
      body: options.body,
    });
    if (!response.ok) {
      await response.body?.cancel();
      throw new InputError("تعذر الوصول إلى ملف الإصدار في التخزين الخاص.", 503);
    }
    return response;
  }
  return {
    async get(key) {
      return request("object/authenticated/" + bucket + "/" + versionKey(key));
    },
    async put(key, bytes) {
      const target = objectPath + "/" + versionKey(key);
      const info = await (await request("bucket/" + bucket)).json();
      if (info.id !== bucket || info.public !== false)
        throw new InputError("يلزم مخزن خاص لحفظ إصدارات المجتمع.", 503);
      const uploaded = await request(target, "POST", {
        headers: { "content-type": "application/json", "x-upsert": "false", "cache-control": "max-age=0" },
        body: bytes,
      });
      await uploaded.body?.cancel();
    },
    async delete(key) {
      // Bulk removal is idempotent, including after an interrupted upload or cleanup.
      const removed = await request(objectPath, "DELETE", {
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ prefixes: [versionKey(key)] }),
      });
      await removed.body?.cancel();
    },
  };
}
