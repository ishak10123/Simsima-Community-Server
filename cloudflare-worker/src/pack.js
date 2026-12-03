export class InputError extends Error {
  constructor(message, status = 422) {
    super(message);
    this.status = status;
  }
}

export async function readLimited(request, limit) {
  if (Number(request.headers.get("content-length")) > limit)
    throw new InputError("تجاوز الملف الحجم المسموح.", 413);
  const reader = request.body?.getReader();
  if (!reader) throw new InputError("البيانات المطلوبة مفقودة.");
  const chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > limit) {
      await reader.cancel();
      throw new InputError("تجاوز الملف الحجم المسموح.", 413);
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.length;
  }
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    throw new InputError("يلزم ملف JSON بترميز UTF-8.");
  }
}

const clean = (value, max) =>
  typeof value === "string" ? value.trim().slice(0, max) : "";
const unsafeText = /[\uFB50-\uFDFF\uFE70-\uFEFE\u202A-\u202E]/u;
const credential =
  /-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----|\b(?:github_pat_|gh[pousr]_)[A-Za-z0-9_]{20,}\b/i;
export function validatePack(doc, gameId) {
  if (
    doc?.format !== "simsima.translation_pack" ||
    doc.pack_schema_version !== 1 ||
    !gameId ||
    doc.game?.game_id !== gameId ||
    !Array.isArray(doc.entries) ||
    !doc.entries.length ||
    doc.entries.length > 20000
  )
    throw new InputError("صيغة الحزمة أو اللعبة أو عدد الجمل غير صالح.");
  const game = { game_id: gameId };
  for (const key of [
    "title",
    "engine_id",
    "runtime_variant",
    "steam_appid",
    "build_id",
  ])
    game[key] = clean(doc.game[key], 200);
  game.executable_name = clean(doc.game.executable_name, 500)
    .split(/[\\/]/)
    .pop();
  let usable = false;
  const entries = doc.entries.map((row) => {
    if (
      !row ||
      !clean(row.source_raw, 40000) ||
      !clean(row.target_logical, 40000) ||
      row.source_raw.length > 40000 ||
      row.target_logical.length > 40000 ||
      unsafeText.test(row.target_logical)
    )
      throw new InputError("جملة غير صالحة أو نص عربي مشكّل بصريًا.");
    const entry = {
      source_raw: row.source_raw,
      target_logical: row.target_logical.trim(),
    };
    const options = {
      trust_level: ["candidate", "observed", "verified"],
      review_status: ["auto", "approved", "needs_review", "rejected"],
      origin: ["live_auto", "community_pack", "human_edited", "adapter"],
    };
    for (const [key, allowed] of Object.entries(options)) {
      const value = row[key] || allowed[0];
      if (!allowed.includes(value))
        throw new InputError("قيمة غير مدعومة في الحزمة.");
      entry[key] = value;
    }
    usable ||= ["auto", "approved"].includes(entry.review_status);
    for (const key of [
      "unit_id",
      "role",
      "anchor_key",
      "anchor_type",
      "source_lang",
      "target_lang",
    ]) {
      if (typeof row[key] === "string")
        entry[key] = clean(row[key], key === "anchor_key" ? 512 : 128);
    }
    return entry;
  });
  if (!usable)
    throw new InputError("تحتاج الحزمة إلى جملة صالحة واحدة على الأقل.");
  const data = JSON.stringify({
    format: doc.format,
    pack_schema_version: 1,
    game,
    source_language: clean(doc.source_language, 32) || "auto",
    target_language: clean(doc.target_language, 32) || "ar",
    entry_count: entries.length,
    entries,
  });
  if (credential.test(data))
    throw new InputError("تحتوي الحزمة على بيانات اعتماد. احذفها قبل الرفع.");
  return new TextEncoder().encode(data);
}
