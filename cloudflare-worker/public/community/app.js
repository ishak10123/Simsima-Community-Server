const view = document.querySelector("#view"),
  status = document.querySelector("#status");
const params = new URLSearchParams(location.search);
let signedIn = null,
  page = "explore",
  epoch = 0,
  polling = false;
const el = (tag, text, cls) => {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (cls) node.className = cls;
  return node;
};
const note = (text) => {
  status.textContent = text;
};
const api = async (path, method = "GET", body, headers = {}) => {
  const response = await fetch(path, {
    method,
    credentials: "same-origin",
    cache: "no-store",
    headers: { "content-type": "application/json", ...headers },
    ...(body === undefined
      ? {}
      : { body: typeof body === "string" ? body : JSON.stringify(body) }),
  });
  if (!response.ok) {
    const error = await response.json().catch(() => ({}));
    throw Error(error.detail || "تعذرت العملية. حاول مجددًا.");
  }
  return response;
};
function act(label, fn, cls) {
  const b = el("button", label, cls);
  b.type = "button";
  b.onclick = async () => {
    b.disabled = true;
    try {
      await fn();
    } catch (e) {
      note(e.message);
    } finally {
      b.disabled = false;
    }
  };
  return b;
}
const link = (label, path) => {
  const a = el("a", label, "link");
  a.href = path;
  return a;
};
function row(title, summary) {
  const card = el("article");
  card.append(el("h3", title), el("p", summary));
  return card;
}
function promptUser(title, detail, value) {
  const modal = document.querySelector("#prompt"),
    field = document.querySelector("#answer");
  document.querySelector("#question").textContent = title;
  document.querySelector("#explanation").textContent = detail;
  field.hidden = value === undefined;
  field.value = value || "";
  field.required = !field.hidden;
  modal.returnValue = "cancel";
  modal.showModal();
  return new Promise((resolve) =>
    modal.addEventListener(
      "close",
      () =>
        resolve(
          modal.returnValue === "confirm"
            ? field.hidden
              ? true
              : field.value.trim()
            : null,
        ),
      { once: true },
    ),
  );
}
async function user() {
  signedIn = (await (await api("/v2/me")).json()).user;
  document.querySelector("#auth").textContent = signedIn
    ? "خروج · " + signedIn
    : "تسجيل الدخول عبر GitHub";
}
async function login() {
  if (polling) return;
  if (signedIn) {
    await api("/v2/auth/logout", "POST");
    await user();
    await show(page);
    return;
  }
  const { authorize_url } = await (await api("/v2/auth/start", "POST")).json();
  const authorize = new URL(authorize_url);
  if (
    authorize.origin !== "https://github.com" ||
    authorize.pathname !== "/login/oauth/authorize"
  )
    throw Error("عنوان الدخول غير صالح.");
  const a = link("فتح GitHub وتسجيل الدخول", authorize.href);
  a.target = "_blank";
  a.rel = "noopener noreferrer";
  note("أكمل تسجيل الدخول في متصفح النظام ثم ارجع إلى هذه النافذة. ");
  status.append(a);
  a.click();
  polling = true;
  try {
    for (let i = 0; i < 180; i++) {
      await new Promise((r) => setTimeout(r, 3000));
      const result = await (await api("/v2/auth/poll", "POST")).json();
      if (result.status === "completed") {
        await user();
        await show("mine");
        return;
      }
      if (result.status !== "pending") break;
    }
    throw Error("انتهى طلب الدخول. حاول مجددًا.");
  } finally {
    polling = false;
  }
}
async function show(which) {
  const stamp = ++epoch;
  page = which;
  view.replaceChildren();
  note("");
  for (const name of ["explore", "mine"])
    document
      .querySelector("#" + name)
      .setAttribute("aria-current", name === which ? "page" : "false");
  const hero = el("div", undefined, "hero " + which);
  const heading = el("div", undefined, "hero-copy");
  heading.append(el("h1", which === "explore" ? "اكتشف ألعابك بالعربية" : "مساحتي"));
  hero.append(heading);
  view.append(hero);
  try {
    if (which === "explore") await explore(stamp);
    else await mine(stamp);
  } catch (e) {
    if (stamp === epoch) note(e.message);
  }
}
const vis = { private: "خاص", unlisted: "غير مدرج", public: "عام" };
async function explore(stamp) {
  const search = el("input");
  search.type = "search";
  search.placeholder = "ابحث باسم اللعبة أو معرّفها";
  search.setAttribute("aria-label", search.placeholder);
  const toolbar = el("div", undefined, "library-head");
  const title = el("h2", "مكتبة التعريبات");
  const list = el("div", undefined, "library");
  toolbar.append(title, search);
  view.append(toolbar, list);
  const { games } = await (await api("/v2/catalog")).json();
  if (stamp !== epoch) return;
  const draw = () => {
    list.replaceChildren();
    const needle = search.value.trim().toLowerCase();
    for (const g of games.filter((g) =>
      (g.game_name + " " + g.game_id).toLowerCase().includes(needle),
    )) {
      const card = el("button", undefined, "game-card");
      const monogram = el("span", (g.game_name || g.game_id).trim().slice(0, 1).toUpperCase(), "game-mark");
      monogram.setAttribute("aria-hidden", "true");
      const info = el("span", undefined, "game-info");
      info.append(el("strong", g.game_name || g.game_id), el("small", g.packs_count + " تعريب"));
      card.append(monogram, info, el("span", "←", "arrow"));
      card.onclick = () => game(g).catch(e => note(e.message));
      list.append(card);
    }
    if (!list.childElementCount)
      list.append(el("p", "لا توجد ألعاب تطابق البحث."));
  };
  search.oninput = draw;
  draw();
  const selected = games.find((g) => g.game_id === params.get("game"));
  if (selected) {
    const shortcuts = view.querySelector(".hero-copy");
    shortcuts.append(act("تعريبات " + (selected.game_name || selected.game_id), () => game(selected), "hero-action"));
  } else if (params.get("memory") === "1" && params.get("game")) {
    const shortcut = link("مراجعة تعريب لعبتي", "/community/memory?tool=review");
    shortcut.classList.add("hero-action");
    view.querySelector(".hero-copy").append(shortcut);
  }
}
async function game(g) {
  const stamp = ++epoch;
  view.replaceChildren(
    el("h1", g.game_name || g.game_id),
    act("كل الألعاب", () => show("explore")),
  );
  const data = await (
    await api("/v2/game?game=" + encodeURIComponent(g.game_id))
  ).json();
  if (stamp !== epoch) return;
  for (const pack of data.packs) {
    const ver = pack.latest_version;
    const card = row(
      pack.title,
      (pack.author?.display_name || "") +
        " · الإصدار " +
        ver.version_number +
        (ver.entry_count ? " · " + ver.entry_count + " جملة" : "") +
        (pack.pending_mirror ? " · قيد المزامنة مع GitHub" : ""),
    );
    const file =
      "/v1/packs/" +
      encodeURIComponent(pack.pack_id) +
      "/download?version=" +
      ver.version_number;
    card.append(
      link(
        "تنزيل الحزمة",
        pack.pack_id.startsWith("sc_")
          ? "/v2/projects/" +
              pack.pack_id +
              "/versions/" +
              ver.version_number +
              "/file"
          : file,
      ),
    );
    if (
      !pack.pending_mirror &&
      params.get("desktop") === "1" &&
      params.get("game") === g.game_id
    )
      card.append(
        link(
          "تطبيق على لعبتي",
          "/community/apply?" +
            new URLSearchParams({
              id: pack.pack_id,
              version: ver.version_number,
            }),
        ),
      );
    if (!pack.pending_mirror) {
      card.append(act("إبلاغ عن مشكلة", async () => {
        const reason = await promptUser("إبلاغ عن مشكلة في التعريب", "اكتب سبب البلاغ.", "");
        if (!reason) return;
        await api("/v1/packs/" + encodeURIComponent(pack.pack_id) + "/report", "POST", {
          reason, version_number: ver.version_number,
        });
        note("تم استلام البلاغ.");
      }));
    }
    view.append(card);
  }
}
async function mine(stamp) {
  const hero = view.querySelector(".hero-copy");
  if (params.get("memory") === "1") {
    const tools = el("div", undefined, "workspace");
    for (const [id, label, glyph] of [
      ["review", "مراجعة الجمل", "أ"],
      ["imports", "استيراد حزمة", "↓"],
      ["exports", "تصدير حزمة", "↑"],
    ]) {
      const entry = link(label, "/community/memory?tool=" + id);
      entry.className = "tool-link";
      const icon = el("i", glyph);
      icon.setAttribute("aria-hidden", "true");
      entry.prepend(icon);
      tools.append(entry);
    }
    view.append(el("h2", "ذاكرة اللعبة على جهازك"), tools);
  }
  view.append(el("h2", "مشاريعي"));
  if (!signedIn) {
    const empty = el("article", undefined, "empty");
    empty.append(
      el("p", "سجّل الدخول لحفظ تعريبك وإدارة إصداراته."),
      act("تسجيل الدخول عبر GitHub", login, "primary"),
    );
    view.append(empty);
    return;
  }
  const create = act("رفع تعريب جديد", () => uploadForm(null), "primary");
  hero.append(create);
  const data = await (await api("/v2/projects")).json();
  if (stamp !== epoch) return;
  if (!data.projects.length) {
    const empty = row("مساحة لمشروعك الأول", "ارفع حزمة التعريب لتحفظ إصداراتها وتختار من يستطيع تنزيلها.");
    empty.className = "empty";
    view.append(empty);
  }
  for (const p of data.projects) {
    const card = row(p.title, vis[p.visibility] + " · " + p.game_id);
    card.append(act("فتح المشروع", () => project(p.id)));
    view.append(card);
  }
}
function uploadForm(p) {
  ++epoch;
  view.replaceChildren(el("h1", p ? "إضافة إصدار" : "رفع تعريب خاص"));
  const form = el("form", undefined, "panel"),
    label = el("label", "ملف حزمة التعريب JSON"),
    file = el("input");
  file.type = "file";
  file.accept = ".json,application/json";
  file.required = true;
  label.append(file);
  form.append(label);
  const name = el("input");
  if (!p) {
    const title = el("label", "اسم المشروع");
    name.required = true;
    name.maxLength = 160;
    title.append(name);
    form.append(title);
  }
  form.append(
    el(
      "p",
      "الحد لكل ملف 2 MiB. يُحفظ الإصدار في مساحتك، ويمكنك اختيار مشاركته لاحقًا.",
    ),
  );
  const submit = el("button", "حفظ الإصدار", "primary");
  form.append(
    submit,
    act("رجوع", () => (p ? project(p.id) : show("mine"))),
  );
  view.append(form);
  let requestId = crypto.randomUUID(),
    created = p;
  file.onchange = () => {
    requestId = crypto.randomUUID();
    if (!p && !name.value)
      name.value = file.files[0]?.name.replace(/\.json$/i, "") || "";
  };
  form.onsubmit = async (event) => {
    event.preventDefault();
    submit.disabled = true;
    try {
      const f = file.files[0];
      if (!f || f.size > 2097152) throw Error("اختر ملف JSON حتى 2 MiB.");
      const raw = await f.text(),
        doc = JSON.parse(raw);
      if (doc.format !== "simsima.translation_pack" || !doc.game?.game_id)
        throw Error("اختر حزمة تعريب Simsima.");
      if (!created)
        created = await (
          await api("/v2/projects", "POST", {
            title: name.value,
            game_id: doc.game.game_id,
          })
        ).json();
      await api("/v2/projects/" + created.id + "/versions", "POST", raw, {
        "idempotency-key": requestId,
      });
      await project(created.id);
      note("حُفظ الإصدار.");
    } catch (e) {
      note(e instanceof SyntaxError ? "ملف JSON غير صالح." : e.message);
    } finally {
      submit.disabled = false;
    }
  };
}
async function project(id) {
  const stamp = ++epoch,
    base = "/v2/projects/" + id,
    p = await (await api(base)).json();
  if (stamp !== epoch) return;
  view.replaceChildren(
    el("h1", p.title),
    el("p", vis[p.visibility] + " · " + p.game_id),
  );
  note("");
  const controls = el("div", undefined, "actions");
  view.append(controls);
  controls.append(
    act("إضافة إصدار", () => uploadForm({ id }), "primary"),
    link("تصدير المشروع", base + "/export"),
    act("تعديل الاسم", async () => {
      const name = await promptUser("تعديل اسم المشروع", "", p.title);
      if (name) {
        await api(base, "PATCH", { title: name });
        await project(id);
      }
    }),
  );
  async function visibility(mode, version) {
    if (
      mode === "public" &&
      !(await promptUser(
        "نشر هذا الإصدار للجميع؟",
        "بتأكيد النشر تقر بأن لديك حق توزيع محتوى هذا الإصدار. سيُنشر الملف واسمك على GitHub، وقد تبقى نسخ منه في سجل Git أو لدى من نزّله بعد سحب النشر.",
      ))
    )
      return;
    const res = await (
      await api(base + "/visibility", "POST", {
        visibility: mode,
        version,
        public_consent: mode === "public",
      })
    ).json();
    await project(id);
    if (res.token) {
      const share = new URL("/community/", location.origin);
      share.hash = "share=" + res.token;
      const field = el("input", undefined, "sharebox");
      field.readOnly = true;
      field.setAttribute("aria-label", "رابط مشاركة الإصدار");
      field.value = share.href;
      note("رابط صالح 7 أيام. يمكن لمن يحمله تنزيل هذا الإصدار. ");
      status.append(
        field,
        act("نسخ الرابط", async () => {
          field.focus();
          field.select();
          try {
            await navigator.clipboard.writeText(field.value);
          } catch {
            if (!document.execCommand("copy")) {
              throw Error("الرابط محدّد. اضغط Ctrl+C لنسخه.");
            }
          }
        }),
      );
      field.select();
    } else
      note(
        mode === "public"
          ? "أُتيح الإصدار. ستظهر نسخته في مكتبة GitHub بعد المزامنة."
          : "أصبح المشروع خاصًا وأُبطلت روابطه.",
      );
  }
  if (p.visibility !== "private")
    controls.append(
      act("سحب المشاركة وجعله خاصًا", () => visibility("private")),
    );
  controls.append(
    act(
      "حذف المشروع",
      async () => {
        if (
          await promptUser(
            "حذف المشروع وإصداراته؟",
            "يمكنك تصدير نسخة قبل الحذف. تُبطل روابط المشاركة فورًا.",
          )
        ) {
          await api(base, "DELETE");
          await show("mine");
        }
      },
      "danger",
    ),
  );
  for (const v of p.versions) {
    const card = row(
      "الإصدار " + v.number,
      (p.selected === v.number ? vis[p.visibility] : "خاص") +
        " · " +
        new Date(v.created).toLocaleDateString("ar"),
    );
    card.append(
      link("تنزيل الإصدار", base + "/versions/" + v.number + "/file"),
      act("مشاركة برابط", () => visibility("unlisted", v.number)),
      act("نشر في المكتبة", () => visibility("public", v.number)),
    );
    view.append(card);
  }
  view.append(act("العودة إلى مساحتي", () => show("mine")));
}
async function shared(token) {
  history.replaceState(null, "", location.pathname);
  view.replaceChildren(el("h1", "تعريب تمت مشاركته معك"));
  view.append(
    act(
      "تنزيل الإصدار",
      async () => {
        const resp = await api("/v2/shared", "POST", { token });
        const url = URL.createObjectURL(await resp.blob());
        const a = link("تنزيل", url);
        a.download = "simsima-pack.json";
        a.click();
        setTimeout(() => URL.revokeObjectURL(url), 60000);
      },
      "primary",
    ),
  );
}
document.querySelector("#auth").onclick = () =>
  login().catch((e) => note(e.message));
for (const tab of ["explore", "mine"])
  document.querySelector("#" + tab).onclick = () => show(tab);
const token = new URLSearchParams(location.hash.slice(1)).get("share");
if (token) shared(token);
else {
  await user().catch(() => {});
  await show("explore");
}
