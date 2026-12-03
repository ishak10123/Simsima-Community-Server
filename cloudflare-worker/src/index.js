/**
 * Simsima Community Gateway (Cloudflare Worker)
 *
 * Handles GitHub OAuth identity verification, stateless HMAC session tokens,
 * streamed submission staging to GitHub Actions, and pack issue reporting,
 * while translation packs and indexes live directly in GitHub.
 */

import { projectApi, cleanupFiles } from "./projects.js";
import { InputError } from "./pack.js";
import { visibleGames, visiblePacks } from "./discovery.js";

const JSON_HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
};

const MAX_PACK_BYTES_DEFAULT = 16 * 1024 * 1024;
const SESSION_TTL_SECONDS = 30 * 24 * 3600;
const OAUTH_FLOW_TTL_SECONDS = 900;
const OAUTH_COMPLETED_TTL_SECONDS = 300;
const AUTHOR_SUBMISSIONS_TTL_SECONDS = 24 * 3600;

function jsonResponse(payload, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { ...JSON_HEADERS, ...extraHeaders },
  });
}

function errorResponse(detail, status = 400) {
  return jsonResponse({ detail: String(detail || "Error") }, status);
}

function htmlResponse(html, status = 200) {
  return new Response(html, {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
    },
  });
}

function escapeHtml(text) {
  return String(text || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function utf8ToB64Url(text) {
  const bytes = new TextEncoder().encode(String(text));
  return bytesToB64Url(bytes);
}

function bytesToB64Url(bytes) {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function b64UrlToBytes(b64url) {
  const padded = String(b64url || "")
    .replace(/-/g, "+")
    .replace(/_/g, "/")
    .padEnd(Math.ceil(String(b64url || "").length / 4) * 4, "=");
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function b64UrlToUtf8(b64url) {
  return new TextDecoder().decode(b64UrlToBytes(b64url));
}

async function sha256Hex(input) {
  const data =
    typeof input === "string" ? new TextEncoder().encode(input) : new Uint8Array(input);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function gameIndexFilename(gameId) {
  const raw = String(gameId || "").trim();
  const digest = (await sha256Hex(raw)).slice(0, 12);
  const slug =
    raw
      .replace(/[^A-Za-z0-9_-]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 32) || "game";
  return `${slug}-${digest}.json`;
}

async function importHmacKey(secret, usage) {
  const keyBytes = new TextEncoder().encode(String(secret || ""));
  if (keyBytes.length < 16) {
    throw new Error("SIMSIMA_SESSION_SECRET must be at least 16 characters.");
  }
  return crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    [usage]
  );
}

export async function signSessionToken(payload, secret) {
  const headerB64 = utf8ToB64Url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payloadB64 = utf8ToB64Url(JSON.stringify(payload));
  const signingInput = `${headerB64}.${payloadB64}`;
  const key = await importHmacKey(secret, "sign");
  const sigBuf = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(signingInput)
  );
  const sigB64 = bytesToB64Url(new Uint8Array(sigBuf));
  return `${signingInput}.${sigB64}`;
}

export async function verifySessionToken(token, secret, kv = null) {
  const parts = String(token || "").trim().split(".");
  if (parts.length !== 3) {
    return null;
  }
  const [headerB64, payloadB64, sigB64] = parts;
  let sigBytes;
  try {
    sigBytes = b64UrlToBytes(sigB64);
  } catch {
    return null;
  }
  const signingInput = `${headerB64}.${payloadB64}`;
  let key;
  try {
    key = await importHmacKey(secret, "verify");
  } catch {
    return null;
  }
  const valid = await crypto.subtle.verify(
    "HMAC",
    key,
    sigBytes,
    new TextEncoder().encode(signingInput)
  );
  if (!valid) {
    return null;
  }
  let payload;
  try {
    payload = JSON.parse(b64UrlToUtf8(payloadB64));
  } catch {
    return null;
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (!payload || typeof payload !== "object" || Number(payload.exp || 0) <= nowSec) {
    return null;
  }
  if (kv && payload.jti) {
    const revoked = await kv.get(`revoked:${payload.jti}`);
    if (revoked) {
      return null;
    }
  }
  return payload;
}

function getRepoConfig(env) {
  const repoSlug = String(env.SIMSIMA_PACKS_REPO || "ishak10123/Simsima-Community-Packs").trim();
  const branch = String(env.SIMSIMA_PACKS_BRANCH || "main").trim() || "main";
  const maxPackBytes = Math.max(
    1024,
    Number(env.SIMSIMA_MAX_PACK_BYTES || MAX_PACK_BYTES_DEFAULT) || MAX_PACK_BYTES_DEFAULT
  );
  const adminIds = new Set(
    String(env.SIMSIMA_ADMIN_GITHUB_IDS || "")
      .split(",")
      .map((s) => s.trim())
      .filter((s) => /^\d+$/.test(s))
  );
  return { repoSlug, branch, maxPackBytes, adminIds };
}

function randomHex(byteLength = 24) {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function githubHeaders(token, accept = "application/vnd.github+json") {
  const headers = {
    Accept: accept,
    "User-Agent": "Simsima-Community-Gateway",
    "X-GitHub-Api-Version": "2022-11-28",
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  return headers;
}

async function fetchAuthorPolicy(githubUserId, env, fetchImpl) {
  const { repoSlug, branch, adminIds } = getRepoConfig(env);
  const uidStr = String(githubUserId);
  let trustTier = adminIds.has(uidStr) ? "moderator" : "new";
  let autoPublishNewAuthors = false;
  const rawUrl = `https://raw.githubusercontent.com/${repoSlug}/${branch}/config/authors.json`;
  try {
    const resp = await fetchImpl(rawUrl, {
      headers: { "User-Agent": "Simsima-Community-Gateway" },
    });
    if (resp.ok) {
      const cfg = await resp.json();
      autoPublishNewAuthors = Boolean(cfg?.auto_publish_new_authors);
      if (trustTier !== "moderator") {
        const tier = String(cfg?.authors?.[uidStr]?.trust_tier || "")
          .trim()
          .toLowerCase();
        if (["new", "trusted", "moderator", "banned"].includes(tier)) {
          trustTier = tier;
        }
      }
    }
  } catch {
    // Fall back safely to defaults
  }
  return { trustTier, autoPublishNewAuthors };
}

async function fetchAuthorTrustTier(githubUserId, env, fetchImpl) {
  const policy = await fetchAuthorPolicy(githubUserId, env, fetchImpl);
  return policy.trustTier;
}

async function resolveStagingReleaseId(env, fetchImpl) {
  if (env.SIMSIMA_STAGING_RELEASE_ID) {
    return String(env.SIMSIMA_STAGING_RELEASE_ID).trim();
  }
  if (env.AUTH_KV) {
    const cached = await env.AUTH_KV.get("config:staging_release_id");
    if (cached) {
      return String(cached).trim();
    }
  }
  const { repoSlug } = getRepoConfig(env);
  const resp = await fetchImpl(
    `https://api.github.com/repos/${repoSlug}/releases?per_page=20`,
    { headers: githubHeaders(env.SIMSIMA_REPO_TOKEN) }
  );
  if (!resp.ok) {
    throw new Error(`Unable to list releases (${resp.status})`);
  }
  const releases = await resp.json();
  const staging = Array.isArray(releases)
    ? releases.find((r) => r && r.tag_name === "staging-inbox")
    : null;
  if (!staging || !staging.id) {
    throw new Error("staging-inbox draft release not found in packs repository.");
  }
  const idStr = String(staging.id);
  if (env.AUTH_KV) {
    await env.AUTH_KV.put("config:staging_release_id", idStr, { expirationTtl: 3600 });
  }
  return idStr;
}

async function checkRateLimit(kv, key, maxHits, windowSeconds) {
  if (!kv) {
    return true;
  }
  const currentRaw = await kv.get(key);
  const count = Number(currentRaw || 0) || 0;
  if (count >= maxHits) {
    return false;
  }
  await kv.put(key, String(count + 1), { expirationTtl: windowSeconds });
  return true;
}

async function requireAuthenticatedAuthor(request, env, fetchImpl) {
  const authHeader = request.headers.get("authorization") || "";
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  if (!match) {
    return { error: errorResponse("Authentication required.", 401) };
  }
  const payload = await verifySessionToken(
    match[1],
    env.SIMSIMA_SESSION_SECRET,
    env.AUTH_KV
  );
  if (!payload) {
    return { error: errorResponse("Invalid or expired session token.", 401) };
  }
  const policy = await fetchAuthorPolicy(payload.github_user_id, env, fetchImpl);
  const trustTier = policy.trustTier;
  if (trustTier === "banned") {
    return { error: errorResponse("Contributor account is banned.", 403) };
  }
  return {
    session: payload,
    auto_publish_new_authors: policy.autoPublishNewAuthors,
    author: {
      author_id: String(payload.author_id || `gh_${payload.github_user_id}`),
      github_user_id: Number(payload.github_user_id),
      github_login: String(payload.github_login || ""),
      display_name: String(payload.display_name || payload.github_login || ""),
      avatar_url: String(payload.avatar_url || ""),
      trust_tier: trustTier,
    },
  };
}

function ensureConfigured(env, keys) {
  for (const key of keys) {
    if (!env[key] || !String(env[key]).trim()) {
      return `Missing required server configuration: ${key}`;
    }
  }
  return "";
}

async function handleGithubStart(request, env) {
  const missing = ensureConfigured(env, [
    "SIMSIMA_GITHUB_CLIENT_ID",
    "SIMSIMA_GITHUB_CLIENT_SECRET",
    "SIMSIMA_SESSION_SECRET",
  ]);
  if (missing) {
    return errorResponse(missing, 503);
  }
  if (!env.AUTH_KV) {
    return errorResponse("AUTH_KV binding is not configured.", 503);
  }
  const clientIp = request.headers.get("cf-connecting-ip") || "unknown";
  const allowed = await checkRateLimit(env.AUTH_KV, `rl:auth:${clientIp}`, 30, 300);
  if (!allowed) {
    return errorResponse("Rate limit exceeded. Try again in a few minutes.", 429);
  }

  const flowId = `flow_${randomHex(16)}`;
  const pollSecret = randomHex(24);
  const state = randomHex(20);
  const verifier = randomHex(32);
  const challenge = bytesToB64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
  const pollSecretHash = await sha256Hex(pollSecret);
  const expiresAt = new Date(Date.now() + OAUTH_FLOW_TTL_SECONDS * 1000).toISOString();

  await env.AUTH_KV.put(
    `oauth_flow:${flowId}`,
    JSON.stringify({
      status: "pending",
      poll_secret_hash: pollSecretHash,
      verifier,
      state,
      expires_at: expiresAt,
    }),
    { expirationTtl: OAUTH_FLOW_TTL_SECONDS }
  );
  await env.AUTH_KV.put(`oauth_state:${state}`, flowId, {
    expirationTtl: OAUTH_FLOW_TTL_SECONDS,
  });

  const origin = new URL(request.url).origin;
  const callbackUrl = `${origin}/v1/auth/github/callback`;
  const params = new URLSearchParams({
    client_id: String(env.SIMSIMA_GITHUB_CLIENT_ID).trim(),
    redirect_uri: callbackUrl,
    code_challenge: challenge,
    code_challenge_method: "S256",
    state,
  });
  return jsonResponse({
    flow_id: flowId,
    poll_secret: pollSecret,
    authorize_url: `https://github.com/login/oauth/authorize?${params.toString()}`,
    expires_at: expiresAt,
  });
}

async function handleGithubCallback(request, env, fetchImpl) {
  if (!env.AUTH_KV) {
    return htmlResponse("<h1>Server Error</h1><p>AUTH_KV is not configured.</p>", 503);
  }
  const url = new URL(request.url);
  const state = (url.searchParams.get("state") || "").trim();
  const code = (url.searchParams.get("code") || "").trim();
  const oauthError = (url.searchParams.get("error") || "").trim();

  if (!state) {
    return htmlResponse("<h1>خطأ في التفويض</h1><p>معامل state مفقود.</p>", 400);
  }
  const flowId = await env.AUTH_KV.get(`oauth_state:${state}`);
  if (!flowId) {
    return htmlResponse("<h1>انتهت صلاحية جلسة الدخول</h1><p>أعد المحاولة من نافذة Simsima.</p>", 400);
  }
  await env.AUTH_KV.delete(`oauth_state:${state}`);

  const flowRaw = await env.AUTH_KV.get(`oauth_flow:${flowId}`);
  if (!flowRaw) {
    return htmlResponse("<h1>انتهت صلاحية الطلب</h1>", 400);
  }
  const flow = JSON.parse(flowRaw);
  if (flow.state !== state) {
    return htmlResponse("<h1>معامل تحقق غير صالح</h1>", 400);
  }

  const failFlow = async (errMsg, statusCode = 400) => {
    await env.AUTH_KV.put(
      `oauth_flow:${flowId}`,
      JSON.stringify({
        status: "failed",
        poll_secret_hash: flow.poll_secret_hash,
        error: errMsg,
      }),
      { expirationTtl: OAUTH_COMPLETED_TTL_SECONDS }
    );
    return htmlResponse(
      `<html dir="rtl" lang="ar"><body style="font-family:sans-serif;padding:2rem;"><h2>تعذر تسجيل الدخول</h2><p>${escapeHtml(
        errMsg
      )}</p></body></html>`,
      statusCode
    );
  };

  if (oauthError) {
    return failFlow(url.searchParams.get("error_description") || oauthError, 400);
  }
  if (!code) {
    return failFlow("رمز التفويض (code) مفقود من GitHub.", 400);
  }

  let ghToken = "";
  try {
    const tokenResp = await fetchImpl("https://github.com/login/oauth/access_token", {
      method: "POST",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
        "User-Agent": "Simsima-Community-Gateway",
      },
      body: JSON.stringify({
        client_id: String(env.SIMSIMA_GITHUB_CLIENT_ID || "").trim(),
        client_secret: String(env.SIMSIMA_GITHUB_CLIENT_SECRET || "").trim(),
        code,
        redirect_uri: `${url.origin}/v1/auth/github/callback`,
        ...(flow.verifier ? {code_verifier:flow.verifier} : {}),
      }),
    });
    const tokenData = await tokenResp.json();
    ghToken = String(tokenData?.access_token || "").trim();
    if (!tokenResp.ok || !ghToken) {
      return failFlow(
        "GitHub token exchange failed.",
        502
      );
    }

    const userResp = await fetchImpl("https://api.github.com/user", {
      headers: githubHeaders(ghToken),
    });
    if (!userResp.ok) {
      return failFlow("تعذر قراءة ملف المستخدم من GitHub.", 502);
    }
    const ghUser = await userResp.json();
    // Discard upstream GitHub token immediately by leaving scope unpersisted.
    ghToken = "";

    const ghUserId = Number(ghUser?.id || 0);
    const ghLogin = String(ghUser?.login || "").trim();
    if (!ghUserId || !ghLogin) {
      return failFlow("استجابة GitHub لم تتضمن معرف المستخدم.", 502);
    }

    const trustTier = await fetchAuthorTrustTier(ghUserId, env, fetchImpl);
    if (trustTier === "banned") {
      return failFlow("تم حظر هذا الحساب من النشر في مجتمع Simsima.", 403);
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const expSec = nowSec + SESSION_TTL_SECONDS;
    const sessionExpiresAt = new Date(expSec * 1000).toISOString();
    const author = {
      author_id: `gh_${ghUserId}`,
      github_user_id: ghUserId,
      github_login: ghLogin,
      display_name: String(ghUser?.name || ghLogin).trim() || ghLogin,
      avatar_url: String(ghUser?.avatar_url || "").trim(),
      trust_tier: trustTier,
    };
    const accessToken = await signSessionToken(
      {
        jti: randomHex(12),
        iat: nowSec,
        exp: expSec,
        ...author,
      },
      env.SIMSIMA_SESSION_SECRET
    );

    await env.AUTH_KV.put(
      `oauth_flow:${flowId}`,
      JSON.stringify({
        status: "completed",
        poll_secret_hash: flow.poll_secret_hash,
        access_token: accessToken,
        expires_at: sessionExpiresAt,
        author,
      }),
      { expirationTtl: OAUTH_COMPLETED_TTL_SECONDS }
    );

    return htmlResponse(
      `<html dir="rtl" lang="ar"><head><meta charset="utf-8"><title>تم تسجيل الدخول — Simsima</title></head><body style="font-family:system-ui,sans-serif;background:#111827;color:#f3f4f6;padding:2.5rem;text-align:center;"><h2>تم تسجيل الدخول بحساب GitHub بنجاح (@${escapeHtml(
        ghLogin
      )})</h2><p>يمكنك إغلاق هذه الصفحة والعودة إلى برنامج <strong>Simsima</strong>.</p></body></html>`,
      200
    );
  } catch (err) {
    ghToken = "";
    return failFlow("Unexpected OAuth error.", 502);
  }
}

async function handleGithubPoll(request, env) {
  if (!env.AUTH_KV) {
    return errorResponse("AUTH_KV binding is not configured.", 503);
  }
  let body;
  try {
    body = await request.json();
  } catch {
    return errorResponse("Invalid JSON body.", 400);
  }
  const flowId = String(body?.flow_id || "").trim();
  const pollSecret = String(body?.poll_secret || "").trim();
  if (!flowId || !pollSecret) {
    return errorResponse("flow_id and poll_secret are required.", 400);
  }
  const flowRaw = await env.AUTH_KV.get(`oauth_flow:${flowId}`);
  if (!flowRaw) {
    return jsonResponse({ status: "expired", error: "Authentication flow expired." });
  }
  const flow = JSON.parse(flowRaw);
  const suppliedHash = await sha256Hex(pollSecret);
  if (suppliedHash !== flow.poll_secret_hash) {
    return errorResponse("Invalid poll_secret.", 403);
  }
  if (flow.status === "pending") {
    return jsonResponse({ status: "pending" });
  }
  await env.AUTH_KV.delete(`oauth_flow:${flowId}`);
  if (flow.status === "failed") {
    return jsonResponse({ status: "failed", error: flow.error || "GitHub login failed." });
  }
  return jsonResponse({
    status: "completed",
    access_token: flow.access_token,
    expires_at: flow.expires_at,
    author: flow.author,
  });
}

async function handleLogout(request, env, fetchImpl) {
  const auth = await requireAuthenticatedAuthor(request, env, fetchImpl);
  if (auth.error) {
    return auth.error;
  }
  const jti = auth.session?.jti;
  if (env.AUTH_KV && jti) {
    const remaining = Math.max(
      60,
      Number(auth.session.exp || 0) - Math.floor(Date.now() / 1000)
    );
    await env.AUTH_KV.put(`revoked:${jti}`, "1", { expirationTtl: remaining });
  }
  return jsonResponse({ ok: true });
}

async function handleGetMe(request, env, fetchImpl) {
  const auth = await requireAuthenticatedAuthor(request, env, fetchImpl);
  if (auth.error) {
    return auth.error;
  }
  const { repoSlug, branch } = getRepoConfig(env);
  const authorUrl = `https://raw.githubusercontent.com/${repoSlug}/${branch}/index/authors/gh_${auth.author.github_user_id}.json`;
  let packs = [];
  try {
    const resp = await fetchImpl(authorUrl, {
      headers: { "User-Agent": "Simsima-Community-Gateway" },
    });
    if (resp.ok) {
      const data = await resp.json();
      if (Array.isArray(data?.packs)) {
        packs = data.packs;
      }
    }
  } catch {
    packs = [];
  }
  return jsonResponse({ author: auth.author, packs });
}

async function handleListGamePacks(request, env, fetchImpl, encodedGameId) {
  let gameId;
  try {
    gameId = decodeURIComponent(encodedGameId || "").trim();
  } catch {
    return errorResponse("Invalid game_id encoding.", 400);
  }
  if (!gameId) {
    return jsonResponse({ game_id: "", packs: [] });
  }
  const url = new URL(request.url);
  const targetLang = (url.searchParams.get("target_lang") || "").trim().toLowerCase();
  const { repoSlug, branch } = getRepoConfig(env);
  const filename = await gameIndexFilename(gameId);
  const rawUrl = `https://raw.githubusercontent.com/${repoSlug}/${branch}/index/games/${filename}`;
  const resp = await fetchImpl(rawUrl, {
    headers: { "User-Agent": "Simsima-Community-Gateway" },
  });
  if (resp.status === 404) {
    return jsonResponse({ game_id: gameId, packs: [] });
  }
  if (!resp.ok) {
    return errorResponse(`Failed to read game index from GitHub (${resp.status})`, 502);
  }
  const data = await resp.json();
  let packs = Array.isArray(data?.packs) ? data.packs : [];
  if (env.PROJECTS && packs.some(pack => pack.pack_id?.startsWith("sc_"))) {
    packs = (await visiblePacks(env, gameId, packs)).filter(pack => !pack.pending_mirror);
  }
  if (targetLang) {
    packs = packs.filter(
      (p) => String(p?.target_lang || "").trim().toLowerCase() === targetLang
    );
  }
  return jsonResponse({ game_id: gameId, packs });
}

async function handleDownloadPack(request, env, fetchImpl, encodedPackId) {
  const packId = decodeURIComponent(encodedPackId || "").trim();
  if (!/^[A-Za-z0-9_-]{3,80}$/.test(packId)) {
    return errorResponse("Invalid pack_id.", 400);
  }
  const { repoSlug, branch } = getRepoConfig(env);
  const url = new URL(request.url);
  let version = Number(url.searchParams.get("version") || 0);
  if (packId.startsWith("sc_")) {
    const project = env.PROJECTS && await env.PROJECTS.prepare("SELECT selected FROM projects WHERE id=? AND visibility='public'").bind(packId).first();
    if (!project || (version && project.selected!==version)) return errorResponse("Pack not found.",404);
    version = project.selected;
  }
  if (!version || version < 1) {
    const metaResp = await fetchImpl(
      `https://raw.githubusercontent.com/${repoSlug}/${branch}/packs/${packId}/metadata.json`,
      { headers: { "User-Agent": "Simsima-Community-Gateway" } }
    );
    if (metaResp.status === 404) {
      return errorResponse("Pack not found.", 404);
    }
    if (!metaResp.ok) {
      return errorResponse(`Unable to read pack metadata (${metaResp.status})`, 502);
    }
    const meta = await metaResp.json();
    version = Number(meta?.published_version || meta?.latest_version || 0);
  }
  if (!version || version < 1) {
    return errorResponse("No published version available.", 404);
  }
  const packResp = await fetchImpl(
    `https://raw.githubusercontent.com/${repoSlug}/${branch}/packs/${packId}/v${version}.json`,
    { headers: { "User-Agent": "Simsima-Community-Gateway" } }
  );
  if (packResp.status === 404) {
    return errorResponse("Pack version not found.", 404);
  }
  if (!packResp.ok) {
    return errorResponse(`Failed to fetch pack from GitHub (${packResp.status})`, 502);
  }
  return new Response(packResp.body, {
    status: 200,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": packId.startsWith("sc_") ? "no-store" : "public, max-age=300",
      "content-disposition": `attachment; filename="${packId}-v${version}.json"`,
    },
  });
}

async function fetchPackMetadataFromRepo(packId, env, fetchImpl) {
  const { repoSlug, branch } = getRepoConfig(env);
  const resp = await fetchImpl(
    `https://api.github.com/repos/${repoSlug}/contents/packs/${encodeURIComponent(
      packId
    )}/metadata.json?ref=${encodeURIComponent(branch)}`,
    { headers: githubHeaders(env.SIMSIMA_REPO_TOKEN, "application/vnd.github.raw+json") }
  );
  if (resp.status === 404) {
    return null;
  }
  if (!resp.ok) {
    throw new Error(`Unable to inspect pack metadata (${resp.status})`);
  }
  return resp.json();
}

async function handlePublishSubmission(request, env, fetchImpl, targetPackId = "") {
  const missing = ensureConfigured(env, ["SIMSIMA_REPO_TOKEN", "SIMSIMA_SESSION_SECRET"]);
  if (missing) {
    return errorResponse(missing, 503);
  }
  const auth = await requireAuthenticatedAuthor(request, env, fetchImpl);
  if (auth.error) {
    return auth.error;
  }
  if (env.AUTH_KV) {
    const allowed = await checkRateLimit(
      env.AUTH_KV,
      `rl:pub:${auth.author.github_user_id}`,
      20,
      3600
    );
    if (!allowed) {
      return errorResponse("تم تجاوز الحد المؤقت لعمليات النشر، حاول لاحقًا.", 429);
    }
  }

  let form;
  try {
    form = await request.formData();
  } catch {
    return errorResponse("Invalid multipart form upload.", 400);
  }
  const file = form.get("file");
  if (!file || typeof file.stream !== "function") {
    return errorResponse("Missing uploaded pack file.", 400);
  }
  const { repoSlug, maxPackBytes } = getRepoConfig(env);
  if (!file.size || file.size <= 0) {
    return errorResponse("Uploaded pack file is empty.", 400);
  }
  if (file.size > maxPackBytes) {
    return errorResponse(`Pack exceeds maximum allowed size (${maxPackBytes} bytes).`, 413);
  }

  const cleanPackId = String(targetPackId || "").trim();
  if (cleanPackId.startsWith("sc_")) return errorResponse("يتم تحديث هذا المشروع من مساحتي.",409);
  const title = String(form.get("title") || "").trim();
  const description = String(form.get("description") || "").trim();
  const releaseNotes = String(form.get("release_notes") || "").trim();
  let nextVersion = 1;

  if (!cleanPackId) {
    if (title.length < 2) {
      return errorResponse("عنوان التعريب يجب أن يحتوي على حرفين على الأقل.", 422);
    }
  } else {
    if (!/^[A-Za-z0-9_-]{3,80}$/.test(cleanPackId)) {
      return errorResponse("Invalid pack_id.", 400);
    }
    let existingMeta;
    try {
      existingMeta = await fetchPackMetadataFromRepo(cleanPackId, env, fetchImpl);
    } catch (err) {
      return errorResponse(err?.message || "Failed to load pack metadata.", 502);
    }
    if (!existingMeta) {
      return errorResponse("التعريب المطلوب تحديثه غير موجود.", 404);
    }
    const ownerUid = Number(existingMeta?.author?.github_user_id || 0);
    if (ownerUid !== auth.author.github_user_id && auth.author.trust_tier !== "moderator") {
      return errorResponse("لا تملك صلاحية تحديث هذا التعريب.", 403);
    }
    nextVersion = Number(existingMeta.latest_version || 1) + 1;
  }

  let releaseId;
  try {
    releaseId = await resolveStagingReleaseId(env, fetchImpl);
  } catch (err) {
    return errorResponse(err?.message || "Staging release unavailable.", 502);
  }

  const submissionId = `sub_${randomHex(12)}`;
  const uploadUrl = `https://uploads.github.com/repos/${repoSlug}/releases/${releaseId}/assets?name=${encodeURIComponent(
    `${submissionId}.json`
  )}`;
  const uploadResp = await fetchImpl(uploadUrl, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.SIMSIMA_REPO_TOKEN}`,
      Accept: "application/vnd.github+json",
      "Content-Type": "application/octet-stream",
      "Content-Length": String(file.size),
      "User-Agent": "Simsima-Community-Gateway",
    },
    body: file.stream(),
  });
  if (!uploadResp.ok) {
    return errorResponse(
      `Failed to stage pack upload on GitHub (${uploadResp.status}).`,
      502
    );
  }
  const uploadedAsset = await uploadResp.json();
  const assetId = Number(uploadedAsset?.id || 0);

  const dispatchResp = await fetchImpl(
    `https://api.github.com/repos/${repoSlug}/dispatches`,
    {
      method: "POST",
      headers: {
        ...githubHeaders(env.SIMSIMA_REPO_TOKEN),
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        event_type: "simsima-pack-submit",
        client_payload: {
          submission_id: submissionId,
          asset_id: assetId,
          pack_id: cleanPackId,
          title,
          description,
          release_notes: releaseNotes,
          author_github_user_id: auth.author.github_user_id,
          author_github_login: auth.author.github_login,
          author_display_name: auth.author.display_name,
          author_avatar_url: auth.author.avatar_url,
        },
      }),
    }
  );
  if (!dispatchResp.ok) {
    // Clean up orphaned asset best-effort
    if (assetId > 0) {
      await fetchImpl(
        `https://api.github.com/repos/${repoSlug}/releases/assets/${assetId}`,
        { method: "DELETE", headers: githubHeaders(env.SIMSIMA_REPO_TOKEN) }
      ).catch(() => {});
    }
    return errorResponse(`Failed to trigger GitHub validation workflow (${dispatchResp.status}).`, 502);
  }

  const willAutoPublish =
    ["trusted", "moderator"].includes(auth.author.trust_tier) ||
    Boolean(auth.auto_publish_new_authors);
  if (env.AUTH_KV) {
    await env.AUTH_KV.put(
      `sub:${submissionId}`,
      JSON.stringify({
        submission_id: submissionId,
        pack_id: cleanPackId,
        version_number: nextVersion,
        author_github_user_id: auth.author.github_user_id,
        status: "queued",
        created_at: new Date().toISOString(),
      }),
      { expirationTtl: AUTHOR_SUBMISSIONS_TTL_SECONDS }
    );
  }

  return jsonResponse(
    {
      status: "queued",
      queued_on_github: true,
      submission_id: submissionId,
      pack_id: cleanPackId,
      latest_version: nextVersion,
      published_immediately: willAutoPublish,
      message: willAutoPublish
        ? "تم استلام التعريب، وجارٍ التحقق منه وفهرسته على GitHub خلال ثوانٍ."
        : "تم استلام التعريب وإرساله كطلب مراجعة (PR) إلى مستودع المجتمع على GitHub.",
    },
    202
  );
}

async function handleReportPack(request, env, fetchImpl, encodedPackId) {
  const missing = ensureConfigured(env, ["SIMSIMA_REPO_TOKEN"]);
  if (missing) {
    return errorResponse(missing, 503);
  }
  const packId = decodeURIComponent(encodedPackId || "").trim();
  if (!/^[A-Za-z0-9_-]{3,80}$/.test(packId)) {
    return errorResponse("Invalid pack_id.", 400);
  }
  const clientIp = request.headers.get("cf-connecting-ip") || "unknown";
  if (env.AUTH_KV) {
    const allowed = await checkRateLimit(env.AUTH_KV, `rl:rep:${clientIp}`, 10, 3600);
    if (!allowed) {
      return errorResponse("تم تجاوز حد البلاغات المؤقت.", 429);
    }
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return errorResponse("Invalid JSON body.", 400);
  }
  const reason = String(body?.reason || "").trim();
  const details = String(body?.details || "").trim();
  const versionNumber = Number(body?.version_number || 0) || 0;
  if (reason.length < 3) {
    return errorResponse("يرجى كتابة سبب واضح للبلاغ (3 أحرف على الأقل).", 422);
  }

  let meta;
  try {
    meta = await fetchPackMetadataFromRepo(packId, env, fetchImpl);
  } catch (err) {
    return errorResponse(err?.message || "Unable to verify pack.", 502);
  }
  if (!meta) {
    return errorResponse("التعريب المبلغ عنه غير موجود.", 404);
  }

  let reporterTag = "زائر بدون تسجيل";
  const authHeader = request.headers.get("authorization") || "";
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  if (match && env.SIMSIMA_SESSION_SECRET) {
    const session = await verifySessionToken(
      match[1],
      env.SIMSIMA_SESSION_SECRET,
      env.AUTH_KV
    );
    if (session?.github_login) {
      reporterTag = `@${session.github_login} (id:${session.github_user_id})`;
    }
  }

  const { repoSlug } = getRepoConfig(env);
  if (env.PROJECTS) {
    const report = await env.PROJECTS.prepare("INSERT INTO reports(pack,reason,detail,created) VALUES(?,?,?,?) RETURNING id")
      .bind(packId, reason.slice(0,200), details.slice(0,2000), new Date().toISOString()).first();
    return jsonResponse({ok:true, report_id:report.id});
  }
  const issueResp = await fetchImpl(`https://api.github.com/repos/${repoSlug}/issues`, {
    method: "POST",
    headers: {
      ...githubHeaders(env.SIMSIMA_REPO_TOKEN),
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      title: `[Report] ${meta.title || packId} (${packId})`,
      labels: ["pack-report"],
      body: [
        `### بلاغ مجتمعي عن حزمة تعريب`,
        "",
        `- **Pack ID:** \`${packId}\``,
        `- **اللعبة:** \`${meta.game_id || ""}\` — ${meta.game_name || ""}`,
        `- **الإصدار المبلغ عنه:** \`${versionNumber || meta.latest_version || 1}\``,
        `- **المساهم:** @${meta?.author?.github_login || "unknown"}`,
        `- **المبلّغ:** ${reporterTag}`,
        `- **السبب:** ${reason}`,
        details ? `- **التفاصيل:** ${details}` : "",
      ]
        .filter(Boolean)
        .join("\n"),
    }),
  });
  if (!issueResp.ok) {
    return errorResponse(`Failed to submit report issue to GitHub (${issueResp.status}).`, 502);
  }
  const issue = await issueResp.json();
  return jsonResponse({ ok: true, issue_number: issue?.number || 0, issue_url: issue?.html_url || "" });
}

export function createWorkerHandler({ fetchImpl = globalThis.fetch.bind(globalThis) } = {}) {
  return {
    async scheduled(event, env, ctx) {
      if (env.PROJECTS && env.FILES) ctx.waitUntil(cleanupFiles(env));
    },
    async fetch(request, env, ctx) {
      const url = new URL(request.url);
      const path = url.pathname.replace(/\/+$/, "") || "/";
      const method = request.method.toUpperCase();

      if (path === "/community" || path.startsWith("/community/")) {
        if (method !== "GET" || !env.ASSETS) return errorResponse("Not available",404);
        const result = await env.ASSETS.fetch(request);
        const headers = new Headers(result.headers);
        headers.set("content-security-policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'none'");
        headers.set("referrer-policy","no-referrer");
        headers.set("x-content-type-options","nosniff");
        headers.set("permissions-policy","camera=(), microphone=(), geolocation=()");
        return new Response(result.body,{status:result.status,headers});
      }
      if ((path === "/v2/catalog" || path === "/v2/game") && method === "GET") {
        const {repoSlug, branch} = getRepoConfig(env);
        const base = `https://raw.githubusercontent.com/${repoSlug}/${branch}/index/`;
        const fetchGame = async id => {
          const res = await fetchImpl(base+"games/"+await gameIndexFilename(id));
          if(res.status===404) return [];
          if(!res.ok) throw new Error("catalog unavailable");
          return (await res.json()).packs || [];
        };
        try {
          if(path==="/v2/game") {
            const id=url.searchParams.get("game")||"";
            if(!id || id.length>160) return errorResponse("Invalid game",400);
            return jsonResponse({packs:await visiblePacks(env,id,await fetchGame(id))});
          }
          const res=await fetchImpl(base+"catalog.json");
          if(!res.ok) return errorResponse("تعذر جلب فهرس الألعاب.",502);
          return jsonResponse(await visibleGames(env,await res.json(),fetchGame));
        } catch { return errorResponse("تعذر جلب فهرس الألعاب.",503); }
      }
      if (path.startsWith("/v2/")) {
        return projectApi(request,env,ctx,{start:handleGithubStart,poll:handleGithubPoll,fetchImpl,
          async allowPublic(uid) {
            const {repoSlug,branch} = getRepoConfig(env);
            const result=await fetchImpl(`https://raw.githubusercontent.com/${repoSlug}/${branch}/config/authors.json`);
            if (!result.ok) throw new InputError("تعذر التحقق من سياسة النشر.",503);
            const policy=await result.json();
            const tier=policy.authors?.[String(uid)]?.trust_tier || "new";
            if (tier==="banned" || (!policy.auto_publish_new_authors && !["trusted","moderator"].includes(tier))) throw new InputError("النشر غير متاح لهذا الحساب.",403);
          }
        });
      }

      if (method === "GET" && path === "/healthz") {
        const { repoSlug, branch } = getRepoConfig(env);
        return jsonResponse({ ok: true, mode: "github-packs-worker", packs_repo: repoSlug, branch });
      }
      if (method === "POST" && path === "/v1/auth/github/start") {
        return handleGithubStart(request, env);
      }
      if (method === "GET" && path === "/v1/auth/github/callback") {
        return handleGithubCallback(request, env, fetchImpl);
      }
      if (method === "POST" && path === "/v1/auth/github/poll") {
        return handleGithubPoll(request, env);
      }
      if (method === "POST" && path === "/v1/auth/logout") {
        return handleLogout(request, env, fetchImpl);
      }
      if (method === "GET" && path === "/v1/me") {
        return handleGetMe(request, env, fetchImpl);
      }
      const gamesMatch = path.match(/^\/v1\/games\/(.+)\/packs$/);
      if (method === "GET" && gamesMatch) {
        return handleListGamePacks(request, env, fetchImpl, gamesMatch[1]);
      }
      const downloadMatch = path.match(/^\/v1\/packs\/([^/]+)\/download$/);
      if (method === "GET" && downloadMatch) {
        return handleDownloadPack(request, env, fetchImpl, downloadMatch[1]);
      }
      if (env.COMMUNITY_READ_ONLY==="true" && method==="POST" && (path==="/v1/packs" || /^\/v1\/packs\/[^/]+\/versions$/.test(path))) {
        return errorResponse("النشر متوقف للصيانة.",503);
      }
      if (method === "POST" && path === "/v1/packs") {
        return handlePublishSubmission(request, env, fetchImpl, "");
      }
      const verMatch = path.match(/^\/v1\/packs\/([^/]+)\/versions$/);
      if (method === "POST" && verMatch) {
        return handlePublishSubmission(request, env, fetchImpl, decodeURIComponent(verMatch[1]));
      }
      const reportMatch = path.match(/^\/v1\/packs\/([^/]+)\/report$/);
      if (method === "POST" && reportMatch) {
        return handleReportPack(request, env, fetchImpl, reportMatch[1]);
      }
      return errorResponse("Not found.", 404);
    },
  };
}

export default createWorkerHandler();
