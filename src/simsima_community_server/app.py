"""FastAPI application for Simsima Community Translation Packs."""
from __future__ import annotations

from contextlib import asynccontextmanager
import hashlib
import hmac
import html
import secrets
from typing import Any

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Request, Response, UploadFile
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from .config import ServerConfig
from .database import (
    AuthorRecord,
    CommunityDatabase,
    ConflictError,
    NotFoundError,
    PermissionDeniedError,
)
from .github_oauth import GitHubOAuthClient, GitHubOAuthError, HttpxGitHubOAuthClient
from .pack_contract import PackContractError, canonicalize_and_validate_pack
from .rate_limit import SlidingWindowRateLimiter
from .storage import PackBlobStore, StorageError, build_pack_storage_key, create_blob_store


class OAuthPollRequest(BaseModel):
    flow_id: str = Field(min_length=1, max_length=128)
    poll_secret: str = Field(min_length=1, max_length=256)


class PackUpdateRequest(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=2000)
    hidden: bool | None = None


class ReportPackRequest(BaseModel):
    version_number: int = Field(default=0, ge=0)
    reason: str = Field(min_length=2, max_length=120)
    details: str = Field(default="", max_length=1000)


class ModerationDecisionRequest(BaseModel):
    decision: str = Field(min_length=4, max_length=16)
    moderator_note: str = Field(default="", max_length=500)
    promote_author: bool = False


class AuthorModerationRequest(BaseModel):
    trust_tier: str | None = None
    is_banned: bool | None = None


def _extract_bearer_token(authorization: str | None) -> str:
    if not authorization:
        return ""
    scheme, _, token = authorization.strip().partition(" ")
    if scheme.casefold() != "bearer" or not token.strip():
        return ""
    return token.strip()


def _client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
    if forwarded:
        return forwarded
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


async def _read_upload_limited(upload: UploadFile, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    chunk_size = 64 * 1024
    while True:
        chunk = await upload.read(chunk_size)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"Uploaded pack exceeds maximum size of {max_bytes} bytes",
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _render_oauth_result_html(*, success: bool, title: str, message: str) -> HTMLResponse:
    safe_title = html.escape(title)
    safe_message = html.escape(message)
    accent = "#2ecc71" if success else "#e74c3c"
    body = f"""<!doctype html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{safe_title}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, 'Segoe UI', sans-serif; background:#04162d; color:#f6e7c1; display:flex; align-items:center; justify-content:center; min-height:100vh; margin:0; padding:24px; }}
    .card {{ max-width:460px; background:#062244; border:1px solid {accent}; border-radius:14px; padding:28px; text-align:center; box-shadow:0 12px 32px rgba(0,0,0,0.4); }}
    h1 {{ margin:0 0 12px; font-size:22px; color:{accent}; }}
    p {{ margin:0; line-height:1.7; font-size:15px; color:#d9d2bf; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>{safe_title}</h1>
    <p>{safe_message}</p>
  </div>
</body>
</html>"""
    return HTMLResponse(content=body, status_code=200 if success else 400)


def create_app(
    config: ServerConfig | None = None,
    *,
    db: CommunityDatabase | None = None,
    blob_store: PackBlobStore | None = None,
    github_client: GitHubOAuthClient | None = None,
    rate_limiter: SlidingWindowRateLimiter | None = None,
) -> FastAPI:
    """Create and configure the Simsima Community Server FastAPI application."""
    cfg = config or ServerConfig.from_env()
    owns_db = db is None
    database = db or CommunityDatabase(cfg.db_path)
    store = blob_store or create_blob_store(cfg)
    oauth = github_client or HttpxGitHubOAuthClient(cfg)
    limiter = rate_limiter or SlidingWindowRateLimiter()

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            yield
        finally:
            if owns_db:
                database.close()

    app = FastAPI(
        title="Simsima Community Server",
        version="0.1.0",
        lifespan=lifespan,
    )
    app.state.config = cfg
    app.state.db = database
    app.state.blob_store = store
    app.state.github_oauth = oauth
    app.state.rate_limiter = limiter

    def get_optional_author(
        authorization: str | None = Header(default=None),
    ) -> AuthorRecord | None:
        token = _extract_bearer_token(authorization)
        if not token:
            return None
        return database.authenticate_token(token)

    def get_required_author(
        authorization: str | None = Header(default=None),
    ) -> AuthorRecord:
        token = _extract_bearer_token(authorization)
        if not token:
            raise HTTPException(status_code=401, detail="Authentication required")
        author = database.authenticate_token(token)
        if author is None:
            raise HTTPException(status_code=401, detail="Invalid or expired bearer token")
        return author

    def require_moderator(
        authorization: str | None = Header(default=None),
        x_simsima_admin_key: str | None = Header(default=None),
    ) -> AuthorRecord | None:
        if (
            cfg.admin_api_key
            and x_simsima_admin_key
            and hmac.compare_digest(x_simsima_admin_key.strip(), cfg.admin_api_key)
        ):
            return None
        token = _extract_bearer_token(authorization)
        if token:
            author = database.authenticate_token(token)
            if author is not None and author.trust_tier == "moderator":
                return author
        raise HTTPException(status_code=403, detail="Moderator privileges required")

    def enforce_limit(bucket: str, *, limit: int, window_seconds: int) -> None:
        allowed, retry_after = limiter.check_and_record(
            bucket, limit=limit, window_seconds=window_seconds
        )
        if not allowed:
            raise HTTPException(
                status_code=429,
                detail="Rate limit exceeded; please try again later",
                headers={"Retry-After": str(retry_after)},
            )

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        return {"status": "ok", "storage_backend": cfg.storage_backend}

    # --- GitHub desktop authentication ---

    @app.post("/v1/auth/github/start")
    def start_github_login(request: Request) -> dict[str, Any]:
        enforce_limit(
            f"auth:{_client_ip(request)}",
            limit=cfg.auth_start_rate_limit_count,
            window_seconds=cfg.auth_start_rate_limit_window_seconds,
        )
        flow_id, state, poll_secret, expires_at = database.create_oauth_flow(
            ttl_seconds=cfg.oauth_flow_ttl_seconds
        )
        callback_url = f"{cfg.public_base_url}/v1/auth/github/callback"
        try:
            authorize_url = oauth.build_authorize_url(
                state=state, redirect_uri=callback_url
            )
        except GitHubOAuthError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        return {
            "flow_id": flow_id,
            "poll_secret": poll_secret,
            "authorize_url": authorize_url,
            "expires_at": expires_at,
        }

    @app.get("/v1/auth/github/callback", response_class=HTMLResponse)
    def github_oauth_callback(
        code: str = "",
        state: str = "",
        error: str = "",
        error_description: str = "",
    ) -> HTMLResponse:
        if not state:
            return _render_oauth_result_html(
                success=False,
                title="تعذر إكمال تسجيل الدخول",
                message="معامل التحقق (state) مفقود.",
            )
        if error:
            detail = error_description or error
            try:
                database.complete_oauth_flow(state=state, author_id="", error_message=detail)
            except (NotFoundError, ConflictError):
                pass
            return _render_oauth_result_html(
                success=False,
                title="أُلغي تسجيل الدخول",
                message=f"لم يكتمل التفويض عبر GitHub: {detail}",
            )

        callback_url = f"{cfg.public_base_url}/v1/auth/github/callback"
        try:
            gh_user = oauth.exchange_code_for_user(
                code=code, redirect_uri=callback_url
            )
        except GitHubOAuthError as exc:
            try:
                database.complete_oauth_flow(
                    state=state, author_id="", error_message=str(exc)
                )
            except (NotFoundError, ConflictError):
                pass
            return _render_oauth_result_html(
                success=False,
                title="فشل الاتصال بـ GitHub",
                message=str(exc),
            )

        is_admin = gh_user.github_user_id in cfg.admin_github_ids
        author = database.upsert_github_author(
            github_user_id=gh_user.github_user_id,
            github_login=gh_user.github_login,
            display_name=gh_user.display_name,
            avatar_url=gh_user.avatar_url,
            promote_to_moderator=is_admin,
        )
        if author.is_banned:
            try:
                database.complete_oauth_flow(
                    state=state, author_id="", error_message="Account is suspended"
                )
            except (NotFoundError, ConflictError):
                pass
            return _render_oauth_result_html(
                success=False,
                title="الحساب موقوف",
                message="تم تعليق صلاحية النشر لهذا الحساب.",
            )

        try:
            database.complete_oauth_flow(state=state, author_id=author.author_id)
        except (NotFoundError, ConflictError) as exc:
            return _render_oauth_result_html(
                success=False,
                title="انتهت صلاحية الجلسة",
                message=str(exc),
            )

        return _render_oauth_result_html(
            success=True,
            title="تم تسجيل الدخول بنجاح",
            message=f"مرحباً @{author.github_login}! يمكنك إغلاق هذه الصفحة الآن والعودة إلى برنامج Simsima.",
        )

    @app.post("/v1/auth/github/poll")
    def poll_github_login(body: OAuthPollRequest) -> dict[str, Any]:
        try:
            return database.poll_oauth_flow(
                flow_id=body.flow_id,
                poll_secret=body.poll_secret,
                token_ttl_seconds=cfg.token_ttl_seconds,
            )
        except NotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.get("/v1/me")
    def get_current_contributor(
        author: AuthorRecord = Depends(get_required_author),
    ) -> dict[str, Any]:
        return {
            "author": author.to_public_dict(),
            "packs": database.list_author_packs(author.author_id),
        }

    @app.post("/v1/auth/logout")
    def logout_contributor(authorization: str | None = Header(default=None)) -> dict[str, bool]:
        token = _extract_bearer_token(authorization)
        if not token:
            raise HTTPException(status_code=401, detail="Authentication required")
        database.revoke_token(token)
        return {"ok": True}

    # --- Public read routes (players need NO login) ---

    @app.get("/v1/games/{game_id}/packs")
    def list_game_packs(game_id: str, target_lang: str | None = None) -> dict[str, Any]:
        packs = database.list_published_packs_for_game(game_id, target_lang=target_lang)
        return {"game_id": game_id, "packs": packs}

    @app.get("/v1/packs/{pack_id}")
    def get_pack_details(
        pack_id: str,
        requester: AuthorRecord | None = Depends(get_optional_author),
    ) -> dict[str, Any]:
        try:
            detail = database.get_pack_detail(pack_id)
        except NotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

        is_owner_or_mod = requester is not None and (
            requester.author_id == detail["author"]["author_id"]
            or requester.trust_tier == "moderator"
        )
        if not is_owner_or_mod:
            if detail["status"] != "published" or detail["published_version"] <= 0:
                raise HTTPException(status_code=404, detail=f"Pack not published: {pack_id}")
            detail["versions"] = [
                ver for ver in detail["versions"] if ver["status"] == "published"
            ]
        return detail

    @app.get("/v1/packs/{pack_id}/download")
    def download_pack(
        pack_id: str,
        version: int | None = None,
        requester: AuthorRecord | None = Depends(get_optional_author),
    ) -> Response:
        try:
            target = database.resolve_download_target(
                pack_id,
                version_number=version,
                requester_author=requester,
                record_download=False,
            )
        except NotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

        try:
            raw_bytes = store.get_pack_bytes(target["storage_key"])
        except (FileNotFoundError, StorageError) as exc:
            raise HTTPException(status_code=500, detail="Stored pack blob missing") from exc

        actual_sha = hashlib.sha256(raw_bytes).hexdigest()
        if actual_sha != target["pack_sha256"]:
            raise HTTPException(status_code=500, detail="Stored pack integrity mismatch")

        if target["version_status"] == "published":
            database.increment_pack_downloads(pack_id)

        filename = f"{pack_id}_v{target['version_number']}.json"
        return Response(
            content=raw_bytes,
            media_type="application/json; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "ETag": f'"{target["pack_sha256"]}"',
                "X-Simsima-Pack-Id": pack_id,
                "X-Simsima-Pack-Version": str(target["version_number"]),
                "X-Simsima-Pack-Sha256": target["pack_sha256"],
                "Cache-Control": "public, max-age=60",
            },
        )

    # --- Contributor publishing routes ---

    @app.post("/v1/packs", status_code=201)
    async def publish_new_pack(
        title: str = Form(..., min_length=2, max_length=120),
        description: str = Form(default="", max_length=2000),
        release_notes: str = Form(default="", max_length=1000),
        file: UploadFile = File(...),
        author: AuthorRecord = Depends(get_required_author),
    ) -> dict[str, Any]:
        enforce_limit(
            f"upload:{author.author_id}",
            limit=cfg.upload_rate_limit_count,
            window_seconds=cfg.upload_rate_limit_window_seconds,
        )
        raw_bytes = await _read_upload_limited(file, cfg.max_pack_bytes)
        try:
            validated = canonicalize_and_validate_pack(
                raw_bytes,
                max_bytes=cfg.max_pack_bytes,
                max_entries=cfg.max_entries_per_pack,
            )
        except PackContractError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        new_pack_id = f"pk_{secrets.token_hex(10)}"
        storage_key = build_pack_storage_key(new_pack_id, 1, validated.pack_sha256)
        publish_now = cfg.auto_publish_new_authors or author.trust_tier in {"trusted", "moderator"}

        store.put_pack_bytes(storage_key, validated.canonical_bytes)
        try:
            detail = database.create_pack(
                author=author,
                validated_pack=validated,
                title=title,
                description=description,
                release_notes=release_notes,
                storage_key=storage_key,
                publish_immediately=publish_now,
                pack_id=new_pack_id,
            )
        except ValueError as exc:
            store.delete_pack_bytes(storage_key)
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except PermissionDeniedError as exc:
            store.delete_pack_bytes(storage_key)
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except Exception:
            store.delete_pack_bytes(storage_key)
            raise

        detail["published_immediately"] = publish_now
        return detail

    @app.post("/v1/packs/{pack_id}/versions", status_code=201)
    async def publish_pack_version(
        pack_id: str,
        release_notes: str = Form(default="", max_length=1000),
        file: UploadFile = File(...),
        author: AuthorRecord = Depends(get_required_author),
    ) -> dict[str, Any]:
        enforce_limit(
            f"upload:{author.author_id}",
            limit=cfg.upload_rate_limit_count,
            window_seconds=cfg.upload_rate_limit_window_seconds,
        )
        raw_bytes = await _read_upload_limited(file, cfg.max_pack_bytes)
        try:
            validated = canonicalize_and_validate_pack(
                raw_bytes,
                max_bytes=cfg.max_pack_bytes,
                max_entries=cfg.max_entries_per_pack,
            )
        except PackContractError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        try:
            expected_ver = database.prepare_next_version_number(
                pack_id=pack_id, author=author, validated_pack=validated
            )
        except NotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

        storage_key = build_pack_storage_key(pack_id, expected_ver, validated.pack_sha256)
        publish_now = cfg.auto_publish_new_authors or author.trust_tier in {"trusted", "moderator"}

        store.put_pack_bytes(storage_key, validated.canonical_bytes)
        try:
            detail = database.add_pack_version(
                pack_id=pack_id,
                author=author,
                validated_pack=validated,
                release_notes=release_notes,
                storage_key=storage_key,
                publish_immediately=publish_now,
            )
        except (NotFoundError, PermissionDeniedError, ConflictError) as exc:
            store.delete_pack_bytes(storage_key)
            status = 404 if isinstance(exc, NotFoundError) else (403 if isinstance(exc, PermissionDeniedError) else 409)
            raise HTTPException(status_code=status, detail=str(exc)) from exc
        except Exception:
            store.delete_pack_bytes(storage_key)
            raise

        detail["published_immediately"] = publish_now
        return detail

    @app.patch("/v1/packs/{pack_id}")
    def update_pack_info(
        pack_id: str,
        body: PackUpdateRequest,
        author: AuthorRecord = Depends(get_required_author),
    ) -> dict[str, Any]:
        try:
            return database.update_pack_metadata(
                pack_id=pack_id,
                author=author,
                title=body.title,
                description=body.description,
                hidden=body.hidden,
            )
        except NotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/v1/packs/{pack_id}/report", status_code=201)
    def report_pack(
        pack_id: str,
        body: ReportPackRequest,
        request: Request,
        reporter: AuthorRecord | None = Depends(get_optional_author),
    ) -> dict[str, Any]:
        bucket = f"report:{reporter.author_id}" if reporter else f"report_ip:{_client_ip(request)}"
        enforce_limit(
            bucket,
            limit=cfg.report_rate_limit_count,
            window_seconds=cfg.report_rate_limit_window_seconds,
        )
        try:
            return database.create_report(
                pack_id=pack_id,
                version_number=body.version_number,
                reporter_author_id=reporter.author_id if reporter else "",
                reason=body.reason,
                details=body.details,
            )
        except NotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    # --- Moderation routes ---

    @app.get("/v1/moderation/queue")
    def moderation_queue(_actor: AuthorRecord | None = Depends(require_moderator)) -> dict[str, Any]:
        return database.get_moderation_queue()

    @app.post("/v1/moderation/packs/{pack_id}/versions/{version_number}/decision")
    def decide_pack_version(
        pack_id: str,
        version_number: int,
        body: ModerationDecisionRequest,
        _actor: AuthorRecord | None = Depends(require_moderator),
    ) -> dict[str, Any]:
        try:
            return database.moderate_pack_version(
                pack_id=pack_id,
                version_number=version_number,
                decision=body.decision,
                moderator_note=body.moderator_note,
                promote_author=body.promote_author,
            )
        except NotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/v1/moderation/authors/{author_id}")
    def moderate_author(
        author_id: str,
        body: AuthorModerationRequest,
        _actor: AuthorRecord | None = Depends(require_moderator),
    ) -> dict[str, Any]:
        try:
            updated = database.set_author_moderation(
                author_id,
                trust_tier=body.trust_tier,
                is_banned=body.is_banned,
            )
        except NotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {
            "author": updated.to_public_dict(),
            "is_banned": updated.is_banned,
        }

    return app
