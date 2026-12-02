"""SQLite WAL persistence layer for authors, auth flows, packs, versions, and reports."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import sqlite3
import threading
from typing import Any, Iterator

from .pack_contract import ValidatedPack

COMMUNITY_DB_SCHEMA_VERSION = 1

VALID_AUTHOR_TIERS = frozenset({"new", "trusted", "moderator"})
VALID_PACK_STATUSES = frozenset({"pending_review", "published", "hidden"})
VALID_VERSION_STATUSES = frozenset({"pending_review", "published", "rejected", "hidden"})
VALID_REPORT_STATUSES = frozenset({"open", "resolved", "dismissed"})


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def format_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_iso(value: str) -> datetime:
    cleaned = value.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    return datetime.fromisoformat(cleaned).astimezone(timezone.utc)


def hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def _new_id(prefix: str, *, num_bytes: int = 12) -> str:
    return f"{prefix}_{secrets.token_hex(num_bytes)}"


class DatabaseError(RuntimeError):
    """Base error raised for database rule violations."""


class NotFoundError(DatabaseError):
    """Raised when a requested record does not exist."""


class PermissionDeniedError(DatabaseError):
    """Raised when an actor does not own or cannot access a resource."""


class ConflictError(DatabaseError):
    """Raised on duplicate or invalid state transition operations."""


@dataclass(frozen=True, slots=True)
class AuthorRecord:
    author_id: str
    github_user_id: str
    github_login: str
    display_name: str
    avatar_url: str
    trust_tier: str
    is_banned: bool
    created_at: str
    updated_at: str

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "author_id": self.author_id,
            "github_login": self.github_login,
            "display_name": self.display_name,
            "avatar_url": self.avatar_url,
            "trust_tier": self.trust_tier,
        }


class CommunityDatabase:
    """Thread-safe SQLite store backing contributor identity and pack versions."""

    def __init__(self, db_path: Path) -> None:
        self._db_path = db_path
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self._db_path),
            check_same_thread=False,
            isolation_level=None,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self._conn
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
            else:
                self._conn.execute("COMMIT")

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA foreign_keys = ON")
            self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.execute("PRAGMA busy_timeout = 5000")
            version = int(self._conn.execute("PRAGMA user_version").fetchone()[0])
            if version == 0:
                self._create_tables_v1()
                self._conn.execute(f"PRAGMA user_version = {COMMUNITY_DB_SCHEMA_VERSION}")
            elif version > COMMUNITY_DB_SCHEMA_VERSION:
                raise DatabaseError(
                    f"Unsupported database schema version {version} > {COMMUNITY_DB_SCHEMA_VERSION}"
                )

    def _create_tables_v1(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS authors (
                author_id TEXT PRIMARY KEY,
                github_user_id TEXT NOT NULL UNIQUE,
                github_login TEXT NOT NULL,
                display_name TEXT NOT NULL,
                avatar_url TEXT NOT NULL DEFAULT '',
                trust_tier TEXT NOT NULL DEFAULT 'new',
                is_banned INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS oauth_flows (
                flow_id TEXT PRIMARY KEY,
                state TEXT NOT NULL UNIQUE,
                poll_secret_hash TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                author_id TEXT NOT NULL DEFAULT '',
                error_message TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS api_tokens (
                token_hash TEXT PRIMARY KEY,
                author_id TEXT NOT NULL REFERENCES authors(author_id) ON DELETE CASCADE,
                label TEXT NOT NULL DEFAULT 'desktop',
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                revoked_at TEXT NOT NULL DEFAULT '',
                last_used_at TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS games (
                game_id TEXT PRIMARY KEY,
                title TEXT NOT NULL DEFAULT '',
                engine_id TEXT NOT NULL DEFAULT '',
                runtime_variant TEXT NOT NULL DEFAULT '',
                executable_name TEXT NOT NULL DEFAULT '',
                steam_appid TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS packs (
                pack_id TEXT PRIMARY KEY,
                game_id TEXT NOT NULL REFERENCES games(game_id) ON DELETE CASCADE,
                author_id TEXT NOT NULL REFERENCES authors(author_id) ON DELETE CASCADE,
                title TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                source_lang TEXT NOT NULL,
                target_lang TEXT NOT NULL,
                latest_version INTEGER NOT NULL DEFAULT 1,
                published_version INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'pending_review',
                downloads_count INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_packs_game_status
                ON packs(game_id, status, downloads_count DESC, updated_at DESC);

            CREATE INDEX IF NOT EXISTS idx_packs_author
                ON packs(author_id, updated_at DESC);

            CREATE TABLE IF NOT EXISTS pack_versions (
                version_id TEXT PRIMARY KEY,
                pack_id TEXT NOT NULL REFERENCES packs(pack_id) ON DELETE CASCADE,
                version_number INTEGER NOT NULL,
                release_notes TEXT NOT NULL DEFAULT '',
                target_build_id TEXT NOT NULL DEFAULT '',
                pack_sha256 TEXT NOT NULL,
                storage_key TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                entry_count INTEGER NOT NULL,
                verified_count INTEGER NOT NULL DEFAULT 0,
                role_counts_json TEXT NOT NULL,
                trust_counts_json TEXT NOT NULL,
                review_counts_json TEXT NOT NULL,
                origin_counts_json TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending_review',
                moderator_note TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                UNIQUE(pack_id, version_number)
            );

            CREATE INDEX IF NOT EXISTS idx_pack_versions_status
                ON pack_versions(status, created_at ASC);

            CREATE TABLE IF NOT EXISTS reports (
                report_id TEXT PRIMARY KEY,
                pack_id TEXT NOT NULL REFERENCES packs(pack_id) ON DELETE CASCADE,
                version_number INTEGER NOT NULL DEFAULT 0,
                reporter_author_id TEXT NOT NULL DEFAULT '',
                reason TEXT NOT NULL,
                details TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'open',
                created_at TEXT NOT NULL
            );
            """
        )

    @staticmethod
    def _row_to_author(row: sqlite3.Row) -> AuthorRecord:
        return AuthorRecord(
            author_id=row["author_id"],
            github_user_id=row["github_user_id"],
            github_login=row["github_login"],
            display_name=row["display_name"],
            avatar_url=row["avatar_url"],
            trust_tier=row["trust_tier"],
            is_banned=bool(row["is_banned"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def upsert_github_author(
        self,
        *,
        github_user_id: str,
        github_login: str,
        display_name: str,
        avatar_url: str = "",
        promote_to_moderator: bool = False,
    ) -> AuthorRecord:
        clean_gh_id = str(github_user_id).strip()
        if not clean_gh_id:
            raise ValueError("github_user_id is required")
        clean_login = github_login.strip() or f"gh_{clean_gh_id}"
        clean_name = display_name.strip() or clean_login
        now = format_iso(utc_now())

        with self._transaction() as conn:
            existing = conn.execute(
                "SELECT * FROM authors WHERE github_user_id = ?",
                (clean_gh_id,),
            ).fetchone()
            if existing is None:
                author_id = _new_id("auth")
                tier = "moderator" if promote_to_moderator else "new"
                conn.execute(
                    """
                    INSERT INTO authors (
                        author_id, github_user_id, github_login, display_name,
                        avatar_url, trust_tier, is_banned, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)
                    """,
                    (
                        author_id,
                        clean_gh_id,
                        clean_login,
                        clean_name,
                        avatar_url.strip(),
                        tier,
                        now,
                        now,
                    ),
                )
            else:
                author_id = existing["author_id"]
                tier = "moderator" if promote_to_moderator else existing["trust_tier"]
                conn.execute(
                    """
                    UPDATE authors
                    SET github_login = ?, display_name = ?, avatar_url = ?,
                        trust_tier = ?, updated_at = ?
                    WHERE author_id = ?
                    """,
                    (
                        clean_login,
                        clean_name,
                        avatar_url.strip(),
                        tier,
                        now,
                        author_id,
                    ),
                )
            row = conn.execute(
                "SELECT * FROM authors WHERE author_id = ?",
                (author_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_author(row)

    def create_oauth_flow(self, *, ttl_seconds: int = 600) -> tuple[str, str, str, str]:
        """Create a desktop OAuth login flow returning (flow_id, state, poll_secret, expires_at)."""
        now_dt = utc_now()
        expires_dt = now_dt + timedelta(seconds=ttl_seconds)
        flow_id = _new_id("flow")
        state = secrets.token_urlsafe(32)
        poll_secret = secrets.token_urlsafe(32)
        expires_at = format_iso(expires_dt)

        with self._transaction() as conn:
            conn.execute(
                "DELETE FROM oauth_flows WHERE expires_at < ?",
                (format_iso(now_dt),),
            )
            conn.execute(
                """
                INSERT INTO oauth_flows (
                    flow_id, state, poll_secret_hash, status,
                    author_id, error_message, created_at, expires_at
                ) VALUES (?, ?, ?, 'pending', '', '', ?, ?)
                """,
                (flow_id, state, hash_secret(poll_secret), format_iso(now_dt), expires_at),
            )
        return flow_id, state, poll_secret, expires_at

    def complete_oauth_flow(
        self,
        *,
        state: str,
        author_id: str,
        error_message: str = "",
    ) -> None:
        now = utc_now()
        with self._transaction() as conn:
            row = conn.execute(
                "SELECT * FROM oauth_flows WHERE state = ?",
                (state,),
            ).fetchone()
            if row is None:
                raise NotFoundError("Invalid or unknown OAuth state")
            if row["status"] != "pending":
                raise ConflictError("OAuth flow has already been used")
            if parse_iso(row["expires_at"]) <= now:
                raise ConflictError("OAuth flow expired")
            if error_message:
                conn.execute(
                    "UPDATE oauth_flows SET status = 'failed', error_message = ? WHERE flow_id = ?",
                    (error_message[:300], row["flow_id"]),
                )
                return
            conn.execute(
                "UPDATE oauth_flows SET status = 'completed', author_id = ? WHERE flow_id = ?",
                (author_id, row["flow_id"]),
            )

    def poll_oauth_flow(
        self,
        *,
        flow_id: str,
        poll_secret: str,
        token_ttl_seconds: int,
    ) -> dict[str, Any]:
        now = utc_now()
        with self._transaction() as conn:
            row = conn.execute(
                "SELECT * FROM oauth_flows WHERE flow_id = ?",
                (flow_id,),
            ).fetchone()
            if row is None:
                raise NotFoundError("Unknown OAuth flow")
            if not hmac.compare_digest(hash_secret(poll_secret), row["poll_secret_hash"]):
                raise PermissionDeniedError("Invalid OAuth poll secret")
            if parse_iso(row["expires_at"]) <= now and row["status"] == "pending":
                return {"status": "expired"}
            status = row["status"]
            if status == "pending":
                return {"status": "pending"}
            if status == "failed":
                return {"status": "failed", "error": row["error_message"]}
            if status == "consumed":
                raise ConflictError("OAuth token was already picked up")
            if status != "completed" or not row["author_id"]:
                raise ConflictError("Unexpected OAuth flow state")

            author_row = conn.execute(
                "SELECT * FROM authors WHERE author_id = ?",
                (row["author_id"],),
            ).fetchone()
            if author_row is None:
                raise NotFoundError("Author record missing")
            author = self._row_to_author(author_row)
            if author.is_banned:
                raise PermissionDeniedError("Author account is suspended")

            token_plaintext = f"sim_{secrets.token_urlsafe(36)}"
            expires_at = format_iso(now + timedelta(seconds=token_ttl_seconds))
            conn.execute(
                """
                INSERT INTO api_tokens (
                    token_hash, author_id, label, created_at, expires_at
                ) VALUES (?, ?, 'desktop_github', ?, ?)
                """,
                (hash_secret(token_plaintext), author.author_id, format_iso(now), expires_at),
            )
            conn.execute(
                "UPDATE oauth_flows SET status = 'consumed' WHERE flow_id = ?",
                (flow_id,),
            )
            return {
                "status": "completed",
                "access_token": token_plaintext,
                "token_type": "Bearer",
                "expires_at": expires_at,
                "author": author.to_public_dict(),
            }

    def issue_token_for_author(
        self,
        author_id: str,
        *,
        label: str = "manual",
        ttl_seconds: int = 30 * 24 * 3600,
    ) -> str:
        """Mint a persistent bearer token for tests or administrative workflows."""
        now = utc_now()
        token_plaintext = f"sim_{secrets.token_urlsafe(36)}"
        expires_at = format_iso(now + timedelta(seconds=ttl_seconds))
        with self._transaction() as conn:
            row = conn.execute(
                "SELECT is_banned FROM authors WHERE author_id = ?",
                (author_id,),
            ).fetchone()
            if row is None:
                raise NotFoundError("Unknown author_id")
            if row["is_banned"]:
                raise PermissionDeniedError("Author is suspended")
            conn.execute(
                """
                INSERT INTO api_tokens (
                    token_hash, author_id, label, created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (hash_secret(token_plaintext), author_id, label, format_iso(now), expires_at),
            )
        return token_plaintext

    def authenticate_token(self, token_plaintext: str) -> AuthorRecord | None:
        if not token_plaintext or not token_plaintext.strip():
            return None
        token_hash = hash_secret(token_plaintext.strip())
        now = utc_now()
        with self._transaction() as conn:
            row = conn.execute(
                """
                SELECT t.expires_at, t.revoked_at, a.*
                FROM api_tokens t
                JOIN authors a ON a.author_id = t.author_id
                WHERE t.token_hash = ?
                """,
                (token_hash,),
            ).fetchone()
            if row is None or row["revoked_at"]:
                return None
            if parse_iso(row["expires_at"]) <= now:
                return None
            author = self._row_to_author(row)
            if author.is_banned:
                return None
            conn.execute(
                "UPDATE api_tokens SET last_used_at = ? WHERE token_hash = ?",
                (format_iso(now), token_hash),
            )
            return author

    def revoke_token(self, token_plaintext: str) -> None:
        if not token_plaintext:
            return
        with self._transaction() as conn:
            conn.execute(
                "UPDATE api_tokens SET revoked_at = ? WHERE token_hash = ?",
                (format_iso(utc_now()), hash_secret(token_plaintext.strip())),
            )

    def get_author(self, author_id: str) -> AuthorRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM authors WHERE author_id = ?",
                (author_id,),
            ).fetchone()
            return self._row_to_author(row) if row is not None else None

    def set_author_moderation(
        self,
        author_id: str,
        *,
        trust_tier: str | None = None,
        is_banned: bool | None = None,
    ) -> AuthorRecord:
        if trust_tier is not None and trust_tier not in VALID_AUTHOR_TIERS:
            raise ValueError(f"Invalid trust_tier: {trust_tier}")
        now = format_iso(utc_now())
        with self._transaction() as conn:
            row = conn.execute(
                "SELECT * FROM authors WHERE author_id = ?",
                (author_id,),
            ).fetchone()
            if row is None:
                raise NotFoundError(f"Unknown author_id: {author_id}")
            next_tier = trust_tier if trust_tier is not None else row["trust_tier"]
            next_banned = int(is_banned) if is_banned is not None else row["is_banned"]
            conn.execute(
                """
                UPDATE authors
                SET trust_tier = ?, is_banned = ?, updated_at = ?
                WHERE author_id = ?
                """,
                (next_tier, next_banned, now, author_id),
            )
            if next_banned:
                conn.execute(
                    "UPDATE api_tokens SET revoked_at = ? WHERE author_id = ? AND revoked_at = ''",
                    (now, author_id),
                )
            updated = conn.execute(
                "SELECT * FROM authors WHERE author_id = ?",
                (author_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_author(updated)

    @staticmethod
    def _upsert_game_locked(conn: sqlite3.Connection, pack: ValidatedPack, now: str) -> None:
        existing = conn.execute(
            "SELECT * FROM games WHERE game_id = ?",
            (pack.game_id,),
        ).fetchone()
        if existing is None:
            conn.execute(
                """
                INSERT INTO games (
                    game_id, title, engine_id, runtime_variant,
                    executable_name, steam_appid, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    pack.game_id,
                    pack.game_title or pack.game_id,
                    pack.engine_id,
                    pack.runtime_variant,
                    pack.executable_name,
                    pack.steam_appid,
                    now,
                ),
            )
        else:
            conn.execute(
                """
                UPDATE games
                SET title = COALESCE(NULLIF(?, ''), title),
                    engine_id = COALESCE(NULLIF(?, ''), engine_id),
                    runtime_variant = COALESCE(NULLIF(?, ''), runtime_variant),
                    executable_name = COALESCE(NULLIF(?, ''), executable_name),
                    steam_appid = COALESCE(NULLIF(?, ''), steam_appid),
                    updated_at = ?
                WHERE game_id = ?
                """,
                (
                    pack.game_title,
                    pack.engine_id,
                    pack.runtime_variant,
                    pack.executable_name,
                    pack.steam_appid,
                    now,
                    pack.game_id,
                ),
            )

    def create_pack(
        self,
        *,
        author: AuthorRecord,
        validated_pack: ValidatedPack,
        title: str,
        description: str,
        release_notes: str,
        storage_key: str,
        publish_immediately: bool,
        pack_id: str | None = None,
    ) -> dict[str, Any]:
        if author.is_banned:
            raise PermissionDeniedError("Author is suspended")
        clean_title = title.strip()[:120]
        if not clean_title:
            raise ValueError("Pack title must not be empty")
        clean_desc = description.strip()[:2000]
        clean_notes = release_notes.strip()[:1000]
        resolved_pack_id = pack_id or _new_id("pk", num_bytes=10)
        version_id = _new_id("pkv", num_bytes=10)
        version_status = "published" if publish_immediately else "pending_review"
        pack_status = "published" if publish_immediately else "pending_review"
        published_version = 1 if publish_immediately else 0
        now = format_iso(utc_now())

        with self._transaction() as conn:
            self._upsert_game_locked(conn, validated_pack, now)
            conn.execute(
                """
                INSERT INTO packs (
                    pack_id, game_id, author_id, title, description,
                    source_lang, target_lang, latest_version, published_version,
                    status, downloads_count, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, 0, ?, ?)
                """,
                (
                    resolved_pack_id,
                    validated_pack.game_id,
                    author.author_id,
                    clean_title,
                    clean_desc,
                    validated_pack.source_language,
                    validated_pack.target_language,
                    published_version,
                    pack_status,
                    now,
                    now,
                ),
            )
            conn.execute(
                """
                INSERT INTO pack_versions (
                    version_id, pack_id, version_number, release_notes,
                    target_build_id, pack_sha256, storage_key, size_bytes,
                    entry_count, verified_count, role_counts_json,
                    trust_counts_json, review_counts_json, origin_counts_json,
                    status, moderator_note, created_at
                ) VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?)
                """,
                (
                    version_id,
                    resolved_pack_id,
                    clean_notes,
                    validated_pack.target_build_id,
                    validated_pack.pack_sha256,
                    storage_key,
                    len(validated_pack.canonical_bytes),
                    validated_pack.entry_count,
                    validated_pack.verified_count,
                    json.dumps(validated_pack.role_counts, sort_keys=True),
                    json.dumps(validated_pack.trust_counts, sort_keys=True),
                    json.dumps(validated_pack.review_counts, sort_keys=True),
                    json.dumps(validated_pack.origin_counts, sort_keys=True),
                    version_status,
                    now,
                ),
            )
        return self.get_pack_detail(resolved_pack_id)

    def prepare_next_version_number(
        self,
        *,
        pack_id: str,
        author: AuthorRecord,
        validated_pack: ValidatedPack,
    ) -> int:
        """Verify ownership, game match, and non-duplicate payload before storing a new version."""
        with self._lock:
            pack_row = self._conn.execute(
                "SELECT * FROM packs WHERE pack_id = ?",
                (pack_id,),
            ).fetchone()
            if pack_row is None:
                raise NotFoundError(f"Unknown pack_id: {pack_id}")
            if pack_row["author_id"] != author.author_id:
                raise PermissionDeniedError("Only the pack author may upload new versions")
            if pack_row["game_id"] != validated_pack.game_id:
                raise ConflictError(
                    f"Uploaded pack game_id ({validated_pack.game_id}) does not match {pack_row['game_id']}"
                )
            if pack_row["target_lang"] != validated_pack.target_language:
                raise ConflictError("Uploaded pack target_language does not match existing pack")
            latest_ver = self._conn.execute(
                """
                SELECT pack_sha256 FROM pack_versions
                WHERE pack_id = ? AND version_number = ?
                """,
                (pack_id, pack_row["latest_version"]),
            ).fetchone()
            if latest_ver is not None and latest_ver["pack_sha256"] == validated_pack.pack_sha256:
                raise ConflictError("Pack content matches latest uploaded version already")
            return int(pack_row["latest_version"]) + 1

    def add_pack_version(
        self,
        *,
        pack_id: str,
        author: AuthorRecord,
        validated_pack: ValidatedPack,
        release_notes: str,
        storage_key: str,
        publish_immediately: bool,
    ) -> dict[str, Any]:
        if author.is_banned:
            raise PermissionDeniedError("Author is suspended")
        clean_notes = release_notes.strip()[:1000]
        version_status = "published" if publish_immediately else "pending_review"
        now = format_iso(utc_now())

        with self._transaction() as conn:
            pack_row = conn.execute(
                "SELECT * FROM packs WHERE pack_id = ?",
                (pack_id,),
            ).fetchone()
            if pack_row is None:
                raise NotFoundError(f"Unknown pack_id: {pack_id}")
            if pack_row["author_id"] != author.author_id:
                raise PermissionDeniedError("Only the pack author may upload new versions")
            if pack_row["game_id"] != validated_pack.game_id:
                raise ConflictError("Pack game_id mismatch")
            if pack_row["target_lang"] != validated_pack.target_language:
                raise ConflictError("Pack target_language mismatch")
            latest_ver = conn.execute(
                """
                SELECT pack_sha256 FROM pack_versions
                WHERE pack_id = ? AND version_number = ?
                """,
                (pack_id, pack_row["latest_version"]),
            ).fetchone()
            if latest_ver is not None and latest_ver["pack_sha256"] == validated_pack.pack_sha256:
                raise ConflictError("Pack content matches latest uploaded version already")

            next_version = int(pack_row["latest_version"]) + 1
            version_id = _new_id("pkv", num_bytes=10)
            self._upsert_game_locked(conn, validated_pack, now)
            conn.execute(
                """
                INSERT INTO pack_versions (
                    version_id, pack_id, version_number, release_notes,
                    target_build_id, pack_sha256, storage_key, size_bytes,
                    entry_count, verified_count, role_counts_json,
                    trust_counts_json, review_counts_json, origin_counts_json,
                    status, moderator_note, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?)
                """,
                (
                    version_id,
                    pack_id,
                    next_version,
                    clean_notes,
                    validated_pack.target_build_id,
                    validated_pack.pack_sha256,
                    storage_key,
                    len(validated_pack.canonical_bytes),
                    validated_pack.entry_count,
                    validated_pack.verified_count,
                    json.dumps(validated_pack.role_counts, sort_keys=True),
                    json.dumps(validated_pack.trust_counts, sort_keys=True),
                    json.dumps(validated_pack.review_counts, sort_keys=True),
                    json.dumps(validated_pack.origin_counts, sort_keys=True),
                    version_status,
                    now,
                ),
            )
            next_pub_version = (
                next_version if publish_immediately else int(pack_row["published_version"])
            )
            next_pack_status = (
                "published"
                if (publish_immediately or next_pub_version > 0) and pack_row["status"] != "hidden"
                else pack_row["status"]
            )
            conn.execute(
                """
                UPDATE packs
                SET latest_version = ?, published_version = ?, status = ?, updated_at = ?
                WHERE pack_id = ?
                """,
                (next_version, next_pub_version, next_pack_status, now, pack_id),
            )
        return self.get_pack_detail(pack_id)

    def update_pack_metadata(
        self,
        *,
        pack_id: str,
        author: AuthorRecord,
        title: str | None = None,
        description: str | None = None,
        hidden: bool | None = None,
    ) -> dict[str, Any]:
        now = format_iso(utc_now())
        with self._transaction() as conn:
            row = conn.execute(
                "SELECT * FROM packs WHERE pack_id = ?",
                (pack_id,),
            ).fetchone()
            if row is None:
                raise NotFoundError(f"Unknown pack_id: {pack_id}")
            if row["author_id"] != author.author_id and author.trust_tier != "moderator":
                raise PermissionDeniedError("Only the pack author or a moderator may edit this pack")
            next_title = title.strip()[:120] if title is not None else row["title"]
            if not next_title:
                raise ValueError("Pack title must not be empty")
            next_desc = (
                description.strip()[:2000] if description is not None else row["description"]
            )
            next_status = row["status"]
            if hidden is True:
                next_status = "hidden"
            elif hidden is False:
                next_status = "published" if int(row["published_version"]) > 0 else "pending_review"
            conn.execute(
                """
                UPDATE packs
                SET title = ?, description = ?, status = ?, updated_at = ?
                WHERE pack_id = ?
                """,
                (next_title, next_desc, next_status, now, pack_id),
            )
        return self.get_pack_detail(pack_id)

    @staticmethod
    def _format_version_row(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "version_id": row["version_id"],
            "version_number": row["version_number"],
            "release_notes": row["release_notes"],
            "target_build_id": row["target_build_id"],
            "pack_sha256": row["pack_sha256"],
            "size_bytes": row["size_bytes"],
            "entry_count": row["entry_count"],
            "verified_count": row["verified_count"],
            "role_counts": json.loads(row["role_counts_json"]),
            "trust_counts": json.loads(row["trust_counts_json"]),
            "review_counts": json.loads(row["review_counts_json"]),
            "origin_counts": json.loads(row["origin_counts_json"]),
            "status": row["status"],
            "moderator_note": row["moderator_note"],
            "created_at": row["created_at"],
        }

    def list_published_packs_for_game(
        self,
        game_id: str,
        *,
        target_lang: str | None = None,
    ) -> list[dict[str, Any]]:
        clean_game = game_id.strip()
        if not clean_game:
            return []
        params: list[Any] = [clean_game]
        lang_clause = ""
        if target_lang and target_lang.strip():
            lang_clause = "AND p.target_lang = ?"
            params.append(target_lang.strip().casefold())
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT
                    p.*,
                    a.github_login, a.display_name, a.avatar_url, a.trust_tier,
                    pv.version_id, pv.version_number, pv.release_notes,
                    pv.target_build_id, pv.pack_sha256, pv.size_bytes,
                    pv.entry_count, pv.verified_count,
                    pv.role_counts_json, pv.trust_counts_json,
                    pv.review_counts_json, pv.origin_counts_json,
                    pv.created_at AS version_created_at
                FROM packs p
                JOIN authors a ON a.author_id = p.author_id
                JOIN pack_versions pv
                    ON pv.pack_id = p.pack_id
                    AND pv.version_number = p.published_version
                WHERE p.game_id = ?
                  AND p.status = 'published'
                  AND p.published_version > 0
                  AND pv.status = 'published'
                  AND a.is_banned = 0
                  {lang_clause}
                ORDER BY
                    pv.verified_count DESC,
                    p.downloads_count DESC,
                    pv.entry_count DESC,
                    p.updated_at DESC
                """,
                params,
            ).fetchall()

        results: list[dict[str, Any]] = []
        for row in rows:
            entry_count = max(1, int(row["entry_count"]))
            verified_ratio = round(int(row["verified_count"]) / entry_count, 4)
            results.append(
                {
                    "pack_id": row["pack_id"],
                    "game_id": row["game_id"],
                    "title": row["title"],
                    "description": row["description"],
                    "source_lang": row["source_lang"],
                    "target_lang": row["target_lang"],
                    "published_version": row["published_version"],
                    "downloads_count": row["downloads_count"],
                    "updated_at": row["updated_at"],
                    "author": {
                        "author_id": row["author_id"],
                        "github_login": row["github_login"],
                        "display_name": row["display_name"],
                        "avatar_url": row["avatar_url"],
                        "trust_tier": row["trust_tier"],
                    },
                    "latest_published": {
                        "version_id": row["version_id"],
                        "version_number": row["version_number"],
                        "release_notes": row["release_notes"],
                        "target_build_id": row["target_build_id"],
                        "pack_sha256": row["pack_sha256"],
                        "size_bytes": row["size_bytes"],
                        "entry_count": row["entry_count"],
                        "verified_count": row["verified_count"],
                        "verified_ratio": verified_ratio,
                        "role_counts": json.loads(row["role_counts_json"]),
                        "trust_counts": json.loads(row["trust_counts_json"]),
                        "review_counts": json.loads(row["review_counts_json"]),
                        "origin_counts": json.loads(row["origin_counts_json"]),
                        "created_at": row["version_created_at"],
                    },
                }
            )
        return results

    def list_author_packs(self, author_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT p.*, g.title AS game_title
                FROM packs p
                LEFT JOIN games g ON g.game_id = p.game_id
                WHERE p.author_id = ?
                ORDER BY p.updated_at DESC
                """,
                (author_id,),
            ).fetchall()
        return [
            {
                "pack_id": row["pack_id"],
                "game_id": row["game_id"],
                "game_title": row["game_title"] or row["game_id"],
                "title": row["title"],
                "description": row["description"],
                "source_lang": row["source_lang"],
                "target_lang": row["target_lang"],
                "latest_version": row["latest_version"],
                "published_version": row["published_version"],
                "status": row["status"],
                "downloads_count": row["downloads_count"],
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
            }
            for row in rows
        ]

    def get_pack_detail(self, pack_id: str) -> dict[str, Any]:
        with self._lock:
            pack_row = self._conn.execute(
                """
                SELECT p.*, g.title AS game_title, g.engine_id, g.runtime_variant,
                       a.github_login, a.display_name, a.avatar_url, a.trust_tier, a.is_banned
                FROM packs p
                JOIN authors a ON a.author_id = p.author_id
                LEFT JOIN games g ON g.game_id = p.game_id
                WHERE p.pack_id = ?
                """,
                (pack_id,),
            ).fetchone()
            if pack_row is None:
                raise NotFoundError(f"Unknown pack_id: {pack_id}")
            version_rows = self._conn.execute(
                """
                SELECT * FROM pack_versions
                WHERE pack_id = ?
                ORDER BY version_number DESC
                """,
                (pack_id,),
            ).fetchall()
        return {
            "pack_id": pack_row["pack_id"],
            "game_id": pack_row["game_id"],
            "game_title": pack_row["game_title"] or pack_row["game_id"],
            "engine_id": pack_row["engine_id"] or "",
            "runtime_variant": pack_row["runtime_variant"] or "",
            "title": pack_row["title"],
            "description": pack_row["description"],
            "source_lang": pack_row["source_lang"],
            "target_lang": pack_row["target_lang"],
            "latest_version": pack_row["latest_version"],
            "published_version": pack_row["published_version"],
            "status": pack_row["status"],
            "downloads_count": pack_row["downloads_count"],
            "created_at": pack_row["created_at"],
            "updated_at": pack_row["updated_at"],
            "author": {
                "author_id": pack_row["author_id"],
                "github_login": pack_row["github_login"],
                "display_name": pack_row["display_name"],
                "avatar_url": pack_row["avatar_url"],
                "trust_tier": pack_row["trust_tier"],
            },
            "versions": [self._format_version_row(row) for row in version_rows],
        }

    def resolve_download_target(
        self,
        pack_id: str,
        *,
        version_number: int | None = None,
        requester_author: AuthorRecord | None = None,
        record_download: bool = True,
    ) -> dict[str, Any]:
        with self._transaction() as conn:
            pack_row = conn.execute(
                """
                SELECT p.*, a.is_banned
                FROM packs p
                JOIN authors a ON a.author_id = p.author_id
                WHERE p.pack_id = ?
                """,
                (pack_id,),
            ).fetchone()
            if pack_row is None:
                raise NotFoundError(f"Unknown pack_id: {pack_id}")
            is_owner_or_mod = requester_author is not None and (
                requester_author.author_id == pack_row["author_id"]
                or requester_author.trust_tier == "moderator"
            )
            if pack_row["is_banned"] and not is_owner_or_mod:
                raise NotFoundError(f"Pack unavailable: {pack_id}")

            target_ver = version_number or (
                int(pack_row["published_version"])
                if not is_owner_or_mod
                else (int(pack_row["published_version"]) or int(pack_row["latest_version"]))
            )
            if target_ver <= 0:
                raise NotFoundError(f"Pack has no published version yet: {pack_id}")

            ver_row = conn.execute(
                """
                SELECT * FROM pack_versions
                WHERE pack_id = ? AND version_number = ?
                """,
                (pack_id, target_ver),
            ).fetchone()
            if ver_row is None:
                raise NotFoundError(f"Pack version {target_ver} not found for {pack_id}")

            if not is_owner_or_mod and (
                pack_row["status"] != "published" or ver_row["status"] != "published"
            ):
                raise NotFoundError(f"Pack version is not published: {pack_id}")

            if record_download and ver_row["status"] == "published":
                conn.execute(
                    "UPDATE packs SET downloads_count = downloads_count + 1 WHERE pack_id = ?",
                    (pack_id,),
                )
            return {
                "pack_id": pack_row["pack_id"],
                "game_id": pack_row["game_id"],
                "version_number": ver_row["version_number"],
                "version_status": ver_row["status"],
                "pack_sha256": ver_row["pack_sha256"],
                "storage_key": ver_row["storage_key"],
                "size_bytes": ver_row["size_bytes"],
                "entry_count": ver_row["entry_count"],
                "target_build_id": ver_row["target_build_id"],
            }

    def increment_pack_downloads(self, pack_id: str) -> None:
        with self._transaction() as conn:
            conn.execute(
                "UPDATE packs SET downloads_count = downloads_count + 1 WHERE pack_id = ?",
                (pack_id,),
            )

    def moderate_pack_version(
        self,
        *,
        pack_id: str,
        version_number: int,
        decision: str,
        moderator_note: str = "",
        promote_author: bool = False,
    ) -> dict[str, Any]:
        action = decision.strip().casefold()
        if action not in {"approve", "reject", "hide"}:
            raise ValueError(f"Unsupported moderation decision: {decision}")
        now = format_iso(utc_now())
        clean_note = moderator_note.strip()[:500]

        with self._transaction() as conn:
            pack_row = conn.execute(
                "SELECT * FROM packs WHERE pack_id = ?",
                (pack_id,),
            ).fetchone()
            if pack_row is None:
                raise NotFoundError(f"Unknown pack_id: {pack_id}")
            ver_row = conn.execute(
                """
                SELECT * FROM pack_versions
                WHERE pack_id = ? AND version_number = ?
                """,
                (pack_id, version_number),
            ).fetchone()
            if ver_row is None:
                raise NotFoundError(f"Version {version_number} not found for {pack_id}")

            if action == "approve":
                next_ver_status = "published"
                next_pub_ver = max(int(pack_row["published_version"]), version_number)
                next_pack_status = "published"
            elif action == "reject":
                next_ver_status = "rejected"
                next_pub_ver = (
                    0
                    if int(pack_row["published_version"]) == version_number
                    else int(pack_row["published_version"])
                )
                next_pack_status = (
                    "published" if next_pub_ver > 0 else "pending_review"
                )
            else:  # hide
                next_ver_status = "hidden"
                next_pub_ver = int(pack_row["published_version"])
                if next_pub_ver == version_number:
                    fallback = conn.execute(
                        """
                        SELECT MAX(version_number) FROM pack_versions
                        WHERE pack_id = ? AND status = 'published' AND version_number != ?
                        """,
                        (pack_id, version_number),
                    ).fetchone()[0]
                    next_pub_ver = int(fallback or 0)
                next_pack_status = "hidden" if next_pub_ver == 0 else pack_row["status"]

            conn.execute(
                """
                UPDATE pack_versions
                SET status = ?, moderator_note = ?
                WHERE pack_id = ? AND version_number = ?
                """,
                (next_ver_status, clean_note, pack_id, version_number),
            )
            conn.execute(
                """
                UPDATE packs
                SET published_version = ?, status = ?, updated_at = ?
                WHERE pack_id = ?
                """,
                (next_pub_ver, next_pack_status, now, pack_id),
            )
            if action == "approve" and promote_author:
                conn.execute(
                    """
                    UPDATE authors
                    SET trust_tier = CASE WHEN trust_tier = 'new' THEN 'trusted' ELSE trust_tier END,
                        updated_at = ?
                    WHERE author_id = ?
                    """,
                    (now, pack_row["author_id"]),
                )
        return self.get_pack_detail(pack_id)

    def create_report(
        self,
        *,
        pack_id: str,
        version_number: int = 0,
        reporter_author_id: str = "",
        reason: str,
        details: str = "",
    ) -> dict[str, Any]:
        clean_reason = reason.strip()[:120]
        if not clean_reason:
            raise ValueError("Report reason must not be empty")
        clean_details = details.strip()[:1000]
        report_id = _new_id("rep", num_bytes=10)
        now = format_iso(utc_now())
        with self._transaction() as conn:
            pack_row = conn.execute(
                "SELECT pack_id FROM packs WHERE pack_id = ?",
                (pack_id,),
            ).fetchone()
            if pack_row is None:
                raise NotFoundError(f"Unknown pack_id: {pack_id}")
            conn.execute(
                """
                INSERT INTO reports (
                    report_id, pack_id, version_number, reporter_author_id,
                    reason, details, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'open', ?)
                """,
                (
                    report_id,
                    pack_id,
                    int(version_number or 0),
                    reporter_author_id.strip(),
                    clean_reason,
                    clean_details,
                    now,
                ),
            )
        return {
            "report_id": report_id,
            "pack_id": pack_id,
            "version_number": int(version_number or 0),
            "reason": clean_reason,
            "status": "open",
            "created_at": now,
        }

    def get_moderation_queue(self) -> dict[str, Any]:
        with self._lock:
            pending_rows = self._conn.execute(
                """
                SELECT pv.*, p.game_id, p.title, a.author_id, a.github_login, a.display_name, a.trust_tier
                FROM pack_versions pv
                JOIN packs p ON p.pack_id = pv.pack_id
                JOIN authors a ON a.author_id = p.author_id
                WHERE pv.status = 'pending_review'
                ORDER BY pv.created_at ASC
                """
            ).fetchall()
            report_rows = self._conn.execute(
                """
                SELECT r.*, p.game_id, p.title
                FROM reports r
                JOIN packs p ON p.pack_id = r.pack_id
                WHERE r.status = 'open'
                ORDER BY r.created_at ASC
                """
            ).fetchall()
        return {
            "pending_versions": [
                {
                    "pack_id": row["pack_id"],
                    "game_id": row["game_id"],
                    "title": row["title"],
                    "version_number": row["version_number"],
                    "release_notes": row["release_notes"],
                    "target_build_id": row["target_build_id"],
                    "entry_count": row["entry_count"],
                    "verified_count": row["verified_count"],
                    "pack_sha256": row["pack_sha256"],
                    "trust_counts": json.loads(row["trust_counts_json"]),
                    "role_counts": json.loads(row["role_counts_json"]),
                    "created_at": row["created_at"],
                    "author": {
                        "author_id": row["author_id"],
                        "github_login": row["github_login"],
                        "display_name": row["display_name"],
                        "trust_tier": row["trust_tier"],
                    },
                }
                for row in pending_rows
            ],
            "open_reports": [
                {
                    "report_id": row["report_id"],
                    "pack_id": row["pack_id"],
                    "game_id": row["game_id"],
                    "title": row["title"],
                    "version_number": row["version_number"],
                    "reason": row["reason"],
                    "details": row["details"],
                    "created_at": row["created_at"],
                }
                for row in report_rows
            ],
        }
