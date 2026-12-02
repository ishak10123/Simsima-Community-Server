"""Typed runtime configuration loaded from environment variables."""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
from typing import Mapping


def default_server_root() -> Path:
    """Resolve SimsimaCommunityServer directory when running from source checkout."""
    package_parent = Path(__file__).resolve().parents[2]
    if (package_parent / "pyproject.toml").is_file():
        return package_parent
    return Path.cwd()


def load_env_file(env_path: Path) -> dict[str, str]:
    """Parse KEY=VALUE pairs from a .env file without mutating process env."""
    if not env_path.is_file():
        return {}
    values: dict[str, str] = {}
    for raw_line in env_path.read_text(encoding="utf-8-sig").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, raw_val = line.split("=", 1)
        clean_key = key.strip()
        if clean_key.startswith("export "):
            clean_key = clean_key[len("export "):].strip()
        if not clean_key:
            continue
        clean_val = raw_val.strip()
        if len(clean_val) >= 2 and (
            (clean_val[0] == '"' and clean_val[-1] == '"')
            or (clean_val[0] == "'" and clean_val[-1] == "'")
        ):
            clean_val = clean_val[1:-1]
        values[clean_key] = clean_val
    return values


def _parse_bool(raw: str | None, *, default: bool = False) -> bool:
    if raw is None or not raw.strip():
        return default
    return raw.strip().casefold() in {"1", "true", "yes", "on"}


def _parse_int(raw: str | None, *, default: int, minimum: int = 1) -> int:
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        return default
    return max(minimum, value)


def _parse_csv_set(raw: str | None) -> frozenset[str]:
    if not raw or not raw.strip():
        return frozenset()
    return frozenset(item.strip() for item in raw.split(",") if item.strip())


@dataclass(frozen=True, slots=True)
class ServerConfig:
    """Configuration values for the Simsima community server."""

    db_path: Path = Path("data/community.sqlite3")
    storage_backend: str = "local"
    storage_dir: Path = Path("data/packs")
    r2_bucket: str = ""
    r2_endpoint_url: str = ""
    r2_access_key_id: str = ""
    r2_secret_access_key: str = ""
    r2_region: str = "auto"
    public_base_url: str = "http://127.0.0.1:8787"
    github_client_id: str = ""
    github_client_secret: str = ""
    github_authorize_url: str = "https://github.com/login/oauth/authorize"
    github_token_url: str = "https://github.com/login/oauth/access_token"
    github_api_user_url: str = "https://api.github.com/user"
    github_scope: str = ""
    admin_github_ids: frozenset[str] = frozenset()
    admin_api_key: str = ""
    auto_publish_new_authors: bool = False
    max_pack_bytes: int = 16 * 1024 * 1024
    max_entries_per_pack: int = 250_000
    token_ttl_seconds: int = 30 * 24 * 3600
    oauth_flow_ttl_seconds: int = 600
    upload_rate_limit_count: int = 12
    upload_rate_limit_window_seconds: int = 3600
    report_rate_limit_count: int = 15
    report_rate_limit_window_seconds: int = 3600
    auth_start_rate_limit_count: int = 30
    auth_start_rate_limit_window_seconds: int = 600

    @classmethod
    def from_env(
        cls,
        base_dir: Path | None = None,
        *,
        env: Mapping[str, str] | None = None,
        env_file: Path | None = None,
    ) -> "ServerConfig":
        root = base_dir or default_server_root()
        resolved_env_file = env_file if env_file is not None else (root / ".env")
        merged_env: dict[str, str] = {}
        merged_env.update(load_env_file(resolved_env_file))
        source_env = env if env is not None else os.environ
        for key, value in source_env.items():
            merged_env[key] = value

        def get_env(key: str, default: str = "") -> str:
            return merged_env.get(key, default)

        db_raw = get_env("SIMSIMA_SERVER_DB_PATH").strip()
        storage_raw = get_env("SIMSIMA_STORAGE_DIR").strip()
        db_path = Path(db_raw) if db_raw else root / "data" / "community.sqlite3"
        if not db_path.is_absolute():
            db_path = root / db_path
        storage_dir = Path(storage_raw) if storage_raw else root / "data" / "packs"
        if not storage_dir.is_absolute():
            storage_dir = root / storage_dir
        storage_backend = (
            get_env("SIMSIMA_STORAGE_BACKEND", "local").strip().casefold() or "local"
        )
        return cls(
            db_path=db_path,
            storage_backend=storage_backend,
            storage_dir=storage_dir,
            r2_bucket=get_env("SIMSIMA_R2_BUCKET").strip(),
            r2_endpoint_url=get_env("SIMSIMA_R2_ENDPOINT_URL").strip(),
            r2_access_key_id=get_env("SIMSIMA_R2_ACCESS_KEY_ID").strip(),
            r2_secret_access_key=get_env("SIMSIMA_R2_SECRET_ACCESS_KEY").strip(),
            r2_region=get_env("SIMSIMA_R2_REGION", "auto").strip() or "auto",
            public_base_url=(
                get_env("SIMSIMA_PUBLIC_BASE_URL", "http://127.0.0.1:8787")
                .strip()
                .rstrip("/")
                or "http://127.0.0.1:8787"
            ),
            github_client_id=get_env("SIMSIMA_GITHUB_CLIENT_ID").strip(),
            github_client_secret=get_env("SIMSIMA_GITHUB_CLIENT_SECRET").strip(),
            github_authorize_url=(
                get_env(
                    "SIMSIMA_GITHUB_AUTHORIZE_URL",
                    "https://github.com/login/oauth/authorize",
                ).strip()
                or "https://github.com/login/oauth/authorize"
            ),
            github_token_url=(
                get_env(
                    "SIMSIMA_GITHUB_TOKEN_URL",
                    "https://github.com/login/oauth/access_token",
                ).strip()
                or "https://github.com/login/oauth/access_token"
            ),
            github_api_user_url=(
                get_env(
                    "SIMSIMA_GITHUB_API_USER_URL",
                    "https://api.github.com/user",
                ).strip()
                or "https://api.github.com/user"
            ),
            github_scope=get_env("SIMSIMA_GITHUB_SCOPE").strip(),
            admin_github_ids=_parse_csv_set(get_env("SIMSIMA_ADMIN_GITHUB_IDS")),
            admin_api_key=get_env("SIMSIMA_ADMIN_API_KEY").strip(),
            auto_publish_new_authors=_parse_bool(
                get_env("SIMSIMA_AUTO_PUBLISH_NEW_AUTHORS"), default=False
            ),
            max_pack_bytes=_parse_int(
                get_env("SIMSIMA_MAX_PACK_BYTES"),
                default=16 * 1024 * 1024,
                minimum=1024,
            ),
            max_entries_per_pack=_parse_int(
                get_env("SIMSIMA_MAX_ENTRIES_PER_PACK"),
                default=250_000,
                minimum=1,
            ),
            token_ttl_seconds=_parse_int(
                get_env("SIMSIMA_TOKEN_TTL_SECONDS"),
                default=30 * 24 * 3600,
                minimum=60,
            ),
            oauth_flow_ttl_seconds=_parse_int(
                get_env("SIMSIMA_OAUTH_FLOW_TTL_SECONDS"),
                default=600,
                minimum=60,
            ),
        )
