"""Blob storage abstraction for canonical translation pack JSON files."""
from __future__ import annotations

from abc import ABC, abstractmethod
import os
from pathlib import Path
import re
import tempfile

from .config import ServerConfig

_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_.-]+$")


class StorageError(RuntimeError):
    """Raised when pack blob storage fails."""


def build_pack_storage_key(pack_id: str, version_number: int, pack_sha256: str) -> str:
    """Build a deterministic, path-traversal-safe storage key for a pack version."""
    clean_pack = pack_id.strip()
    clean_sha = pack_sha256.strip().casefold()
    if not clean_pack or not _SAFE_SEGMENT_RE.fullmatch(clean_pack):
        raise StorageError("Invalid pack_id for storage key")
    if version_number < 1:
        raise StorageError("Invalid version_number for storage key")
    if not clean_sha or not re.fullmatch(r"^[0-9a-f]{64}$", clean_sha):
        raise StorageError("Invalid pack_sha256 for storage key")
    return f"packs/{clean_pack}/v{version_number}_{clean_sha[:16]}.json"


class PackBlobStore(ABC):
    """Abstract binary object store for canonical translation packs."""

    @abstractmethod
    def put_pack_bytes(self, storage_key: str, data: bytes) -> None:
        """Persist exact pack bytes at storage_key."""

    @abstractmethod
    def get_pack_bytes(self, storage_key: str) -> bytes:
        """Load exact pack bytes from storage_key."""

    @abstractmethod
    def delete_pack_bytes(self, storage_key: str) -> None:
        """Delete pack bytes if present."""


class LocalDiskPackBlobStore(PackBlobStore):
    """Filesystem-backed object store for local dev and single-node deployments."""

    def __init__(self, root_dir: Path) -> None:
        self._root = root_dir.resolve()
        self._root.mkdir(parents=True, exist_ok=True)

    def _resolve_key(self, storage_key: str) -> Path:
        normalized = storage_key.strip().replace("\\", "/")
        parts = [part for part in normalized.split("/") if part]
        if not parts or any(part in {".", ".."} or not _SAFE_SEGMENT_RE.fullmatch(part) for part in parts):
            raise StorageError(f"Unsafe storage key: {storage_key}")
        candidate = (self._root.joinpath(*parts)).resolve()
        try:
            candidate.relative_to(self._root)
        except ValueError as exc:
            raise StorageError(f"Storage path escapes root: {storage_key}") from exc
        return candidate

    def put_pack_bytes(self, storage_key: str, data: bytes) -> None:
        target = self._resolve_key(storage_key)
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".pack-", suffix=".tmp", dir=str(target.parent))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, target)
        finally:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass

    def get_pack_bytes(self, storage_key: str) -> bytes:
        target = self._resolve_key(storage_key)
        if not target.is_file():
            raise FileNotFoundError(f"Pack blob not found: {storage_key}")
        return target.read_bytes()

    def delete_pack_bytes(self, storage_key: str) -> None:
        target = self._resolve_key(storage_key)
        if target.exists():
            target.unlink()


class R2S3PackBlobStore(PackBlobStore):
    """Cloudflare R2 / S3-compatible object store backed by boto3."""

    def __init__(
        self,
        *,
        bucket: str,
        endpoint_url: str,
        access_key_id: str,
        secret_access_key: str,
        region_name: str = "auto",
    ) -> None:
        if not bucket or not endpoint_url or not access_key_id or not secret_access_key:
            raise StorageError("Incomplete R2/S3 configuration")
        try:
            import boto3  # type: ignore[import-not-found]
        except ImportError as exc:
            raise StorageError(
                "boto3 is required when SIMSIMA_STORAGE_BACKEND=r2 (install .[r2])"
            ) from exc
        self._bucket = bucket
        self._client = boto3.client(
            "s3",
            endpoint_url=endpoint_url,
            aws_access_key_id=access_key_id,
            aws_secret_access_key=secret_access_key,
            region_name=region_name or "auto",
        )

    def put_pack_bytes(self, storage_key: str, data: bytes) -> None:
        self._client.put_object(
            Bucket=self._bucket,
            Key=storage_key,
            Body=data,
            ContentType="application/json; charset=utf-8",
        )

    def get_pack_bytes(self, storage_key: str) -> bytes:
        try:
            response = self._client.get_object(Bucket=self._bucket, Key=storage_key)
        except Exception as exc:
            raise FileNotFoundError(f"R2 object fetch failed for {storage_key}") from exc
        return bytes(response["Body"].read())

    def delete_pack_bytes(self, storage_key: str) -> None:
        self._client.delete_object(Bucket=self._bucket, Key=storage_key)


def create_blob_store(config: ServerConfig) -> PackBlobStore:
    if config.storage_backend == "local":
        return LocalDiskPackBlobStore(config.storage_dir)
    if config.storage_backend == "r2":
        return R2S3PackBlobStore(
            bucket=config.r2_bucket,
            endpoint_url=config.r2_endpoint_url,
            access_key_id=config.r2_access_key_id,
            secret_access_key=config.r2_secret_access_key,
            region_name=config.r2_region,
        )
    raise StorageError(f"Unsupported storage backend: {config.storage_backend}")
