"""Canonical validation and sanitization for Simsima translation packs v1."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from typing import Any
import unicodedata

PACK_FORMAT = "simsima.translation_pack"
PACK_SCHEMA_VERSION = 1

VALID_TRUST_LEVELS = frozenset({"verified", "candidate", "observed"})
VALID_REVIEW_STATUSES = frozenset({"approved", "auto", "needs_review", "rejected"})
VALID_ROLES = frozenset({"dialogue", "ui", "choice", "subtitle", "system", "unknown"})
VALID_ORIGINS = frozenset({"live_auto", "community_pack", "human_edited", "adapter"})


class PackContractError(ValueError):
    """Raised when an uploaded pack violates the simsima.translation_pack v1 contract."""


@dataclass(frozen=True, slots=True)
class ValidatedPack:
    """Sanitized canonical pack bytes and computed metadata ready for storage."""

    game_id: str
    game_title: str
    engine_id: str
    runtime_variant: str
    executable_name: str
    steam_appid: str
    target_build_id: str
    source_language: str
    target_language: str
    entry_count: int
    role_counts: dict[str, int]
    trust_counts: dict[str, int]
    review_counts: dict[str, int]
    origin_counts: dict[str, int]
    verified_count: int
    pack_sha256: str
    canonical_bytes: bytes


def sanitize_utf8_text(text: str) -> str:
    """Replace lone UTF-16 surrogates so strings encode cleanly as UTF-8."""
    if not text:
        return ""
    try:
        text.encode("utf-8")
        return text
    except UnicodeEncodeError:
        return "".join(
            "\ufffd" if 0xD800 <= ord(ch) <= 0xDFFF else ch for ch in text
        )


def normalize_source_text(text: str) -> str:
    cleaned = sanitize_utf8_text(str(text))
    normalized = unicodedata.normalize("NFC", cleaned)
    return normalized.replace("\r\n", "\n").replace("\r", "\n").strip()


def contains_presentation_forms(text: str) -> bool:
    """Return True if text contains shaped Arabic presentation forms or BiDi overrides."""
    for ch in text:
        code = ord(ch)
        if 0xFB50 <= code <= 0xFDFF:
            return True
        if 0xFE70 <= code <= 0xFEFE:
            return True
        if 0x202A <= code <= 0x202E:
            return True
    return False


def extract_executable_basename(raw_value: object) -> str:
    """Strip any Windows or POSIX parent directories to prevent OS path/user leaks."""
    text = sanitize_utf8_text(str(raw_value or "")).strip()
    if not text:
        return ""
    parts = [part for part in text.replace("\\", "/").split("/") if part and part not in {".", ".."}]
    return parts[-1] if parts else ""


def compute_unit_id(
    game_id: str,
    source_lang: str,
    target_lang: str,
    anchor_type: str,
    anchor_key: str,
    role: str,
    source_norm: str,
) -> str:
    payload = "\x1f".join(
        (
            game_id,
            source_lang,
            target_lang,
            anchor_type,
            anchor_key,
            role,
            source_norm,
        )
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def _reject_json_constant(token: str) -> Any:
    raise PackContractError(f"Unsupported non-finite JSON token: {token}")


def _clean_short_str(value: object, *, max_len: int = 256) -> str:
    text = sanitize_utf8_text(str(value or "")).strip()
    return text[:max_len]


def canonicalize_and_validate_pack(
    raw_bytes: bytes,
    *,
    max_bytes: int = 16 * 1024 * 1024,
    max_entries: int = 250_000,
) -> ValidatedPack:
    """Validate an uploaded JSON pack and emit deterministic canonical bytes."""
    if not raw_bytes:
        raise PackContractError("Uploaded pack is empty")
    if len(raw_bytes) > max_bytes:
        raise PackContractError(f"Pack exceeds maximum allowed size ({max_bytes} bytes)")

    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PackContractError("Pack must be valid UTF-8 JSON") from exc

    try:
        doc = json.loads(raw_text, parse_constant=_reject_json_constant)
    except PackContractError:
        raise
    except (ValueError, RecursionError) as exc:
        raise PackContractError("Pack contains invalid JSON") from exc

    if not isinstance(doc, dict):
        raise PackContractError("Pack root must be a JSON object")
    if doc.get("format") != PACK_FORMAT:
        raise PackContractError("Unsupported pack format")
    if (
        type(doc.get("pack_schema_version")) is not int
        or doc["pack_schema_version"] != PACK_SCHEMA_VERSION
    ):
        raise PackContractError("Unsupported pack_schema_version")

    game = doc.get("game")
    if (
        not isinstance(game, dict)
        or not isinstance(game.get("game_id"), str)
        or not game["game_id"].strip()
    ):
        raise PackContractError("Pack missing valid game.game_id")

    clean_game_id = _clean_short_str(game["game_id"], max_len=160)
    clean_game = {
        "game_id": clean_game_id,
        "title": _clean_short_str(game.get("title"), max_len=200),
        "engine_id": _clean_short_str(game.get("engine_id"), max_len=64).casefold(),
        "runtime_variant": _clean_short_str(game.get("runtime_variant"), max_len=64).casefold(),
        "executable_name": extract_executable_basename(game.get("executable_name")),
        "steam_appid": _clean_short_str(game.get("steam_appid"), max_len=32),
        "build_id": _clean_short_str(game.get("build_id"), max_len=64),
    }

    entries = doc.get("entries")
    if not isinstance(entries, list):
        raise PackContractError("Pack entries must be a list")
    if not entries:
        raise PackContractError("Pack must contain at least one translation entry")
    if len(entries) > max_entries:
        raise PackContractError(f"Pack exceeds maximum entry limit ({max_entries})")

    default_source_lang = _clean_short_str(
        doc.get("source_language", "auto") or "auto", max_len=32
    ).casefold() or "auto"
    default_target_lang = _clean_short_str(
        doc.get("target_language", "ar") or "ar", max_len=32
    ).casefold() or "ar"

    cleaned_entries: list[dict[str, str]] = []
    role_counts: dict[str, int] = {}
    trust_counts: dict[str, int] = {}
    review_counts: dict[str, int] = {}
    origin_counts: dict[str, int] = {}
    publishable_entries = 0

    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise PackContractError(f"Entry {idx} must be an object")
        source_raw = entry.get("source_raw")
        target_logical = entry.get("target_logical")
        if not isinstance(source_raw, str) or not normalize_source_text(source_raw):
            raise PackContractError(f"Entry {idx} missing valid source_raw")
        if not isinstance(target_logical, str) or not target_logical.strip():
            raise PackContractError(f"Entry {idx} missing valid target_logical")

        clean_target = sanitize_utf8_text(target_logical).strip()
        if contains_presentation_forms(clean_target):
            raise PackContractError(
                f"Entry {idx} contains shaped Arabic presentation forms"
            )

        clean_source_raw = sanitize_utf8_text(source_raw)
        source_norm = normalize_source_text(clean_source_raw)
        source_sha256 = hashlib.sha256(source_norm.encode("utf-8")).hexdigest()

        role = str(entry.get("role", "unknown") or "unknown").strip().casefold()
        if role not in VALID_ROLES:
            role = "unknown"

        trust_level = str(entry.get("trust_level", "candidate") or "candidate").strip().casefold()
        if trust_level not in VALID_TRUST_LEVELS:
            raise PackContractError(f"Entry {idx} has invalid trust_level")

        review_status = str(entry.get("review_status", "auto") or "auto").strip().casefold()
        if review_status not in VALID_REVIEW_STATUSES:
            raise PackContractError(f"Entry {idx} has invalid review_status")

        raw_origin = entry.get("origin")
        if raw_origin is None or str(raw_origin).strip() == "":
            origin = "live_auto"
        else:
            origin = str(raw_origin).strip().casefold()
            if origin not in VALID_ORIGINS:
                raise PackContractError(f"Entry {idx} has invalid origin")

        clean_src_lang = (
            _clean_short_str(entry.get("source_lang", default_source_lang), max_len=32).casefold()
            or default_source_lang
        )
        clean_dst_lang = (
            _clean_short_str(entry.get("target_lang", default_target_lang), max_len=32).casefold()
            or default_target_lang
        )
        clean_anchor_type = (
            _clean_short_str(entry.get("anchor_type", "text"), max_len=32).casefold() or "text"
        )
        clean_anchor_key = _clean_short_str(entry.get("anchor_key"), max_len=512)
        raw_unit_id = _clean_short_str(entry.get("unit_id"), max_len=64)
        unit_id = raw_unit_id or compute_unit_id(
            clean_game_id,
            clean_src_lang,
            clean_dst_lang,
            clean_anchor_type,
            clean_anchor_key,
            role,
            source_norm,
        )

        cleaned_entries.append(
            {
                "unit_id": unit_id,
                "source_lang": clean_src_lang,
                "target_lang": clean_dst_lang,
                "anchor_type": clean_anchor_type,
                "anchor_key": clean_anchor_key,
                "role": role,
                "source_raw": clean_source_raw,
                "source_norm": source_norm,
                "source_sha256": source_sha256,
                "target_logical": clean_target,
                "origin": origin,
                "trust_level": trust_level,
                "review_status": review_status,
            }
        )

        role_counts[role] = role_counts.get(role, 0) + 1
        trust_counts[trust_level] = trust_counts.get(trust_level, 0) + 1
        review_counts[review_status] = review_counts.get(review_status, 0) + 1
        origin_counts[origin] = origin_counts.get(origin, 0) + 1
        if review_status in {"approved", "auto"}:
            publishable_entries += 1

    if publishable_entries == 0:
        raise PackContractError(
            "Pack must contain at least one approved or auto translation entry"
        )

    canonical_doc = {
        "format": PACK_FORMAT,
        "pack_schema_version": PACK_SCHEMA_VERSION,
        "game": clean_game,
        "source_language": default_source_lang,
        "target_language": default_target_lang,
        "entry_count": len(cleaned_entries),
        "entries": cleaned_entries,
    }
    canonical_bytes = (
        json.dumps(canonical_doc, ensure_ascii=False, indent=2) + "\n"
    ).encode("utf-8")
    pack_sha256 = hashlib.sha256(canonical_bytes).hexdigest()

    return ValidatedPack(
        game_id=clean_game_id,
        game_title=clean_game["title"],
        engine_id=clean_game["engine_id"],
        runtime_variant=clean_game["runtime_variant"],
        executable_name=clean_game["executable_name"],
        steam_appid=clean_game["steam_appid"],
        target_build_id=clean_game["build_id"],
        source_language=default_source_lang,
        target_language=default_target_lang,
        entry_count=len(cleaned_entries),
        role_counts=dict(sorted(role_counts.items())),
        trust_counts=dict(sorted(trust_counts.items())),
        review_counts=dict(sorted(review_counts.items())),
        origin_counts=dict(sorted(origin_counts.items())),
        verified_count=trust_counts.get("verified", 0),
        pack_sha256=pack_sha256,
        canonical_bytes=canonical_bytes,
    )
