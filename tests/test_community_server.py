"""Comprehensive unit, API, auth, moderation, and client-contract tests."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from urllib.parse import parse_qs, urlparse

from fastapi.testclient import TestClient

from simsima_community_server.app import create_app
from simsima_community_server.config import ServerConfig
from simsima_community_server.github_oauth import GitHubOAuthError, GitHubUserProfile
from simsima_community_server.pack_contract import (
    PACK_FORMAT,
    PACK_SCHEMA_VERSION,
    PackContractError,
    canonicalize_and_validate_pack,
)
from simsima_community_server.storage import LocalDiskPackBlobStore, StorageError

# Add SimsimaHook source path to verify true export -> server -> import round-trip compatibility.
SIMSIMA_HOOK_SRC = Path(__file__).resolve().parents[2] / "SimsimaHook" / "src"
if SIMSIMA_HOOK_SRC.is_dir() and str(SIMSIMA_HOOK_SRC) not in sys.path:
    sys.path.insert(0, str(SIMSIMA_HOOK_SRC))

try:
    from simsima_hook.processes import PortableGameIdentity  # noqa: E402
    from simsima_hook.translation_memory import TranslationMemoryStore  # noqa: E402
    HAS_SIMSIMA_HOOK = True
except ImportError:
    PortableGameIdentity = None  # type: ignore[assignment]
    TranslationMemoryStore = None  # type: ignore[assignment]
    HAS_SIMSIMA_HOOK = False


class FakeGitHubOAuthClient:
    """Deterministic in-memory GitHub OAuth responder for API tests."""

    def __init__(self) -> None:
        self.profiles_by_code: dict[str, GitHubUserProfile] = {}
        self.fail_codes: dict[str, str] = {}
        self.last_state: str = ""

    def build_authorize_url(self, *, state: str, redirect_uri: str) -> str:
        self.last_state = state
        return f"https://github.com/login/oauth/authorize?client_id=test&state={state}&redirect_uri={redirect_uri}"

    def exchange_code_for_user(
        self, *, code: str, redirect_uri: str
    ) -> GitHubUserProfile:
        if code in self.fail_codes:
            raise GitHubOAuthError(self.fail_codes[code])
        if code not in self.profiles_by_code:
            raise GitHubOAuthError("Unknown test auth code")
        return self.profiles_by_code[code]


def _make_sample_pack_dict(
    *,
    game_id: str = "steam:1466640",
    title: str = "Road 96",
    build_id: str = "build-100",
    executable_name: str = r"C:\Users\alice\Games\Road 96\Road 96.exe",
    source_raw: str = "Hit the road!",
    target_logical: str = "انطلق في الطريق!",
    trust_level: str = "verified",
    review_status: str = "approved",
    origin: str = "human_edited",
    role: str = "dialogue",
    extra_entries: list[dict[str, str]] | None = None,
) -> dict:
    entries = [
        {
            "source_lang": "en",
            "target_lang": "ar",
            "anchor_type": "text",
            "anchor_key": "",
            "role": role,
            "source_raw": source_raw,
            "target_logical": target_logical,
            "origin": origin,
            "trust_level": trust_level,
            "review_status": review_status,
        }
    ]
    if extra_entries:
        entries.extend(extra_entries)
    return {
        "format": PACK_FORMAT,
        "pack_schema_version": PACK_SCHEMA_VERSION,
        "game": {
            "game_id": game_id,
            "title": title,
            "engine_id": "unity",
            "runtime_variant": "il2cpp",
            "executable_name": executable_name,
            "steam_appid": "1466640",
            "build_id": build_id,
        },
        "source_language": "en",
        "target_language": "ar",
        "entry_count": len(entries),
        "entries": entries,
    }


def _pack_bytes(doc: dict) -> bytes:
    return json.dumps(doc, ensure_ascii=False).encode("utf-8")


class PackContractAndStorageTests(unittest.TestCase):
    def test_sanitizes_os_path_and_unknown_fields_and_computes_canonical_hash(self) -> None:
        doc = _make_sample_pack_dict()
        doc["secret_leak"] = "should_be_removed"
        doc["entries"][0]["internal_debug"] = "drop_me"
        validated = canonicalize_and_validate_pack(_pack_bytes(doc))

        self.assertEqual(validated.executable_name, "Road 96.exe")
        self.assertEqual(validated.game_id, "steam:1466640")
        self.assertEqual(validated.verified_count, 1)
        self.assertEqual(validated.role_counts, {"dialogue": 1})
        self.assertEqual(
            validated.pack_sha256,
            hashlib.sha256(validated.canonical_bytes).hexdigest(),
        )
        parsed = json.loads(validated.canonical_bytes.decode("utf-8"))
        self.assertNotIn("secret_leak", parsed)
        self.assertNotIn("internal_debug", parsed["entries"][0])
        self.assertEqual(parsed["game"]["executable_name"], "Road 96.exe")

    def test_rejects_shaped_arabic_empty_entries_and_rejected_only_packs(self) -> None:
        shaped = _make_sample_pack_dict(target_logical="\ufe8d\ufe91")
        with self.assertRaises(PackContractError):
            canonicalize_and_validate_pack(_pack_bytes(shaped))

        empty = _make_sample_pack_dict()
        empty["entries"] = []
        with self.assertRaises(PackContractError):
            canonicalize_and_validate_pack(_pack_bytes(empty))

        rejected_only = _make_sample_pack_dict(review_status="rejected")
        with self.assertRaises(PackContractError):
            canonicalize_and_validate_pack(_pack_bytes(rejected_only))

        bad_json = b'{"format": "simsima.translation_pack", "x": NaN}'
        with self.assertRaises(PackContractError):
            canonicalize_and_validate_pack(bad_json)

    def test_local_disk_blob_store_rejects_path_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = LocalDiskPackBlobStore(Path(tmp))
            with self.assertRaises(StorageError):
                store.put_pack_bytes("../escape.json", b"{}")
            with self.assertRaises(StorageError):
                store.get_pack_bytes("packs/../../etc/passwd")

    def test_server_config_loads_dotenv_and_prefers_process_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env_file = root / ".env"
            env_file.write_text(
                "\n".join(
                    [
                        "# comment",
                        "SIMSIMA_GITHUB_CLIENT_ID=from_dotenv",
                        'SIMSIMA_GITHUB_CLIENT_SECRET="secret_dotenv"',
                        "SIMSIMA_ADMIN_GITHUB_IDS=206228427, 999",
                        "SIMSIMA_SERVER_DB_PATH=custom/db.sqlite3",
                    ]
                ),
                encoding="utf-8",
            )
            cfg = ServerConfig.from_env(
                base_dir=root,
                env={"SIMSIMA_GITHUB_CLIENT_ID": "from_process"},
            )
            self.assertEqual(cfg.github_client_id, "from_process")
            self.assertEqual(cfg.github_client_secret, "secret_dotenv")
            self.assertEqual(cfg.admin_github_ids, frozenset({"206228427", "999"}))
            self.assertEqual(cfg.db_path, root / "custom" / "db.sqlite3")


class CommunityServerApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.fake_github = FakeGitHubOAuthClient()
        self.fake_github.profiles_by_code["code-alice"] = GitHubUserProfile(
            github_user_id="1001",
            github_login="alice_ar",
            display_name="أليس المترجمة",
            avatar_url="https://avatars.githubusercontent.com/u/1001",
        )
        self.fake_github.profiles_by_code["code-bob"] = GitHubUserProfile(
            github_user_id="1002",
            github_login="bob_ui",
            display_name="بوب",
        )
        self.fake_github.profiles_by_code["code-mod"] = GitHubUserProfile(
            github_user_id="9999",
            github_login="simsima_mod",
            display_name="المشرف",
        )
        self.config = ServerConfig(
            db_path=self.root / "community.sqlite3",
            storage_backend="local",
            storage_dir=self.root / "packs",
            public_base_url="http://testserver",
            github_client_id="gh-client",
            github_client_secret="gh-secret",
            admin_github_ids=frozenset({"9999"}),
            admin_api_key="test-admin-secret",
            auto_publish_new_authors=False,
            upload_rate_limit_count=10,
            report_rate_limit_count=3,
        )
        self.app = create_app(self.config, github_client=self.fake_github)
        self.client = TestClient(self.app)
        self.client.__enter__()

    def tearDown(self) -> None:
        self.client.__exit__(None, None, None)
        self._tmp.cleanup()

    def _login_via_github(self, code: str) -> tuple[str, dict]:
        start_resp = self.client.post("/v1/auth/github/start")
        self.assertEqual(start_resp.status_code, 200)
        start_data = start_resp.json()
        state = parse_qs(urlparse(start_data["authorize_url"]).query)["state"][0]

        poll_pending = self.client.post(
            "/v1/auth/github/poll",
            json={
                "flow_id": start_data["flow_id"],
                "poll_secret": start_data["poll_secret"],
            },
        )
        self.assertEqual(poll_pending.status_code, 200)
        self.assertEqual(poll_pending.json()["status"], "pending")

        cb_resp = self.client.get(
            "/v1/auth/github/callback",
            params={"code": code, "state": state},
        )
        self.assertEqual(cb_resp.status_code, 200)

        # Wrong poll secret must be rejected.
        bad_poll = self.client.post(
            "/v1/auth/github/poll",
            json={"flow_id": start_data["flow_id"], "poll_secret": "wrong-secret"},
        )
        self.assertEqual(bad_poll.status_code, 403)

        poll_done = self.client.post(
            "/v1/auth/github/poll",
            json={
                "flow_id": start_data["flow_id"],
                "poll_secret": start_data["poll_secret"],
            },
        )
        self.assertEqual(poll_done.status_code, 200)
        payload = poll_done.json()
        self.assertEqual(payload["status"], "completed")

        # Polling again after token pickup must fail (single-use pickup).
        reuse_poll = self.client.post(
            "/v1/auth/github/poll",
            json={
                "flow_id": start_data["flow_id"],
                "poll_secret": start_data["poll_secret"],
            },
        )
        self.assertEqual(reuse_poll.status_code, 409)
        return payload["access_token"], payload["author"]

    def test_oauth_flow_me_and_logout(self) -> None:
        token, author = self._login_via_github("code-alice")
        self.assertEqual(author["github_login"], "alice_ar")
        self.assertEqual(author["trust_tier"], "new")

        me = self.client.get("/v1/me", headers={"Authorization": f"Bearer {token}"})
        self.assertEqual(me.status_code, 200)
        self.assertEqual(me.json()["author"]["author_id"], author["author_id"])

        logout = self.client.post(
            "/v1/auth/logout", headers={"Authorization": f"Bearer {token}"}
        )
        self.assertEqual(logout.status_code, 200)

        me_after = self.client.get("/v1/me", headers={"Authorization": f"Bearer {token}"})
        self.assertEqual(me_after.status_code, 401)

    def test_oauth_cancellation_marks_flow_failed_and_escapes_html(self) -> None:
        start_data = self.client.post("/v1/auth/github/start").json()
        state = parse_qs(urlparse(start_data["authorize_url"]).query)["state"][0]
        cb = self.client.get(
            "/v1/auth/github/callback",
            params={"state": state, "error": "access_denied", "error_description": "<script>x</script>"},
        )
        self.assertEqual(cb.status_code, 400)
        self.assertNotIn("<script>x</script>", cb.text)
        poll = self.client.post(
            "/v1/auth/github/poll",
            json={"flow_id": start_data["flow_id"], "poll_secret": start_data["poll_secret"]},
        )
        self.assertEqual(poll.json()["status"], "failed")

    def test_contributor_identities_versioning_moderation_and_client_tm_roundtrip(self) -> None:
        alice_token, alice = self._login_via_github("code-alice")
        bob_token, bob = self._login_via_github("code-bob")
        mod_token, mod = self._login_via_github("code-mod")
        self.assertEqual(mod["trust_tier"], "moderator")

        with tempfile.TemporaryDirectory() as client_tmp:
            client_dir = Path(client_tmp)
            if HAS_SIMSIMA_HOOK:
                alice_tm = TranslationMemoryStore(client_dir / "alice.sqlite3")
                try:
                    identity = PortableGameIdentity(
                        game_id="steam:1466640",
                        executable_name="Road 96.exe",
                        title="Road 96",
                        steam_appid="1466640",
                        build_id="build-100",
                        identity_source="steam_acf",
                    )
                    alice_tm.ensure_game(
                        identity,
                        engine_id="unity",
                        runtime_variant="il2cpp",
                    )
                    alice_tm.upsert_unit(
                        game_id="steam:1466640",
                        source_text="Hit the road, kid!",
                        target_logical="انطلق في الطريق يا فتى!",
                        source_lang="en",
                        target_lang="ar",
                        role="dialogue",
                        origin="human_edited",
                        trust_level="verified",
                        review_status="approved",
                    )
                    exported_path = alice_tm.export_pack(
                        "steam:1466640",
                        client_dir / "road96_alice_v1.json",
                        source_lang="en",
                        target_lang="ar",
                    )
                    exported_bytes = exported_path.read_bytes()
                finally:
                    alice_tm.close()
            else:
                exported_bytes = _pack_bytes(
                    _make_sample_pack_dict(
                        build_id="build-100",
                        source_raw="Hit the road, kid!",
                        target_logical="انطلق في الطريق يا فتى!",
                    )
                )

            # Alice (new author) uploads v1 -> enters pending_review, invisible to players.
            upload_resp = self.client.post(
                "/v1/packs",
                headers={"Authorization": f"Bearer {alice_token}"},
                data={
                    "title": "تعريب أليس اليدوي",
                    "description": "مراجعة كاملة للحوارات",
                    "release_notes": "الإصدار الأول",
                },
                files={"file": ("road96.json", exported_bytes, "application/json")},
            )
            self.assertEqual(upload_resp.status_code, 201)
            alice_pack = upload_resp.json()
            alice_pack_id = alice_pack["pack_id"]
            self.assertFalse(alice_pack["published_immediately"])
            self.assertEqual(alice_pack["status"], "pending_review")

            public_before = self.client.get("/v1/games/steam:1466640/packs")
            self.assertEqual(public_before.status_code, 200)
            self.assertEqual(public_before.json()["packs"], [])

            unauth_dl = self.client.get(f"/v1/packs/{alice_pack_id}/download")
            self.assertEqual(unauth_dl.status_code, 404)

            # Moderator reviews queue and approves Alice v1 + promotes Alice to trusted.
            queue_resp = self.client.get(
                "/v1/moderation/queue",
                headers={"Authorization": f"Bearer {mod_token}"},
            )
            self.assertEqual(queue_resp.status_code, 200)
            self.assertEqual(len(queue_resp.json()["pending_versions"]), 1)

            approve_resp = self.client.post(
                f"/v1/moderation/packs/{alice_pack_id}/versions/1/decision",
                headers={"Authorization": f"Bearer {mod_token}"},
                json={"decision": "approve", "promote_author": True},
            )
            self.assertEqual(approve_resp.status_code, 200)
            self.assertEqual(approve_resp.json()["published_version"], 1)

            # Bob uploads his own competing pack for the SAME game and gets approved.
            bob_pack_bytes = _pack_bytes(
                _make_sample_pack_dict(
                    source_raw="Main Menu",
                    target_logical="القائمة الرئيسية",
                    role="ui",
                    trust_level="candidate",
                    review_status="auto",
                )
            )
            bob_upload = self.client.post(
                "/v1/packs",
                headers={"Authorization": f"Bearer {bob_token}"},
                data={"title": "تعريب القوائم السريع"},
                files={"file": ("bob.json", bob_pack_bytes, "application/json")},
            )
            self.assertEqual(bob_upload.status_code, 201)
            bob_pack_id = bob_upload.json()["pack_id"]
            self.assertNotEqual(bob_pack_id, alice_pack_id)

            # Approve Bob via admin API key as well.
            self.client.post(
                f"/v1/moderation/packs/{bob_pack_id}/versions/1/decision",
                headers={"X-Simsima-Admin-Key": "test-admin-secret"},
                json={"decision": "approve", "promote_author": False},
            )

            # Anonymous player enters game -> sees both contributor packs with independent IDs and stats.
            listing = self.client.get("/v1/games/steam:1466640/packs").json()["packs"]
            self.assertEqual(len(listing), 2)
            self.assertEqual(listing[0]["pack_id"], alice_pack_id)
            self.assertEqual(listing[0]["author"]["author_id"], alice["author_id"])
            self.assertEqual(listing[0]["latest_published"]["verified_count"], 1)
            self.assertEqual(listing[1]["pack_id"], bob_pack_id)
            self.assertEqual(listing[1]["author"]["author_id"], bob["author_id"])

            # Player picks Alice's pack and downloads without logging in, then imports via TranslationMemoryStore.
            dl_resp = self.client.get(f"/v1/packs/{alice_pack_id}/download")
            self.assertEqual(dl_resp.status_code, 200)
            server_sha = dl_resp.headers["x-simsima-pack-sha256"]
            self.assertEqual(hashlib.sha256(dl_resp.content).hexdigest(), server_sha)
            downloaded_path = client_dir / "downloaded_alice.json"
            downloaded_path.write_bytes(dl_resp.content)

            if HAS_SIMSIMA_HOOK:
                player_tm = TranslationMemoryStore(client_dir / "player.sqlite3")
                try:
                    player_tm.ensure_game(identity)
                    preview = player_tm.inspect_pack(
                        downloaded_path,
                        expected_game_id="steam:1466640",
                        local_build_id="build-100",
                    )
                    self.assertEqual(preview.pack_sha256, server_sha)
                    import_summary = player_tm.import_pack(
                        downloaded_path,
                        expected_game_id="steam:1466640",
                        expected_pack_sha256=server_sha,
                        local_build_id="build-100",
                    )
                    self.assertEqual(import_summary.inserted, 1)
                    hit = player_tm.lookup("steam:1466640", "Hit the road, kid!", target_lang="ar")
                    self.assertIsNotNone(hit)
                    self.assertEqual(hit.target_logical, "انطلق في الطريق يا فتى!")
                finally:
                    player_tm.close()

            alice_detail = self.client.get(f"/v1/packs/{alice_pack_id}").json()
            self.assertEqual(alice_detail["downloads_count"], 1)

            # Ownership & duplicate protections on version upload.
            bob_hijack = self.client.post(
                f"/v1/packs/{alice_pack_id}/versions",
                headers={"Authorization": f"Bearer {bob_token}"},
                files={"file": ("hijack.json", bob_pack_bytes, "application/json")},
            )
            self.assertEqual(bob_hijack.status_code, 403)

            alice_dup = self.client.post(
                f"/v1/packs/{alice_pack_id}/versions",
                headers={"Authorization": f"Bearer {alice_token}"},
                files={"file": ("dup.json", exported_bytes, "application/json")},
            )
            self.assertEqual(alice_dup.status_code, 409)

            # Promoted Alice uploads v2 -> auto-published immediately!
            alice_v2_bytes = _pack_bytes(
                _make_sample_pack_dict(
                    build_id="build-101",
                    source_raw="Hit the road, kid!",
                    target_logical="انطلق في الطريق يا فتى!",
                    extra_entries=[
                        {
                            "role": "dialogue",
                            "source_raw": "Where are you heading?",
                            "target_logical": "إلى أين تتجه؟",
                            "origin": "human_edited",
                            "trust_level": "verified",
                            "review_status": "approved",
                        }
                    ],
                )
            )
            v2_resp = self.client.post(
                f"/v1/packs/{alice_pack_id}/versions",
                headers={"Authorization": f"Bearer {alice_token}"},
                data={"release_notes": "إضافة حوار جديد"},
                files={"file": ("v2.json", alice_v2_bytes, "application/json")},
            )
            self.assertEqual(v2_resp.status_code, 201)
            self.assertTrue(v2_resp.json()["published_immediately"])
            self.assertEqual(v2_resp.json()["published_version"], 2)

            # Bob (still tier='new') uploads v2 -> stays pending_review while v1 remains live for players!
            bob_v2_bytes = _pack_bytes(
                _make_sample_pack_dict(
                    source_raw="Settings",
                    target_logical="الإعدادات",
                    role="ui",
                    trust_level="verified",
                    review_status="approved",
                )
            )
            bob_v2_resp = self.client.post(
                f"/v1/packs/{bob_pack_id}/versions",
                headers={"Authorization": f"Bearer {bob_token}"},
                files={"file": ("bob_v2.json", bob_v2_bytes, "application/json")},
            )
            self.assertEqual(bob_v2_resp.status_code, 201)
            self.assertFalse(bob_v2_resp.json()["published_immediately"])
            self.assertEqual(bob_v2_resp.json()["latest_version"], 2)
            self.assertEqual(bob_v2_resp.json()["published_version"], 1)

            # Anonymous player reports Bob's pack; rate limit enforces after 3 reports.
            for idx in range(3):
                rep = self.client.post(
                    f"/v1/packs/{bob_pack_id}/report",
                    json={"version_number": 1, "reason": f"bad_text_{idx}"},
                )
                self.assertEqual(rep.status_code, 201)
            rep_429 = self.client.post(
                f"/v1/packs/{bob_pack_id}/report",
                json={"version_number": 1, "reason": "spam"},
            )
            self.assertEqual(rep_429.status_code, 429)

            # Banning Bob revokes Bob's token and excludes Bob's pack from public listings.
            ban = self.client.post(
                f"/v1/moderation/authors/{bob['author_id']}",
                headers={"X-Simsima-Admin-Key": "test-admin-secret"},
                json={"is_banned": True},
            )
            self.assertEqual(ban.status_code, 200)
            self.assertEqual(
                self.client.get("/v1/me", headers={"Authorization": f"Bearer {bob_token}"}).status_code,
                401,
            )
            listing_after_ban = self.client.get("/v1/games/steam:1466640/packs").json()["packs"]
            self.assertEqual([item["pack_id"] for item in listing_after_ban], [alice_pack_id])

    def test_oversized_upload_visibility_toggle_and_moderator_hide_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as small_tmp:
            small_root = Path(small_tmp)
            small_cfg = ServerConfig(
                db_path=small_root / "small.sqlite3",
                storage_backend="local",
                storage_dir=small_root / "packs",
                public_base_url="http://testserver",
                github_client_id="gh-client",
                github_client_secret="gh-secret",
                admin_api_key="admin-key",
                auto_publish_new_authors=True,
                max_pack_bytes=2048,
                upload_rate_limit_count=10,
            )
            app = create_app(small_cfg, github_client=self.fake_github)
            with TestClient(app) as client:
                start_data = client.post("/v1/auth/github/start").json()
                state = parse_qs(urlparse(start_data["authorize_url"]).query)["state"][0]
                client.get(
                    "/v1/auth/github/callback",
                    params={"code": "code-alice", "state": state},
                )
                alice_token = client.post(
                    "/v1/auth/github/poll",
                    json={"flow_id": start_data["flow_id"], "poll_secret": start_data["poll_secret"]},
                ).json()["access_token"]

                # Oversized upload must be rejected cleanly with HTTP 413.
                huge_bytes = b"{" + (b" " * 3000) + b"}"
                too_big = client.post(
                    "/v1/packs",
                    headers={"Authorization": f"Bearer {alice_token}"},
                    data={"title": "ضخم"},
                    files={"file": ("big.json", huge_bytes, "application/json")},
                )
                self.assertEqual(too_big.status_code, 413)

                # Publish valid v1 and v2, verify author hide/unhide and moderator hide fallback v2 -> v1.
                v1_resp = client.post(
                    "/v1/packs",
                    headers={"Authorization": f"Bearer {alice_token}"},
                    data={"title": "تعريب تجريبي"},
                    files={"file": ("v1.json", _pack_bytes(_make_sample_pack_dict()), "application/json")},
                )
                self.assertEqual(v1_resp.status_code, 201)
                pack_id = v1_resp.json()["pack_id"]

                v2_resp = client.post(
                    f"/v1/packs/{pack_id}/versions",
                    headers={"Authorization": f"Bearer {alice_token}"},
                    files={
                        "file": (
                            "v2.json",
                            _pack_bytes(_make_sample_pack_dict(target_logical="انطلق على الطريق!")),
                            "application/json",
                        )
                    },
                )
                self.assertEqual(v2_resp.status_code, 201)
                self.assertEqual(v2_resp.json()["published_version"], 2)

                # Another user cannot mutate pack metadata.
                start_bob = client.post("/v1/auth/github/start").json()
                state_bob = parse_qs(urlparse(start_bob["authorize_url"]).query)["state"][0]
                client.get("/v1/auth/github/callback", params={"code": "code-bob", "state": state_bob})
                bob_token = client.post(
                    "/v1/auth/github/poll",
                    json={"flow_id": start_bob["flow_id"], "poll_secret": start_bob["poll_secret"]},
                ).json()["access_token"]
                self.assertEqual(
                    client.patch(
                        f"/v1/packs/{pack_id}",
                        headers={"Authorization": f"Bearer {bob_token}"},
                        json={"hidden": True},
                    ).status_code,
                    403,
                )

                # Author hides and restores pack.
                self.assertEqual(
                    client.patch(
                        f"/v1/packs/{pack_id}",
                        headers={"Authorization": f"Bearer {alice_token}"},
                        json={"hidden": True, "title": "عنوان محدث"},
                    ).status_code,
                    200,
                )
                self.assertEqual(client.get("/v1/games/steam:1466640/packs").json()["packs"], [])
                self.assertEqual(
                    client.patch(
                        f"/v1/packs/{pack_id}",
                        headers={"Authorization": f"Bearer {alice_token}"},
                        json={"hidden": False},
                    ).status_code,
                    200,
                )
                self.assertEqual(len(client.get("/v1/games/steam:1466640/packs").json()["packs"]), 1)

                # Moderator hides bad v2 -> automatically falls back to published v1.
                mod_hide = client.post(
                    f"/v1/moderation/packs/{pack_id}/versions/2/decision",
                    headers={"X-Simsima-Admin-Key": "admin-key"},
                    json={"decision": "hide", "moderator_note": "broken strings"},
                )
                self.assertEqual(mod_hide.status_code, 200)
                self.assertEqual(mod_hide.json()["published_version"], 1)


if __name__ == "__main__":
    unittest.main()
