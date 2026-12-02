"""One-click GitHub App Manifest registration helper for Simsima Community Server."""
from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer
import html
import json
from pathlib import Path
import secrets
import sys
import threading
from urllib.parse import parse_qs, urlparse
import webbrowser

import httpx


def update_env_file(env_path: Path, updates: dict[str, str]) -> None:
    """Safely update key=value pairs inside .env while preserving unrelated entries."""
    lines: list[str] = []
    remaining = dict(updates)
    if env_path.is_file():
        for raw_line in env_path.read_text(encoding="utf-8").splitlines():
            stripped = raw_line.strip()
            if stripped and not stripped.startswith("#") and "=" in stripped:
                key, _ = stripped.split("=", 1)
                clean_key = key.strip()
                if clean_key in remaining:
                    lines.append(f"{clean_key}={remaining.pop(clean_key)}")
                    continue
            lines.append(raw_line)
    for key, val in remaining.items():
        lines.append(f"{key}={val}")
    env_path.parent.mkdir(parents=True, exist_ok=True)
    env_path.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8", newline="\n")


def exchange_manifest_code(
    *,
    code: str,
    server_root: Path,
    public_base_url: str,
    admin_github_id: str = "",
) -> dict[str, str]:
    """Exchange a GitHub App manifest code and write credentials safely to .env."""
    resp = httpx.post(
        f"https://api.github.com/app-manifests/{code.strip()}/conversions",
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "SimsimaCommunitySetup/0.1",
        },
        timeout=20.0,
    )
    if resp.status_code >= 400:
        raise RuntimeError(f"GitHub conversion error ({resp.status_code}): {resp.text[:300]}")
    data = resp.json()
    client_id = str(data.get("client_id") or "")
    client_secret = str(data.get("client_secret") or "")
    slug = str(data.get("slug") or "")
    app_id = str(data.get("id") or "")
    html_url = str(data.get("html_url") or "")
    owner_id = str((data.get("owner") or {}).get("id") or admin_github_id or "")
    if not client_id or not client_secret:
        raise RuntimeError("لم يرجع GitHub معرف Client ID أو Client Secret.")

    env_updates = {
        "SIMSIMA_PUBLIC_BASE_URL": public_base_url.rstrip("/"),
        "SIMSIMA_GITHUB_CLIENT_ID": client_id,
        "SIMSIMA_GITHUB_CLIENT_SECRET": client_secret,
    }
    if owner_id:
        env_updates["SIMSIMA_ADMIN_GITHUB_IDS"] = owner_id
    update_env_file(server_root / ".env", env_updates)
    return {
        "app_id": app_id,
        "slug": slug,
        "html_url": html_url,
        "client_id": client_id,
        "owner_id": owner_id,
    }


def run_manifest_setup(
    *,
    server_root: Path,
    app_name: str,
    homepage_url: str,
    public_base_url: str,
    admin_github_id: str = "",
    open_browser: bool = True,
    timeout_seconds: float = 900.0,
) -> dict[str, str]:
    state = secrets.token_urlsafe(24)
    result_holder: dict[str, str] = {}
    done_event = threading.Event()

    class SetupHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            port = self.server.server_port
            if parsed.path == "/setup":
                manifest = {
                    "name": app_name,
                    "url": homepage_url,
                    "hook_attributes": {"url": homepage_url, "active": False},
                    "redirect_url": f"http://127.0.0.1:{port}/manifest-callback",
                    "callback_urls": [f"{public_base_url.rstrip('/')}/v1/auth/github/callback"],
                    "public": True,
                    "request_oauth_on_install": True,
                    "default_permissions": {},
                }
                manifest_json = html.escape(json.dumps(manifest))
                action_url = html.escape(f"https://github.com/settings/apps/new?state={state}")
                page = f"""<!doctype html>
<html lang="ar" dir="rtl">
<head><meta charset="utf-8" /><title>إعداد GitHub App لـ Simsima</title></head>
<body style="font-family:system-ui;background:#04162d;color:#f6e7c1;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;">
  <form id="f" method="post" action="{action_url}" style="text-align:center;background:#062244;padding:28px;border-radius:12px;border:1px solid #d7a744;">
    <input type="hidden" name="manifest" value="{manifest_json}" />
    <h2>إنشاء تطبيق GitHub لـ Simsima</h2>
    <p>سيتم تحويلك الآن إلى GitHub لتأكيد إنشاء التطبيق بنقرة واحدة…</p>
    <button type="submit" style="padding:10px 20px;font-size:15px;cursor:pointer;">المتابعة إلى GitHub</button>
  </form>
  <script>document.getElementById('f').submit();</script>
</body>
</html>"""
                raw = page.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return

            if parsed.path == "/manifest-callback":
                qs = parse_qs(parsed.query)
                code = (qs.get("code") or [""])[0].strip()
                got_state = (qs.get("state") or [""])[0].strip()
                if not code or got_state != state:
                    self._send_html(400, "فشل التحقق من حالة التسجيل (state/code).")
                    return
                try:
                    info = exchange_manifest_code(
                        code=code,
                        server_root=server_root,
                        public_base_url=public_base_url,
                        admin_github_id=admin_github_id,
                    )
                    result_holder.update(info)
                    self._send_html(
                        200,
                        f"تم إنشاء تطبيق GitHub ({info['slug']}) وحفظ بياناته في SimsimaCommunityServer/.env بنجاح! يمكنك إغلاق هذه الصفحة.",
                    )
                except RuntimeError as exc:
                    self._send_html(500, str(exc))
                finally:
                    done_event.set()
                return

            self.send_response(404)
            self.end_headers()

        def _send_html(self, status: int, text: str) -> None:
            safe = html.escape(text)
            raw = (
                f'<!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8" />'
                f'<body style="font-family:system-ui;background:#04162d;color:#f6e7c1;display:flex;align-items:center;justify-content:center;min-height:100vh;">'
                f'<div style="background:#062244;padding:24px;border-radius:12px;border:1px solid #2ecc71;">{safe}</div></body></html>'
            ).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    httpd = HTTPServer(("127.0.0.1", 0), SetupHandler)
    setup_url = f"http://127.0.0.1:{httpd.server_port}/setup"
    print(f"SETUP_URL={setup_url}", flush=True)
    if open_browser:
        webbrowser.open(setup_url)

    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        done_event.wait(timeout=timeout_seconds)
    finally:
        httpd.shutdown()
        httpd.server_close()
    return result_holder


def main() -> int:
    server_root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description="Register a GitHub App for Simsima Community Server")
    parser.add_argument("--name", default=f"Simsima-Community-{secrets.token_hex(3)}")
    parser.add_argument("--homepage-url", default="https://github.com/ishak10123/Simsima-Community-Server")
    parser.add_argument("--public-base-url", default="http://127.0.0.1:8787")
    parser.add_argument("--admin-id", default="206228427")
    parser.add_argument("--timeout", type=float, default=900.0)
    parser.add_argument("--exchange-code", default="")
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()

    if args.exchange_code.strip():
        res = exchange_manifest_code(
            code=args.exchange_code,
            server_root=server_root,
            public_base_url=args.public_base_url,
            admin_github_id=args.admin_id,
        )
        print(f"REGISTERED_APP={json.dumps(res, ensure_ascii=False)}")
        return 0

    res = run_manifest_setup(
        server_root=server_root,
        app_name=args.name,
        homepage_url=args.homepage_url,
        public_base_url=args.public_base_url,
        admin_github_id=args.admin_id,
        open_browser=not args.no_browser,
        timeout_seconds=args.timeout,
    )
    if not res:
        print("Timed out waiting for GitHub App manifest callback.", file=sys.stderr)
        return 1
    print(f"REGISTERED_APP={json.dumps(res, ensure_ascii=False)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
