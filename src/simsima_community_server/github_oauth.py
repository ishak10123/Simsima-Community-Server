"""GitHub App / OAuth user identity exchange helpers."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol
from urllib.parse import urlencode

import httpx

from .config import ServerConfig


class GitHubOAuthError(RuntimeError):
    """Raised when GitHub authorization code exchange or profile fetch fails."""


@dataclass(frozen=True, slots=True)
class GitHubUserProfile:
    """Minimal verified GitHub identity returned after login."""

    github_user_id: str
    github_login: str
    display_name: str
    avatar_url: str = ""


class GitHubOAuthClient(Protocol):
    """Protocol implemented by real and test GitHub OAuth clients."""

    def build_authorize_url(self, *, state: str, redirect_uri: str) -> str: ...

    def exchange_code_for_user(
        self, *, code: str, redirect_uri: str
    ) -> GitHubUserProfile: ...


class HttpxGitHubOAuthClient:
    """GitHub user-to-server authorization client that discards upstream tokens immediately."""

    def __init__(self, config: ServerConfig, *, timeout_seconds: float = 15.0) -> None:
        self._config = config
        self._timeout = timeout_seconds

    def is_configured(self) -> bool:
        return bool(self._config.github_client_id and self._config.github_client_secret)

    def build_authorize_url(self, *, state: str, redirect_uri: str) -> str:
        if not self.is_configured():
            raise GitHubOAuthError("GitHub OAuth credentials are not configured on this server")
        params: dict[str, str] = {
            "client_id": self._config.github_client_id,
            "redirect_uri": redirect_uri,
            "state": state,
        }
        if self._config.github_scope:
            params["scope"] = self._config.github_scope
        return f"{self._config.github_authorize_url}?{urlencode(params)}"

    def exchange_code_for_user(
        self, *, code: str, redirect_uri: str
    ) -> GitHubUserProfile:
        if not self.is_configured():
            raise GitHubOAuthError("GitHub OAuth credentials are not configured on this server")
        clean_code = code.strip()
        if not clean_code:
            raise GitHubOAuthError("Missing authorization code")

        headers = {
            "Accept": "application/json",
            "User-Agent": "SimsimaCommunityServer/0.1",
        }
        try:
            with httpx.Client(timeout=self._timeout) as client:
                token_resp = client.post(
                    self._config.github_token_url,
                    data={
                        "client_id": self._config.github_client_id,
                        "client_secret": self._config.github_client_secret,
                        "code": clean_code,
                        "redirect_uri": redirect_uri,
                    },
                    headers=headers,
                )
                if token_resp.status_code >= 400:
                    raise GitHubOAuthError(
                        f"GitHub token exchange failed with status {token_resp.status_code}"
                    )
                token_payload = token_resp.json()
                access_token = str(token_payload.get("access_token") or "").strip()
                if not access_token:
                    err = token_payload.get("error_description") or token_payload.get("error") or "missing access_token"
                    raise GitHubOAuthError(f"GitHub token exchange error: {err}")

                user_resp = client.get(
                    self._config.github_api_user_url,
                    headers={
                        "Authorization": f"Bearer {access_token}",
                        "Accept": "application/vnd.github+json",
                        "User-Agent": "SimsimaCommunityServer/0.1",
                    },
                )
        except httpx.HTTPError as exc:
            raise GitHubOAuthError(f"GitHub HTTP request failed: {exc}") from exc

        if user_resp.status_code >= 400:
            raise GitHubOAuthError(
                f"GitHub user profile request failed with status {user_resp.status_code}"
            )
        profile_data = user_resp.json()
        raw_id = profile_data.get("id")
        login = str(profile_data.get("login") or "").strip()
        if raw_id is None or not login:
            raise GitHubOAuthError("GitHub user response missing id or login")
        display_name = str(profile_data.get("name") or login).strip() or login
        avatar_url = str(profile_data.get("avatar_url") or "").strip()
        return GitHubUserProfile(
            github_user_id=str(raw_id),
            github_login=login,
            display_name=display_name,
            avatar_url=avatar_url,
        )
