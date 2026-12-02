"""Local and production ASGI entrypoint for Simsima Community Server."""
from __future__ import annotations

import os

import uvicorn

from .app import create_app
from .config import ServerConfig, default_server_root, load_env_file

_SERVER_ROOT = default_server_root()
app = create_app(ServerConfig.from_env(_SERVER_ROOT))


def main() -> None:
    file_env = load_env_file(_SERVER_ROOT / ".env")
    host = (
        os.environ.get("SIMSIMA_SERVER_HOST")
        or file_env.get("SIMSIMA_SERVER_HOST")
        or "127.0.0.1"
    ).strip() or "127.0.0.1"
    port_raw = (
        os.environ.get("SIMSIMA_SERVER_PORT")
        or file_env.get("SIMSIMA_SERVER_PORT")
        or "8787"
    ).strip() or "8787"
    uvicorn.run(app, host=host, port=int(port_raw))


if __name__ == "__main__":
    main()
