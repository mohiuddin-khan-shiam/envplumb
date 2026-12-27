"""Demo Python backend showing envplumb AST-based environment variable scanning."""

from __future__ import annotations

import os
from os import environ


def load_settings() -> dict[str, object]:
    """Load service settings.

    Note: os.getenv("COMMENT_ONLY_VAR") in a docstring is ignored by envplumb.
    """
    # os.getenv("IGNORED_COMMENT_VAR") is also ignored.
    return {
        "env": os.environ["APP_ENV"],
        "port": int(os.getenv("APP_PORT", "8080")),
        "debug": os.environ.get("DEBUG", "false").lower() == "true",
        "support_email": os.getenv("SUPPORT_EMAIL", "ops@example.com"),
        "rate_limit": float(environ.get("RATE_LIMIT_RPS", "25.5")),
        "bind_host": os.getenv("BIND_HOST", "127.0.0.1"),
        "data_dir": os.getenv("DATA_DIR", "./data"),
        "release": os.getenv("RELEASE_TAG", "v1.0.0"),
        "api_token": os.getenv("API_TOKEN", ""),
        "workers": int(os.getenv("WORKERS", "4")),
    }
