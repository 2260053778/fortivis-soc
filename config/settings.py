import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def get_organization_id() -> int:
    """Return the active organization ID for local/development operations."""
    return int(os.getenv("ORGANIZATION_ID", "1"))


def get_database_url() -> str:
    """Return PostgreSQL or SQLite database URL for the selected environment."""
    url = os.getenv("DATABASE_URL", "").strip()
    if url:
        if url.startswith("postgres://"):
            url = url.replace("postgres://", "postgresql+psycopg://", 1)
        elif url.startswith("postgresql://") and "+psycopg" not in url:
            url = url.replace("postgresql://", "postgresql+psycopg://", 1)
        return url
    return ""


def get_database_path() -> Path:
    """Resolve the SQLite path for local development.

    The DATABASE_PATH variable allows deployments to override the default
    location. Future database backends can replace this helper centrally.
    """
    configured_path = os.getenv("DATABASE_PATH", "").strip()
    if configured_path:
        path = Path(configured_path).expanduser()
        if not path.is_absolute():
            path = PROJECT_ROOT / path
        return path.resolve()
    return PROJECT_ROOT / "db" / "soc.db"


def get_api_base_url() -> str:
    """Return the API base URL for dashboard integration."""
    return os.getenv(
        "FORTIVIS_API_URL",
        "https://fortivis-soc-api-ag0b.onrender.com",
    ).rstrip("/")


def get_api_key() -> str:
    """Development API bearer key. Production keys should come from a secret manager."""
    return os.getenv("FORTIVIS_API_KEY", "fortivis-deploy-key")
