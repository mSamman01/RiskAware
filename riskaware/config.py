"""All settings come from environment variables (or a local .env file).

Nothing secret is ever written in the code. Copy .env.example to .env and fill it in.
"""
import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _bool(name, default=False):
    value = os.getenv(name)
    if value is None or value == "":
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def _int(name, default):
    value = os.getenv(name)
    return int(value) if value not in (None, "") else default


def _int_list(name, default):
    value = os.getenv(name)
    if not value:
        return list(default)
    return [int(x) for x in value.split(",") if x.strip()]


@dataclass
class Settings:
    # Run against bundled sample data instead of a real Wazuh server
    demo_mode: bool = True

    # Wazuh server API (port 55000) - agents, SCA results, manager status
    wazuh_api_url: str = "https://192.168.56.10:55000"
    wazuh_api_user: str = "wazuh-wui"
    wazuh_api_password: str = ""

    # Wazuh indexer (port 9200) - stored alerts
    indexer_url: str = "https://192.168.56.10:9200"
    indexer_user: str = "admin"
    indexer_password: str = ""

    # True, False, or a path to Wazuh's root-ca.pem
    verify_ssl: object = False
    api_timeout: int = 90  # seconds per request; Wazuh is slow while agents are rescanning

    # Assessment tuning
    lookback_hours: int = 24
    concurrent_window_minutes: int = 60
    business_hours_start: int = 7
    business_hours_end: int = 19
    timezone: str = "Asia/Riyadh"
    ddos_rule_ids: list = field(default_factory=lambda: [31151, 31161, 31162, 31163])
    patch_max_age_days: int = 90        # TCC 2-3-1-1: patch at least every three months
    hardening_min_score: int = 70       # minimum CIS score (%) counted as hardened
    inventory_max_age_days: int = 7     # inventory older than this is considered stale
    allowed_ports: list = field(default_factory=list)  # risky ports you have approved

    # Web app
    admin_username: str = "admin"
    admin_password: str = ""
    secret_key: str = ""
    db_path: str = str(PROJECT_ROOT / "riskaware.db")

    # Optional AI summary
    openai_api_key: str = ""
    openai_model: str = "gpt-4o-mini"


def load_settings() -> Settings:
    verify = os.getenv("WAZUH_VERIFY_SSL", "false")
    if verify.lower() in ("true", "1", "yes"):
        verify_ssl = True
    elif verify.lower() in ("false", "0", "no", ""):
        verify_ssl = False
    else:
        verify_ssl = verify  # path to a CA certificate

    defaults = Settings()
    return Settings(
        demo_mode=_bool("DEMO_MODE", True),
        wazuh_api_url=os.getenv("WAZUH_API_URL", defaults.wazuh_api_url).rstrip("/"),
        wazuh_api_user=os.getenv("WAZUH_API_USER", defaults.wazuh_api_user),
        wazuh_api_password=os.getenv("WAZUH_API_PASSWORD", ""),
        indexer_url=os.getenv("WAZUH_INDEXER_URL", defaults.indexer_url).rstrip("/"),
        indexer_user=os.getenv("WAZUH_INDEXER_USER", defaults.indexer_user),
        indexer_password=os.getenv("WAZUH_INDEXER_PASSWORD", ""),
        verify_ssl=verify_ssl,
        api_timeout=_int("API_TIMEOUT", defaults.api_timeout),
        lookback_hours=_int("LOOKBACK_HOURS", defaults.lookback_hours),
        concurrent_window_minutes=_int("CONCURRENT_WINDOW_MINUTES", defaults.concurrent_window_minutes),
        business_hours_start=_int("BUSINESS_HOURS_START", defaults.business_hours_start),
        business_hours_end=_int("BUSINESS_HOURS_END", defaults.business_hours_end),
        timezone=os.getenv("TIMEZONE", defaults.timezone),
        ddos_rule_ids=_int_list("DDOS_RULE_IDS", defaults.ddos_rule_ids),
        patch_max_age_days=_int("PATCH_MAX_AGE_DAYS", defaults.patch_max_age_days),
        hardening_min_score=_int("HARDENING_MIN_SCORE", defaults.hardening_min_score),
        inventory_max_age_days=_int("INVENTORY_MAX_AGE_DAYS", defaults.inventory_max_age_days),
        allowed_ports=_int_list("ALLOWED_PORTS", []),
        admin_username=os.getenv("ADMIN_USERNAME", defaults.admin_username),
        admin_password=os.getenv("ADMIN_PASSWORD", ""),
        secret_key=os.getenv("SECRET_KEY") or secrets.token_hex(32),
        db_path=os.getenv("DB_PATH", defaults.db_path),
        openai_api_key=os.getenv("OPENAI_API_KEY", ""),
        openai_model=os.getenv("OPENAI_MODEL", defaults.openai_model),
    )
