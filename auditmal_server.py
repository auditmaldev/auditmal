import asyncio
import datetime
import hashlib
import hmac
import json
import logging
import math
import os
import re
import secrets
import sqlite3
import time
import unicodedata
try:
    import defusedxml.ElementTree as ET
except ImportError:
    import xml.etree.ElementTree as ET  # type: ignore[no-redef]
from collections import defaultdict
from contextlib import contextmanager
from email.utils import parsedate_to_datetime
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote_plus, urlparse

import httpx
import yfinance as yf
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from pydantic import BaseModel

_HTTP_CLIENT: Optional[httpx.AsyncClient] = None
_HTTP_CLIENT_LOOP: Optional[asyncio.AbstractEventLoop] = None


def _get_http_client() -> httpx.AsyncClient:
    global _HTTP_CLIENT, _HTTP_CLIENT_LOOP
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None
    if (
        _HTTP_CLIENT is None
        or _HTTP_CLIENT.is_closed
        or (loop is not None and _HTTP_CLIENT_LOOP is not None and loop is not _HTTP_CLIENT_LOOP)
    ):
        _HTTP_CLIENT = httpx.AsyncClient(
            limits=httpx.Limits(max_connections=100, max_keepalive_connections=30, keepalive_expiry=30.0),
            timeout=httpx.Timeout(12.0, connect=5.0),
            follow_redirects=True,
        )
        _HTTP_CLIENT_LOOP = loop
    elif loop is not None and _HTTP_CLIENT_LOOP is None:
        _HTTP_CLIENT_LOOP = loop
    return _HTTP_CLIENT

try:
    import psycopg as _psycopg
    _PG_INTEGRITY_ERROR = _psycopg.errors.IntegrityError
except ImportError:
    _psycopg = None
    _PG_INTEGRITY_ERROR = sqlite3.IntegrityError  # type: ignore[assignment]

try:
    import stripe as _stripe_sdk
except ImportError:
    _stripe_sdk = None  # type: ignore[assignment]

try:
    from argon2 import PasswordHasher as _Argon2PasswordHasher
    from argon2.exceptions import InvalidHashError as _Argon2InvalidHashError
    from argon2.exceptions import VerifyMismatchError as _Argon2VerifyMismatchError

    _ARGON2_HASHER: Optional[_Argon2PasswordHasher] = _Argon2PasswordHasher(
        time_cost=3,
        memory_cost=65536,
        parallelism=4,
        hash_len=32,
        salt_len=16,
    )
except ImportError:
    _ARGON2_HASHER = None
    _Argon2InvalidHashError = ValueError  # type: ignore[assignment,misc]
    _Argon2VerifyMismatchError = ValueError  # type: ignore[assignment,misc]

load_dotenv()

logging.basicConfig(level=logging.INFO)
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)
logger = logging.getLogger("auditmal")

SESSION_IDLE_TTL_SEC = 24 * 3600
SESSION_ABSOLUTE_TTL_SEC = 7 * 24 * 3600
MAX_FAILED_LOGINS = 5
LOCKOUT_DURATION_SEC = 15 * 60
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_IP_RATE_BUCKETS: Dict[Tuple[str, str], List[float]] = defaultdict(list)

SESSION_COOKIE_NAME = "auditmal_session"
CSRF_COOKIE_NAME = "auditmal_csrf"
COOKIE_SECURE_ENV = os.getenv("COOKIE_SECURE", "").strip().lower()


def _resolve_database_url() -> str:
    """Resolve a PostgreSQL connection string from common Render/Neon env var names,
    stripping accidental surrounding quotes and normalizing postgres:// -> postgresql://."""
    for key in ("DATABASE_URL", "POSTGRES_URL", "POSTGRESQL_URL", "NEON_DATABASE_URL"):
        raw = os.getenv(key, "").strip().strip('"').strip("'").strip()
        if raw:
            if raw.startswith("postgres://"):
                raw = "postgresql://" + raw[len("postgres://"):]
            return raw
    return ""


def _resolve_stable_auth_pepper() -> str:
    env_pepper = os.getenv("AUTH_PEPPER", "").strip()
    if env_pepper:
        return env_pepper
    db_url = _resolve_database_url()
    if db_url:
        # Stable across Render restarts/redeploys when AUTH_PEPPER is not explicitly configured
        return hmac.new(b"auditmal-stable-pepper-v1", db_url.encode("utf-8"), hashlib.sha256).hexdigest()
    pepper_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".auditmal_pepper")
    try:
        if os.path.exists(pepper_file):
            saved = open(pepper_file, "r", encoding="utf-8").read().strip()
            if saved:
                return saved
        generated = secrets.token_hex(32)
        with open(pepper_file, "w", encoding="utf-8") as f:
            f.write(generated)
        return generated
    except Exception:
        return hashlib.sha256(b"auditmal-local-fallback-pepper-v1").hexdigest()


_AUTH_PEPPER_VALUE = _resolve_stable_auth_pepper()
AUTH_PEPPER_BYTES = _AUTH_PEPPER_VALUE.encode("utf-8")

IS_PROD = bool(os.getenv("RENDER")) or os.getenv("ENV", "").strip().lower() == "production"
TICKER_RE = re.compile(r"^[A-Z0-9.\-=]{1,14}$")
_REFRESH_COOLDOWN_SEC = 300.0
_REFRESH_LAST_TS: Dict[str, float] = {}


def _validate_ticker(raw: str) -> str:
    sym = (raw or "").strip().upper()
    if not TICKER_RE.match(sym):
        raise HTTPException(status_code=400, detail="Invalid ticker symbol.")
    return sym


COMMODITY_CATALOG: Dict[str, Dict[str, Any]] = {
    "GC=F": {"name": "Gold Futures", "metal_label": "Gold", "unit": "troy oz", "oanda_spot": "OANDA:XAU_USD", "spot_label": "XAU/USD", "nisab_grams": 85, "exchange": "COMEX", "industry": "Precious Metals", "underlying_halal": True, "ribawi": True, "alternatives": "SGOL, PHYS, GLDM (100% allocated physical gold)", "keywords": ["gold", "bullion", "xau", "precious metal", "commodity"]},
    "SI=F": {"name": "Silver Futures", "metal_label": "Silver", "unit": "troy oz", "oanda_spot": "OANDA:XAG_USD", "spot_label": "XAG/USD", "nisab_grams": 595, "exchange": "COMEX", "industry": "Precious Metals", "underlying_halal": True, "ribawi": True, "alternatives": "PSLV, SIVR (100% allocated physical silver)", "keywords": ["silver", "xag", "precious metal", "commodity"]},
    "PL=F": {"name": "Platinum Futures", "metal_label": "Platinum", "unit": "troy oz", "oanda_spot": "OANDA:XPT_USD", "spot_label": "XPT/USD", "exchange": "NYMEX", "industry": "Precious Metals", "underlying_halal": True, "ribawi": False, "alternatives": "PPLT (physical platinum bullion)", "keywords": ["platinum", "xpt", "precious metal", "commodity"]},
    "PA=F": {"name": "Palladium Futures", "metal_label": "Palladium", "unit": "troy oz", "oanda_spot": "OANDA:XPD_USD", "spot_label": "XPD/USD", "exchange": "NYMEX", "industry": "Precious Metals", "underlying_halal": True, "ribawi": False, "alternatives": "PALL (physical palladium bullion)", "keywords": ["palladium", "xpd", "precious metal", "commodity"]},
    "HG=F": {"name": "Copper Futures", "unit": "lb", "exchange": "COMEX", "industry": "Industrial Metals", "underlying_halal": True, "ribawi": False, "alternatives": "Physical copper or Shariah-screened copper miners", "keywords": ["copper", "metal", "commodity"]},
    "CL=F": {"name": "WTI Crude Oil Futures", "unit": "barrel", "exchange": "NYMEX", "industry": "Energy Commodities", "underlying_halal": True, "ribawi": False, "alternatives": "Spot physical oil or Shariah-screened energy equities", "keywords": ["oil", "crude", "wti", "petroleum", "energy", "commodity"]},
    "BZ=F": {"name": "Brent Crude Oil Futures", "unit": "barrel", "exchange": "ICE", "industry": "Energy Commodities", "underlying_halal": True, "ribawi": False, "alternatives": "Spot physical oil or Shariah-screened energy equities", "keywords": ["brent", "oil", "crude", "energy", "commodity"]},
    "NG=F": {"name": "Natural Gas Futures", "unit": "MMBtu", "exchange": "NYMEX", "industry": "Energy Commodities", "underlying_halal": True, "ribawi": False, "alternatives": "Shariah-screened natural gas producers", "keywords": ["natural gas", "gas", "natgas", "energy", "commodity"]},
    "ZC=F": {"name": "Corn Futures", "unit": "bushel", "exchange": "CBOT", "industry": "Agricultural Commodities", "underlying_halal": True, "ribawi": False, "alternatives": "Spot physical grain or Salam contracts", "keywords": ["corn", "grain", "agriculture", "commodity"]},
    "ZW=F": {"name": "Wheat Futures", "unit": "bushel", "exchange": "CBOT", "industry": "Agricultural Commodities", "underlying_halal": True, "ribawi": False, "alternatives": "Spot physical grain or Salam contracts", "keywords": ["wheat", "grain", "agriculture", "commodity"]},
    "ZS=F": {"name": "Soybean Futures", "unit": "bushel", "exchange": "CBOT", "industry": "Agricultural Commodities", "underlying_halal": True, "ribawi": False, "alternatives": "Spot physical soybeans or Salam contracts", "keywords": ["soybean", "soy", "grain", "agriculture", "commodity"]},
    "KC=F": {"name": "Coffee Futures", "unit": "lb", "exchange": "ICE", "industry": "Agricultural Commodities", "underlying_halal": True, "ribawi": False, "alternatives": "Spot physical coffee", "keywords": ["coffee", "agriculture", "commodity"]},
    "SB=F": {"name": "Sugar #11 Futures", "unit": "lb", "exchange": "ICE", "industry": "Agricultural Commodities", "underlying_halal": True, "ribawi": False, "alternatives": "Spot physical sugar", "keywords": ["sugar", "agriculture", "commodity"]},
    "CC=F": {"name": "Cocoa Futures", "unit": "metric ton", "exchange": "ICE", "industry": "Agricultural Commodities", "underlying_halal": True, "ribawi": False, "alternatives": "Spot physical cocoa", "keywords": ["cocoa", "agriculture", "commodity"]},
    "CT=F": {"name": "Cotton Futures", "unit": "lb", "exchange": "ICE", "industry": "Agricultural Commodities", "underlying_halal": True, "ribawi": False, "alternatives": "Spot physical cotton", "keywords": ["cotton", "agriculture", "commodity"]},
    "LE=F": {"name": "Live Cattle Futures", "unit": "lb", "exchange": "CME", "industry": "Livestock Commodities", "underlying_halal": True, "ribawi": False, "alternatives": "Spot physical livestock", "keywords": ["cattle", "livestock", "commodity"]},
    "HE=F": {"name": "Lean Hogs Futures", "unit": "lb", "exchange": "CME", "industry": "Livestock Commodities", "underlying_halal": False, "ribawi": False, "alternatives": "None — underlying swine/pork is strictly prohibited (Haram)", "keywords": ["hogs", "pork", "swine", "livestock", "commodity"]},
}


def _is_commodity_symbol(sym: str) -> bool:
    s = (sym or "").strip().upper()
    return s in COMMODITY_CATALOG or s.endswith("=F")


def _search_commodities(query: str, limit: int = 8) -> List[Dict[str, Any]]:
    q = (query or "").strip().lower()
    if not q:
        return []
    hits: List[Dict[str, Any]] = []
    for sym, meta in COMMODITY_CATALOG.items():
        sym_l = sym.lower()
        name_l = meta["name"].lower()
        ind_l = meta["industry"].lower()
        kws = meta.get("keywords") or []
        if q in sym_l or q in name_l or q in ind_l or any(q in k for k in kws):
            hits.append({
                "ticker": sym,
                "name": meta["name"],
                "exchange": meta["exchange"],
                "asset_type": "COMMODITY",
            })
            if len(hits) >= limit:
                break
    return hits


async def _build_commodity_spot_meta(
    meta: Dict[str, Any],
    benchmark_price: Optional[float],
    exchange: str,
    underlying_halal: bool,
    is_ribawi: bool,
    alternatives: str,
) -> Dict[str, Any]:
    """Build commodity metadata including live spot price per troy ounce (XAU/USD, XAG/USD, etc.),
    per-gram (24K), per-kilogram, and Zakat Nisab (85g Gold / 595g Silver)."""
    unit = meta.get("unit")
    metal_label = meta.get("metal_label")
    oanda_sym = meta.get("oanda_spot")
    spot_label = meta.get("spot_label")
    nisab_grams = meta.get("nisab_grams")

    spot_price = _safe_float(benchmark_price)
    spot_source = f"{exchange} Benchmark"

    if oanda_sym and FINNHUB_API_KEY:
        try:
            r = await _get_http_client().get(
                "https://finnhub.io/api/v1/quote",
                params={"symbol": oanda_sym, "token": FINNHUB_API_KEY},
                timeout=4.0,
            )
            if r.status_code == 200:
                sp = _safe_float((r.json() or {}).get("c"))
                if sp and sp > 0:
                    spot_price = sp
                    spot_source = f"Live Spot ({spot_label or oanda_sym})"
        except Exception as exc:
            logger.warning("Finnhub spot metal quote failed for %s: %s", oanda_sym, exc)

    price_per_gram = None
    price_per_kg = None
    nisab_usd = None
    if unit == "troy oz" and spot_price and spot_price > 0:
        price_per_gram = round(spot_price / 31.1034768, 2)
        price_per_kg = round(spot_price * 32.1507466, 2)
        if nisab_grams:
            nisab_usd = round((spot_price / 31.1034768) * float(nisab_grams), 2)

    return {
        "underlying_halal": underlying_halal,
        "ribawi": is_ribawi,
        "alternatives": alternatives,
        "unit": unit,
        "metal_label": metal_label,
        "spot_price": round(spot_price, 2) if spot_price else None,
        "spot_source": spot_source,
        "price_per_gram": price_per_gram,
        "price_per_kg": price_per_kg,
        "nisab_grams": nisab_grams,
        "nisab_usd": nisab_usd,
    }


_LOCAL_DEV_PORTS = (8000, 3000)
_DEFAULT_ORIGINS = (
    []
    if IS_PROD
    else [
        f"http://{host}:{port}"
        for host in ("localhost", "127.0.0.1")
        for port in _LOCAL_DEV_PORTS
    ]
)
_RENDER_URL = os.getenv("RENDER_EXTERNAL_URL", "").strip().rstrip("/")
_ENV_ORIGINS = [
    o.strip().rstrip("/")
    for o in os.getenv("ALLOWED_ORIGINS", "").split(",")
    if o.strip()
]
ALLOWED_ORIGINS: List[str] = list(
    dict.fromkeys([*_ENV_ORIGINS, *([_RENDER_URL] if _RENDER_URL else []), *_DEFAULT_ORIGINS])
)

CSP_HEADER_VALUE = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline' 'unsafe-eval' https://cdn.tailwindcss.com https://unpkg.com; "
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdn.tailwindcss.com; "
    "font-src 'self' https://fonts.gstatic.com data:; "
    "img-src 'self' data: https:; "
    "connect-src 'self' https:; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)

TICKERBOT_BASE_URL = os.getenv("TICKERBOT_BASE_URL", "https://api.tickerbot.io").rstrip("/")
AI_PROVIDER = os.getenv("AI_PROVIDER", "auto").strip().lower()
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite").strip()
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434/api/generate").strip()
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.1").strip()
OPENFEC_API_KEY = os.getenv("OPENFEC_API_KEY", "").strip()
LDA_API_KEY = os.getenv("LDA_API_KEY", "").strip()
ALPACA_API_KEY = os.getenv("ALPACA_API_KEY", "").strip()
ALPACA_API_SECRET = os.getenv("ALPACA_API_SECRET", "").strip()
FINNHUB_API_KEY = os.getenv("FINNHUB_API_KEY", "").strip()
MARKETAUX_API_KEY = os.getenv("MARKETAUX_API_KEY", "").strip()
SEC_USER_AGENT = os.getenv("SEC_USER_AGENT", "AuditMAL/1.0 (compliance-audit@auditmal.org)").strip()
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "auditmal_cache.db")
USER_DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "auditmal_users.db")
DATABASE_URL = _resolve_database_url()
WHITEPAPER_PDF_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "AuditMAL_Whitepaper_v2.0.pdf")


def _use_postgres() -> bool:
    return bool(DATABASE_URL and _psycopg is not None)


class _UserDBConn:
    """Thin dual-backend wrapper translating '?' placeholders to '%s' for Neon PostgreSQL."""

    def __init__(self, raw_conn: Any, is_pg: bool) -> None:
        self._conn = raw_conn
        self.is_pg = is_pg

    def execute(self, sql: str, params: Tuple[Any, ...] = ()) -> Any:
        if self.is_pg:
            pg_sql = sql.replace("?", "%s")
            return self._conn.execute(pg_sql, params)
        return self._conn.execute(sql, params)

    def commit(self) -> None:
        self._conn.commit()


@contextmanager
def user_db_conn():
    if _use_postgres():
        with _psycopg.connect(DATABASE_URL) as raw_conn:
            yield _UserDBConn(raw_conn, is_pg=True)
    else:
        with sqlite3.connect(USER_DB_PATH) as raw_conn:
            raw_conn.execute("PRAGMA foreign_keys = ON")
            yield _UserDBConn(raw_conn, is_pg=False)


def _current_quarter_key() -> str:
    now = datetime.date.today()
    q = (now.month - 1) // 3 + 1
    return f"{now.year}-Q{q}"


# ---------------------------------------------------------------------------
# SQLite Caching (60s Live Quotes, Quarterly Audits, 30-day AI Reviews)
# ---------------------------------------------------------------------------
def init_db() -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA temp_store=MEMORY")
        for tbl, key_col, val_col in (
            ("quote_cache", "ticker", "quote_json"),
            ("audit_cache", "cache_key", "audit_json"),
            ("review_cache", "cache_key", "review_json"),
        ):
            conn.execute(
                f"CREATE TABLE IF NOT EXISTS {tbl} ({key_col} TEXT PRIMARY KEY, {val_col} TEXT NOT NULL, updated_at REAL NOT NULL)"
            )


PERMANENT_ADMIN_EMAIL_HASHES = frozenset(
    {"80166153f9f2704fcb5092f3d9c982cc3019cd3f9f04a41ca4289d813703f3aa"}
)
PERMANENT_ADMIN_EMAILS = frozenset(
    e.strip().lower()
    for e in os.getenv("AUDITMAL_ADMIN_EMAILS", "").split(",")
    if e.strip()
)
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,14}$")


def _canonicalize_email(raw_email: Optional[str]) -> str:
    norm = unicodedata.normalize("NFKC", (raw_email or "")).strip().lower()
    if "@" not in norm:
        return norm
    local, domain = norm.rsplit("@", 1)
    if domain == "googlemail.com":
        domain = "gmail.com"
    if "+" in local:
        local = local.split("+", 1)[0]
    if domain == "gmail.com":
        local = local.replace(".", "")
    return f"{local}@{domain}"


def _is_permanent_admin_email(email: Optional[str]) -> bool:
    raw_norm = unicodedata.normalize("NFKC", (email or "")).strip().lower()
    if not raw_norm:
        return False
    if raw_norm in PERMANENT_ADMIN_EMAILS:
        return True
    canon = _canonicalize_email(raw_norm)
    if any(_canonicalize_email(e) == canon for e in PERMANENT_ADMIN_EMAILS):
        return True
    digest = hashlib.sha256(f"auditmal-admin-v1:{canon}".encode("utf-8")).hexdigest()
    return digest in PERMANENT_ADMIN_EMAIL_HASHES


def _effective_entitlements(email: Optional[str], role: Optional[str], plan_tier: Optional[str]) -> tuple:
    if _is_permanent_admin_email(email):
        return ("admin", "PRO_LIFETIME")
    norm_role = (role or "user").strip().lower() or "user"
    norm_plan = (plan_tier or "FREE").strip().upper() or "FREE"
    return (norm_role, norm_plan)


def _format_user_payload(
    user_id: int,
    email: str,
    is_verified: bool,
    username: Optional[str] = None,
    role: Optional[str] = None,
    plan_tier: Optional[str] = None,
    created_at: Optional[float] = None,
) -> Dict[str, Any]:
    eff_role, eff_plan = _effective_entitlements(email, role, plan_tier)
    is_admin = eff_role == "admin"
    is_pro = is_admin or eff_plan in ("PRO", "PRO_LIFETIME", "LIFETIME")
    payload: Dict[str, Any] = {
        "id": int(user_id),
        "email": email,
        "username": username or None,
        "is_verified": bool(is_verified),
        "role": eff_role,
        "plan_tier": eff_plan,
        "is_admin": is_admin,
        "is_pro": is_pro,
    }
    if created_at is not None:
        payload["created_at"] = created_at
    return payload


def init_user_db() -> None:
    if _use_postgres():
        logger.info("Initializing user/portfolio tables on PostgreSQL (Neon).")
        with user_db_conn() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id BIGSERIAL PRIMARY KEY,
                    email TEXT NOT NULL UNIQUE,
                    canonical_email TEXT,
                    username TEXT,
                    password_hash TEXT NOT NULL,
                    is_verified INTEGER NOT NULL DEFAULT 0,
                    role TEXT NOT NULL DEFAULT 'user',
                    plan_tier TEXT NOT NULL DEFAULT 'FREE',
                    totp_secret TEXT,
                    failed_login_count INTEGER NOT NULL DEFAULT 0,
                    locked_until DOUBLE PRECISION NOT NULL DEFAULT 0,
                    created_at DOUBLE PRECISION NOT NULL
                )
                """
            )
            conn.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS canonical_email TEXT")
            conn.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS username TEXT")
            conn.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'user'")
            conn.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS plan_tier TEXT NOT NULL DEFAULT 'FREE'")
            conn.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS stripe_customer_id TEXT")
            conn.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS stripe_subscription_id TEXT")
            conn.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS subscription_status TEXT")
            conn.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS subscription_interval TEXT")
            conn.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS current_period_end DOUBLE PRECISION")
            conn.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS cancel_at_period_end INTEGER NOT NULL DEFAULT 0")
            for uid, uemail, _uname in conn.execute("SELECT id, email, username FROM users").fetchall():
                if _is_permanent_admin_email(uemail):
                    conn.execute(
                        "UPDATE users SET role = 'admin', plan_tier = 'PRO_LIFETIME' WHERE id = ?",
                        (uid,),
                    )
            conn.commit()
            # Run optional backfill & unique indexes in isolated connections so legacy duplicates never abort the Postgres transaction
            try:
                missing_canon = conn.execute("SELECT id, email FROM users WHERE canonical_email IS NULL").fetchall()
            except Exception:
                missing_canon = []
            for uid, uemail in missing_canon:
                try:
                    with user_db_conn() as c_upd:
                        c_upd.execute("UPDATE users SET canonical_email = ? WHERE id = ?", (_canonicalize_email(uemail), uid))
                except Exception:
                    pass
            for idx_sql in (
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_lower ON users (LOWER(TRIM(email)))",
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_canonical_email ON users (canonical_email) WHERE canonical_email IS NOT NULL",
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_lower ON users (LOWER(username)) WHERE username IS NOT NULL",
            ):
                try:
                    with user_db_conn() as c_idx:
                        c_idx.execute(idx_sql)
                except Exception as exc:
                    logger.warning("Optional index skipped (%s): %s", idx_sql, exc)
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    token_hash TEXT PRIMARY KEY,
                    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    created_at DOUBLE PRECISION NOT NULL,
                    last_seen_at DOUBLE PRECISION NOT NULL,
                    expires_at DOUBLE PRECISION NOT NULL,
                    ip_address TEXT,
                    user_agent TEXT
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at)")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS portfolio_holdings (
                    id BIGSERIAL PRIMARY KEY,
                    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    ticker TEXT NOT NULL,
                    shares DOUBLE PRECISION NOT NULL,
                    avg_cost DOUBLE PRECISION NOT NULL,
                    dividends_received DOUBLE PRECISION NOT NULL DEFAULT 0.0,
                    updated_at DOUBLE PRECISION NOT NULL,
                    UNIQUE(user_id, ticker)
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_portfolio_user_id ON portfolio_holdings(user_id)")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS data_reports (
                    id BIGSERIAL PRIMARY KEY,
                    ticker TEXT NOT NULL,
                    policy_mode TEXT NOT NULL,
                    category TEXT NOT NULL,
                    note TEXT NOT NULL,
                    user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
                    ip_address TEXT,
                    created_at DOUBLE PRECISION NOT NULL
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_reports_ticker ON data_reports(ticker)")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS chat_usage (
                    id BIGSERIAL PRIMARY KEY,
                    quota_key TEXT NOT NULL,
                    day_key TEXT NOT NULL,
                    ticker TEXT NOT NULL,
                    created_at DOUBLE PRECISION NOT NULL
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_chat_usage_key_day ON chat_usage(quota_key, day_key)")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS stripe_checkout_operations (
                    idempotency_key TEXT PRIMARY KEY,
                    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    plan_interval TEXT NOT NULL,
                    price_id TEXT NOT NULL,
                    stripe_session_id TEXT,
                    checkout_url TEXT,
                    status TEXT NOT NULL DEFAULT 'pending',
                    created_at DOUBLE PRECISION NOT NULL,
                    updated_at DOUBLE PRECISION NOT NULL
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_stripe_checkout_ops_user ON stripe_checkout_operations(user_id)")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS stripe_webhook_events (
                    event_id TEXT PRIMARY KEY,
                    event_type TEXT NOT NULL,
                    processed_at DOUBLE PRECISION NOT NULL
                )
                """
            )
        return

    with user_db_conn() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                canonical_email TEXT,
                username TEXT,
                password_hash TEXT NOT NULL,
                is_verified INTEGER NOT NULL DEFAULT 0,
                role TEXT NOT NULL DEFAULT 'user',
                plan_tier TEXT NOT NULL DEFAULT 'FREE',
                totp_secret TEXT,
                failed_login_count INTEGER NOT NULL DEFAULT 0,
                locked_until REAL NOT NULL DEFAULT 0,
                created_at REAL NOT NULL
            )
            """
        )
        existing_user_cols = {r[1] for r in conn.execute("PRAGMA table_info(users)").fetchall()}
        if "canonical_email" not in existing_user_cols:
            conn.execute("ALTER TABLE users ADD COLUMN canonical_email TEXT")
        if "username" not in existing_user_cols:
            conn.execute("ALTER TABLE users ADD COLUMN username TEXT")
        if "role" not in existing_user_cols:
            conn.execute("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user'")
        if "plan_tier" not in existing_user_cols:
            conn.execute("ALTER TABLE users ADD COLUMN plan_tier TEXT NOT NULL DEFAULT 'FREE'")
        if "stripe_customer_id" not in existing_user_cols:
            conn.execute("ALTER TABLE users ADD COLUMN stripe_customer_id TEXT")
        if "stripe_subscription_id" not in existing_user_cols:
            conn.execute("ALTER TABLE users ADD COLUMN stripe_subscription_id TEXT")
        if "subscription_status" not in existing_user_cols:
            conn.execute("ALTER TABLE users ADD COLUMN subscription_status TEXT")
        if "subscription_interval" not in existing_user_cols:
            conn.execute("ALTER TABLE users ADD COLUMN subscription_interval TEXT")
        if "current_period_end" not in existing_user_cols:
            conn.execute("ALTER TABLE users ADD COLUMN current_period_end REAL")
        if "cancel_at_period_end" not in existing_user_cols:
            conn.execute("ALTER TABLE users ADD COLUMN cancel_at_period_end INTEGER NOT NULL DEFAULT 0")
        missing_canon = conn.execute("SELECT id, email FROM users WHERE canonical_email IS NULL").fetchall()
        for uid, uemail in missing_canon:
            try:
                conn.execute("UPDATE users SET canonical_email = ? WHERE id = ?", (_canonicalize_email(uemail), uid))
            except Exception:
                pass
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_lower ON users (LOWER(TRIM(email)))"
        )
        try:
            conn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_canonical_email ON users (canonical_email) WHERE canonical_email IS NOT NULL"
            )
        except Exception as exc:
            logger.warning("Could not create canonical_email unique index (legacy duplicates?): %s", exc)
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_lower ON users (LOWER(username)) WHERE username IS NOT NULL"
        )
        if IS_PROD:
            logger.warning(
                "DATABASE_URL is not configured in production — user accounts are stored in ephemeral SQLite "
                "and will be wiped on every Render redeploy. Set DATABASE_URL to your Neon PostgreSQL URI in Render."
            )
        for uid, uemail, _uname in conn.execute("SELECT id, email, username FROM users").fetchall():
            if _is_permanent_admin_email(uemail):
                conn.execute(
                    "UPDATE users SET role = 'admin', plan_tier = 'PRO_LIFETIME' WHERE id = ?",
                    (uid,),
                )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                created_at REAL NOT NULL,
                last_seen_at REAL NOT NULL,
                expires_at REAL NOT NULL,
                ip_address TEXT,
                user_agent TEXT
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at)")

        table_exists = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='portfolio_holdings'"
        ).fetchone()
        if table_exists:
            cols = {
                row[1]
                for row in conn.execute("PRAGMA table_info(portfolio_holdings)").fetchall()
            }
            if "user_id" not in cols:
                legacy_name = "portfolio_holdings_legacy"
                legacy_exists = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                    (legacy_name,),
                ).fetchone()
                if legacy_exists:
                    legacy_name = f"portfolio_holdings_legacy_{int(time.time())}"
                conn.execute(f"ALTER TABLE portfolio_holdings RENAME TO {legacy_name}")
                logger.info("Migrated legacy portfolio_holdings table to %s", legacy_name)

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS portfolio_holdings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                ticker TEXT NOT NULL,
                shares REAL NOT NULL,
                avg_cost REAL NOT NULL,
                dividends_received REAL NOT NULL DEFAULT 0.0,
                updated_at REAL NOT NULL,
                UNIQUE(user_id, ticker)
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_portfolio_user_id ON portfolio_holdings(user_id)"
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS data_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ticker TEXT NOT NULL,
                policy_mode TEXT NOT NULL,
                category TEXT NOT NULL,
                note TEXT NOT NULL,
                user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                ip_address TEXT,
                created_at REAL NOT NULL
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_reports_ticker ON data_reports(ticker)")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS chat_usage (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                quota_key TEXT NOT NULL,
                day_key TEXT NOT NULL,
                ticker TEXT NOT NULL,
                created_at REAL NOT NULL
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_chat_usage_key_day ON chat_usage(quota_key, day_key)")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS stripe_checkout_operations (
                idempotency_key TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                plan_interval TEXT NOT NULL,
                price_id TEXT NOT NULL,
                stripe_session_id TEXT,
                checkout_url TEXT,
                status TEXT NOT NULL DEFAULT 'pending',
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_stripe_checkout_ops_user ON stripe_checkout_operations(user_id)")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS stripe_webhook_events (
                event_id TEXT PRIMARY KEY,
                event_type TEXT NOT NULL,
                processed_at REAL NOT NULL
            )
            """
        )


CACHE_VERSION = "v11"
_L1_CACHE: Dict[Tuple[str, str], Tuple[float, Dict[str, Any]]] = {}
_L1_CACHE_MAX = 600


def _l1_put(ns: str, key: str, ts: float, val: Dict[str, Any]) -> None:
    if len(_L1_CACHE) >= _L1_CACHE_MAX:
        oldest = min(_L1_CACHE, key=lambda k: _L1_CACHE[k][0])
        _L1_CACHE.pop(oldest, None)
    _L1_CACHE[(ns, key)] = (ts, val)


def _cache_get(table: str, key_col: str, val_col: str, key: str, ttl_sec: int) -> Optional[Dict[str, Any]]:
    now = time.time()
    hit = _L1_CACHE.get((table, key))
    if hit and (now - hit[0] < ttl_sec):
        return dict(hit[1])
    try:
        with sqlite3.connect(DB_PATH) as conn:
            row = conn.execute(f"SELECT {val_col}, updated_at FROM {table} WHERE {key_col} = ?", (key,)).fetchone()
            if row and (now - row[1] < ttl_sec):
                data = json.loads(row[0])
                _l1_put(table, key, row[1], data)
                return dict(data)
    except Exception as exc:
        logger.warning("SQLite %s read failed: %s", table, exc)
    return None


def _cache_set(table: str, key_col: str, val_col: str, key: str, payload: Dict[str, Any]) -> None:
    now = time.time()
    _l1_put(table, key, now, dict(payload))
    try:
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute(f"INSERT OR REPLACE INTO {table} ({key_col}, {val_col}, updated_at) VALUES (?, ?, ?)", (key, json.dumps(payload), now))
    except Exception as exc:
        logger.warning("SQLite %s write failed: %s", table, exc)


def get_cached_quote(ticker: str, ttl_sec: int = 60) -> Optional[Dict[str, Any]]:
    return _cache_get("quote_cache", "ticker", "quote_json", ticker.upper(), ttl_sec)


def save_cached_quote(ticker: str, payload: Dict[str, Any]) -> None:
    _cache_set("quote_cache", "ticker", "quote_json", ticker.upper(), payload)


def get_cached_audit(ticker: str, ttl_sec: int = 7776000) -> Optional[Dict[str, Any]]:
    return _cache_get("audit_cache", "cache_key", "audit_json", f"{ticker.upper()}_{_current_quarter_key()}_{CACHE_VERSION}", ttl_sec)


def save_cached_audit(ticker: str, payload: Dict[str, Any]) -> None:
    _cache_set("audit_cache", "cache_key", "audit_json", f"{ticker.upper()}_{_current_quarter_key()}_{CACHE_VERSION}", payload)


def get_cached_review(cache_key: str, max_age_sec: int = 2592000) -> Optional[Dict[str, Any]]:
    data = _cache_get("review_cache", "cache_key", "review_json", cache_key, max_age_sec)
    if not data or data.get("provider") in ("DETERMINISTIC_TEMPLATE_FALLBACK", "AUDITMAL ENGINE"):
        return None
    data["cached"] = True
    return data


def save_cached_review(cache_key: str, review: Dict[str, Any]) -> None:
    _cache_set("review_cache", "cache_key", "review_json", cache_key, review)


# ---------------------------------------------------------------------------
# Whitepaper v1.0 Tier 3 Registries (SIPRI, PACs, Lobbying, Geopolitical)
# ---------------------------------------------------------------------------
SIPRI_TOP_100_KEYWORDS = [
    "lockheed martin", "rtx", "raytheon", "northrop grumman", "general dynamics",
    "boeing", "bae systems", "thales", "rheinmetall", "caci international",
    "hanwha", "elbit systems", "l3harris", "huntington ingalls", "leidos",
    "safran", "leonardo", "kratos defense", "aerovironment", "textron",
    "kongsberg", "saab", "rafael advanced", "israel aerospace industries",
]

EXCLUDED_PAC_FEC_IDS: Dict[str, str] = {
    "C00797670": "American Israel Public Affairs Committee PAC (AIPAC PAC)",
    "C00799031": "United Democracy Project (UDP - AIPAC Super PAC)",
    "C00710848": "DMFI PAC (Democratic Majority for Israel PAC)",
    "C00247403": "NORPAC",
    "C00699470": "Pro-Israel America PAC",
    "C00740936": "Pro-Israel America Action Fund",
    "C00345132": "Republican Jewish Coalition PAC",
    "C00687657": "American Pro-Israel PAC",
    "C00138701": "Americans for Good Government",
    "C00113019": "Americans United in Support of Democracy",
    "C00169136": "Garden State PAC",
    "C00473249": "Grand Canyon State Caucus",
    "C00131557": "Heartland PAC",
    "C00199950": "MOPAC",
    "C00189696": "Multi-Issue PAC",
    "C00147983": "National Action Committee",
    "C00150995": "National PAC (NATPAC)",
    "C00932897": "New Yorkers Fighting Back",
    "C00378216": "SunPAC",
    "C00102368": "The Desert Caucus",
    "C00135541": "To Protect Our Heritage PAC",
    "C00127811": "US Israel PAC",
    "C00138560": "Washington PAC (WAPAC)",
    "C00203182": "Women's Pro-Israel National PAC",
    "C00305607": "Young Jewish Leadership PAC",
    "C00891259": "Zioness PAC",
    "C00548628": "Zionist Organization of America",
    "C00236596": "Tracked Pro-Israel PAC (C00236596)",
}

EXCLUDED_LOBBYING_ENTITIES = [
    "american israel public affairs committee", "aipac",
    "american israel education foundation", "united democracy project",
    "democratic majority for israel", "joint action committee for public affairs",
    "jstreetpac", "edw action fund", "elect chicago women",
    "pro-choice majority action", "united for progress",
    "zionist organization of america", "act for america",
    "middle east forum", "islamist watch",
    "intelligent advocacy network", "network contagion research institute",
]

DUAL_USE_PSC_CODES = [
    ["DA01"], ["DA10"], ["DB01"], ["DB10"], ["DC01"], ["DC10"], ["DD01"],
    ["DE01"], ["DE02"], ["DF01"], ["DF10"], ["DG01"], ["DG10"], ["DH01"],
    ["DH10"], ["DJ01"], ["DJ10"], ["DK01"], ["DK10"], ["7A20"], ["7E20"],
    ["D301"], ["D302"], ["D304"], ["D305"], ["D306"], ["D307"], ["D308"],
    ["D310"], ["D314"], ["58"], ["63"],
]

KINETIC_PSC_GROUPS = [["10"], ["11"], ["12"], ["13"], ["14"]]

GEOPOLITICAL_EXCLUSIONS: Dict[str, Dict[str, str]] = {
    "LMT": {"category": "KINETIC_WEAPONS_OCCUPATION", "source": "SIPRI / AFSC Investigate", "summary": "Prime defense & weapons manufacturer supplying munitions used in conflict zones.", "override": "true"},
    "RTX": {"category": "KINETIC_WEAPONS_OCCUPATION", "source": "SIPRI / AFSC Investigate", "summary": "Prime defense contractor producing missiles and munitions.", "override": "true"},
    "NOC": {"category": "KINETIC_WEAPONS_OCCUPATION", "source": "SIPRI / AFSC Investigate", "summary": "Defense & aerospace weapons systems contractor.", "override": "true"},
    "GD": {"category": "KINETIC_WEAPONS_OCCUPATION", "source": "SIPRI / AFSC Investigate", "summary": "Combat systems, munitions, and defense contractor.", "override": "true"},
    "BA": {"category": "KINETIC_WEAPONS_OCCUPATION", "source": "SIPRI / AFSC Investigate", "summary": "Military aircraft and guided munitions supplier.", "override": "true"},
    "LHX": {"category": "KINETIC_WEAPONS_OCCUPATION", "source": "AFSC Investigate", "summary": "Defense electronics and tactical weapons supplier.", "override": "true"},
    "HII": {"category": "KINETIC_WEAPONS_OCCUPATION", "source": "SIPRI Top 100", "summary": "Military shipbuilding and defense systems contractor.", "override": "true"},
    "PLTR": {"category": "CONFLICT_SURVEILLANCE", "source": "AFSC Investigate", "summary": "Military AI targeting and defense intelligence contracting.", "override": "true"},
    "ESLT": {"category": "KINETIC_WEAPONS_OCCUPATION", "source": "AFSC Investigate / Who Profits", "summary": "Elbit Systems military drones, surveillance, and weapons systems.", "override": "true"},
    "CAT": {"category": "OCCUPATION_SETTLEMENTS", "source": "AFSC Investigate / Who Profits", "summary": "Heavy equipment used in occupied territory demolitions and settlement infrastructure.", "override": "true"},
    "MSI": {"category": "OCCUPATION_SETTLEMENTS", "source": "UN OHCHR Database", "summary": "Parent of Motorola Solutions Israel Ltd. (surveillance/communications in occupied territories).", "override": "true"},
    "BKNG": {"category": "OCCUPATION_SETTLEMENTS", "source": "UN OHCHR Database", "summary": "Parent of Booking.com B.V. (listings in occupied settlements).", "override": "true"},
    "ABNB": {"category": "OCCUPATION_SETTLEMENTS", "source": "UN OHCHR Database", "summary": "Listings in occupied settlement territories.", "override": "true"},
    "EXPE": {"category": "OCCUPATION_SETTLEMENTS", "source": "UN OHCHR Database", "summary": "Travel listings in occupied settlement territories.", "override": "true"},
    "TRIP": {"category": "OCCUPATION_SETTLEMENTS", "source": "UN OHCHR Database", "summary": "Travel listings in occupied settlement territories.", "override": "true"},
    "HPE": {"category": "CONFLICT_SURVEILLANCE", "source": "AFSC Investigate / Who Profits", "summary": "Biometric and military IT infrastructure contracts.", "override": "true"},
    "HPQ": {"category": "CONFLICT_SURVEILLANCE", "source": "AFSC Investigate / Who Profits", "summary": "Hardware/IT systems linked to occupation checkpoint infrastructure.", "override": "true"},
    "CVX": {"category": "OCCUPATION_SETTLEMENTS", "source": "Who Profits", "summary": "Energy extraction operations in contested offshore zones.", "override": "true"},
    "GOOGL": {"category": "CONFLICT_SURVEILLANCE", "source": "Conflict-Zone Surveillance Override (Project Nimbus / DoD JWCC)", "summary": "Dedicated military/occupation cloud & AI surveillance contracting flagged under Tier 3.1b override.", "override": "true"},
    "GOOG": {"category": "CONFLICT_SURVEILLANCE", "source": "Conflict-Zone Surveillance Override (Project Nimbus / DoD JWCC)", "summary": "Dedicated military/occupation cloud & AI surveillance contracting flagged under Tier 3.1b override.", "override": "true"},
    "AMZN": {"category": "CONFLICT_SURVEILLANCE", "source": "Conflict-Zone Surveillance Override (Project Nimbus / DoD JWCC)", "summary": "Dedicated military/occupation cloud & AI surveillance contracting flagged under Tier 3.1b override.", "override": "true"},
    "MSFT": {"category": "CONFLICT_SURVEILLANCE", "source": "Conflict-Zone Surveillance Override (DoD JWCC / Military Cloud AI)", "summary": "Military cloud, DoD JWCC, and conflict-zone AI/surveillance contracting flagged under Tier 3.1b override.", "override": "true", "mode": "ALL"},
    "NVDA": {"category": "SOVEREIGN_RD_CONCENTRATION", "source": "Whitepaper Rule 3.1c (Strict Mode Gate)", "summary": "~12.2% R&D workforce concentration and defense-adjacent AI data-center infrastructure in contested zones (Hard-Fail in Strict Mode; passes with notice in Standard Mode).", "override": "true", "mode": "STRICT"},
    "AAPL": {"category": "SOVEREIGN_CAPEX_CONCENTRATION", "source": "Whitepaper Rule 3.1c (Strict Mode Gate)", "summary": ">$100M sovereign R&D/capex footprint in contested zones (Hard-Fail in Strict Mode; passes with notice in Standard Mode).", "override": "true", "mode": "STRICT"},
    "ORCL": {"category": "CONFLICT_SURVEILLANCE", "source": "DoD JWCC / Military Cloud Override", "summary": "Dedicated DoD JWCC military cloud and defense surveillance database infrastructure.", "override": "true", "mode": "ALL"},
    "INTC": {"category": "OCCUPATION_SETTLEMENTS", "source": "AFSC Investigate / Who Profits", "summary": "Major semiconductor fabrication and military-linked R&D operations in contested zones.", "override": "true"},
    "DELL": {"category": "CONFLICT_SURVEILLANCE", "source": "AFSC Investigate / Who Profits", "summary": "Military server and defense data-center supply contracts.", "override": "true"},
    "IBM": {"category": "CONFLICT_SURVEILLANCE", "source": "AFSC Investigate / Who Profits", "summary": "Biometric border/population registry and defense IT contracting.", "override": "true"},
    "ELALF": {"category": "SOVEREIGN_EXCHANGE_DOMICILE", "source": "Tier 3 Geopolitical / Exchange Screen (TASE / Flag Carrier)", "summary": "El Al Israel Airlines is listed on the Tel Aviv Stock Exchange and operates state-linked aviation/reserve airlift infrastructure flagged under AuditMAL Tier 3 geopolitical exclusion policy.", "override": "true", "mode": "ALL"},
    "ELAL.TA": {"category": "SOVEREIGN_EXCHANGE_DOMICILE", "source": "Tier 3 Geopolitical / Exchange Screen (TASE / Flag Carrier)", "summary": "El Al Israel Airlines is listed on the Tel Aviv Stock Exchange and operates state-linked aviation/reserve airlift infrastructure flagged under AuditMAL Tier 3 geopolitical exclusion policy.", "override": "true", "mode": "ALL"},
}

_TASE_EXCHANGE_TOKENS = ("TEL AVIV", "TASE", "TLV")
_ISRAEL_NAME_RE = re.compile(r"\bisrael\b", re.I)


def _resolve_geopolitical_flag(
    sym: str,
    company_name: str = "",
    exchange: str = "",
    country: str = "",
) -> Optional[Dict[str, str]]:
    clean_sym = (sym or "").strip().upper()
    geo_flag = GEOPOLITICAL_EXCLUSIONS.get(clean_sym)
    if geo_flag:
        return geo_flag
    name_lower = (company_name or "").lower()
    for sub_kw, parent_sym in SUBSIDIARY_PARENT_HINTS.items():
        if sub_kw in name_lower and parent_sym in GEOPOLITICAL_EXCLUSIONS:
            return GEOPOLITICAL_EXCLUSIONS[parent_sym]
    ex_upper = (exchange or "").strip().upper()
    ctry_lower = (country or "").strip().lower()
    if (
        clean_sym.endswith(".TA")
        or any(tok in ex_upper for tok in _TASE_EXCHANGE_TOKENS)
        or ctry_lower == "israel"
        or bool(_ISRAEL_NAME_RE.search(company_name or ""))
    ):
        return {
            "category": "SOVEREIGN_EXCHANGE_DOMICILE",
            "source": "Tier 3 Geopolitical / Exchange Screen (TASE / Domicile)",
            "summary": "Issuer is domiciled in Israel or listed on the Tel Aviv Stock Exchange (TASE) and flagged under AuditMAL Tier 3 geopolitical exclusion policy.",
            "override": "true",
            "mode": "ALL",
        }
    return None

# Unified Commercial vs. Military-Specific Silicon Rule (Whitepaper v2.0):
# General-purpose commercial chips diverted via gray markets or used in general commercial/lab compute
# are disclosed transparently as advisories rather than hard-gated as kinetic weapons makers.
COMMERCIAL_SILICON_ADVISORIES: Dict[str, str] = {
    "AMD": "General-purpose commercial CPUs/GPUs deployed in U.S. DOE/NNSA supercomputing and subject to gray-market diversion reports (under <1.00% DoD cap; disclosed transparently).",
}

# Contested Dual-Use Commercial Silicon (Weapons-Chip Diversion Debate):
# Commercial analog/microcontroller makers cited in U.S. Senate PSI gray-market weapons-chip
# diversion inquiries are neither dedicated kinetic weapons makers (0/30) nor an uncontested 30/30
# pass — their Tier 3 Ethics score is set to null (N/A / manual review).
ETHICS_BORDERLINE_ADVISORIES: Dict[str, str] = {
    "TXN": "Commercial analog chips cited in U.S. Senate PSI gray-market weapons-chip diversion inquiries (no dedicated kinetic weapons contracts; Ethics score N/A pending manual review).",
    "ADI": "Commercial analog and signal-processing chips cited in U.S. Senate PSI gray-market weapons-chip diversion inquiries (Ethics score N/A pending manual review).",
    "MCHP": "Commercial microcontrollers cited in U.S. Senate PSI gray-market weapons-chip diversion inquiries (Ethics score N/A pending manual review).",
}

SUBSIDIARY_PARENT_HINTS = {
    "motorola solutions": "MSI",
    "booking.com": "BKNG",
    "elbit": "ESLT",
    "pratt & whitney": "RTX",
    "collins aerospace": "RTX",
    "sikorsky": "LMT",
    "gulfstream": "GD",
    "mellanox": "NVDA",
    "amazon web services": "AMZN",
    "google support services": "GOOGL",
    "microsoft": "MSFT",
}

MEDIA_CONTENT_EXCLUSIONS: Dict[str, Dict[str, str]] = {
    "TTWO": {
        "type": "HARD_FAIL",
        "reason": "Tier 1 Rule 1.2: Explicit adult media & sexual themes in flagship franchises (Take-Two / Rockstar Grand Theft Auto series, 0% tolerance).",
    },
    "PLTK": {
        "type": "BORDERLINE",
        "reason": "Tier 1 Borderline Audit: Social casino & simulated gambling portrayals (Playtika) — manual review required.",
    },
}

_ADULT_MEDIA_RE = re.compile(
    r"\b(adult entertainment|pornography|adult club|strip club|explicit sexual|erotic|prostitution|brothel|escort service|onlyfans)\b",
    re.I,
)
_GAMBLING_PORTRAYAL_RE = re.compile(
    r"\b(loot box|loot boxes|gacha|simulated gambling|social casino|virtual casino|poker game|slot machine game|casino minigame|in-game betting|gambling simulation)\b",
    re.I,
)


def _evaluate_media_content_flag(
    sym: str,
    company_name: Optional[str],
    sector: Optional[str],
    industry: Optional[str],
    description: Optional[str],
) -> Optional[Dict[str, str]]:
    if sym in MEDIA_CONTENT_EXCLUSIONS:
        return MEDIA_CONTENT_EXCLUSIONS[sym]
    haystack = f"{company_name or ''} | {sector or ''} | {industry or ''} | {description or ''}"
    if _ADULT_MEDIA_RE.search(haystack):
        return {
            "type": "HARD_FAIL",
            "reason": "Tier 1 Rule 1.2: Explicit adult media / sexual content in business description (0% tolerance).",
        }
    if _GAMBLING_PORTRAYAL_RE.search(haystack):
        return {
            "type": "BORDERLINE",
            "reason": "Tier 1 Borderline Audit: Portrayals of gambling, simulated casinos, or loot-box wagering — manual review required.",
        }
    return None


# ---------------------------------------------------------------------------
# Whitepaper v1.0 Prohibited Services & Multi-Segment Exposure Registry
# ---------------------------------------------------------------------------
PROHIBITED_SERVICES_REGISTRY: Dict[str, List[Dict[str, str]]] = {
    "COST": [
        {"category": "Alcohol & Intoxicants (Khamr)", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "Major retail seller & private-label producer of spirits, wine, and beer (Kirkland Signature Liquor)."},
        {"category": "Tobacco & Nicotine Distribution", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "Wholesale & business-center distribution of cigarettes and tobacco products."},
        {"category": "Non-Halal / Pork Retail", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "High-volume warehouse retail and food-court sales of pork and non-halal meat products."},
    ],
    "WMT": [
        {"category": "Alcohol & Intoxicants (Khamr)", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "Large-scale grocery & supercenter sales of beer, wine, and spirits."},
        {"category": "Tobacco & Nicotine Retail", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "Retail distribution of cigarettes and tobacco products across stores and Sam's Club."},
        {"category": "Non-Halal / Pork Retail", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "Substantial pork and non-halal meat retail operations."},
        {"category": "Conventional Credit / Riba Services", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "Interest-bearing consumer credit and financial services partnerships."},
    ],
    "TGT": [
        {"category": "Alcohol & Intoxicants (Khamr)", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "Nationwide grocery & liquor retail including private-label wine and spirits."},
        {"category": "Non-Halal / Pork Retail", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "Grocery retail of pork and non-halal meat products."},
        {"category": "Co-Branded Interest Credit (Riba)", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "Interest-bearing Target Circle / RedCard revolving credit profit-sharing."},
    ],
    "KR": [
        {"category": "Alcohol & Intoxicants (Khamr)", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "Supermarket wine, beer, and spirits retail."},
        {"category": "Tobacco & Nicotine Retail", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "Retail sales of cigarettes and tobacco products."},
        {"category": "Non-Halal / Pork Retail", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "Substantial pork and non-halal meat sales."},
    ],
    "BJ": [
        {"category": "Alcohol & Intoxicants (Khamr)", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "Warehouse club retail of beer, wine, and liquor."},
        {"category": "Tobacco & Non-Halal Meat Retail", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "Wholesale distribution of tobacco and pork products."},
    ],
    "ACI": [
        {"category": "Alcohol, Tobacco & Pork Retail", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "Albertsons/Safeway grocery sales of liquor, tobacco, and pork products."},
    ],
    "CASY": [
        {"category": "Tobacco & Alcohol Convenience Retail", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "Core convenience-store revenue derived from tobacco, nicotine, beer, and lottery sales."},
    ],
    "MUSA": [
        {"category": "Tobacco & Nicotine Retail", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "Major share of merchandise profit derived from cigarettes and nicotine products."},
    ],
    "DG": [
        {"category": "Tobacco & Alcohol Retail", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "Widespread retail sales of tobacco products, beer, and wine."},
    ],
    "SYY": [
        {"category": "Non-Halal / Pork & Alcohol Foodservice", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "Broadline distribution of pork and alcoholic beverages to hospitality clients."},
    ],
    "MAR": [
        {"category": "Alcohol & Casino Hospitality", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "Hotel bar/alcohol revenues and casino-resort management fees."},
    ],
    "HLT": [
        {"category": "Alcohol & Casino Hospitality", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "Hotel bar/liquor service and resort casino partnerships."},
    ],
    "RCL": [
        {"category": "Casinos & Alcohol (Maysir / Khamr)", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "Onboard cruise casinos and high-margin alcoholic beverage packages."},
    ],
    "CCL": [
        {"category": "Casinos & Alcohol (Maysir / Khamr)", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "Onboard cruise casinos and alcoholic beverage revenue."},
    ],
    "NCLH": [
        {"category": "Casinos & Alcohol (Maysir / Khamr)", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "Onboard cruise casinos and alcoholic beverage revenue."},
    ],
    "MCD": [
        {"category": "Non-Halal / Pork Menu Operations", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "Global core menu items containing pork (bacon, sausage, McRib) and non-halal meats."},
    ],
    "YUM": [
        {"category": "Non-Halal / Pork Menu Operations", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "Global restaurant operations serving pork toppings and non-halal meat."},
    ],
    "DRI": [
        {"category": "Alcohol & Non-Halal Dining", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "Full-service restaurant bar/alcohol sales and pork menu items."},
    ],
    "NFLX": [
        {"category": "Explicit / Adult Media Content", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "Original production and global streaming of explicit adult and mature-rated content."},
    ],
    "DIS": [
        {"category": "Adult Media, Alcohol & Sports Betting", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "ESPN BET sportsbook licensing, theme-park/cruise alcohol sales, and mature media distribution."},
    ],
    "PYPL": [
        {"category": "Interest-Bearing Credit (Riba)", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "Interest-bearing PayPal Credit, working-capital loans, and interest on customer balances."},
    ],
    "AXP": [
        {"category": "Conventional Riba Lending & Credit Cards", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "Core revenue from revolving interest-bearing credit cards and consumer/commercial lending."},
    ],
    "COF": [
        {"category": "Conventional Riba Banking & Credit", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "Interest-bearing credit cards, auto loans, and commercial banking."},
    ],
    "HOOD": [
        {"category": "Margin Lending, Options & Interest (Riba)", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "Core revenue from margin lending interest, securities lending, and interest-bearing cash sweeps."},
    ],
    "BRK-B": [
        {"category": "Conventional Insurance & Banking Holdings", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "Core insurance underwriting (GEICO, Gen Re) and major conventional bank holdings."},
    ],
    "BRK-A": [
        {"category": "Conventional Insurance & Banking Holdings", "severity": "HARD_FAIL", "tier": "Tier 1", "rule": "Rule 1.2", "detail": "Core insurance underwriting (GEICO, Gen Re) and major conventional bank holdings."},
    ],
}

_PROHIBITED_ACTIVITY_SCANNERS = [
    ("Conventional Banking & Riba Lending", "HARD_FAIL", "Tier 1", "Rule 1.2", re.compile(r"\b(commercial bank|regional bank|banks - diversified|banks - regional|credit union|mortgage finance|consumer finance|consumer lending|investment banking|brokerage|capital markets|asset management|credit services|margin lending|payday loan)\b", re.I), "Core operations in conventional interest-bearing banking, lending, or brokerage (0% tolerance)."),
    ("Conventional Insurance (Gharar)", "HARD_FAIL", "Tier 1", "Rule 1.2", re.compile(r"\b(insurance|reinsurance|property & casualty|life & health insurance|underwriters|annuities)\b", re.I), "Conventional commercial insurance or reinsurance underwriting (0% tolerance)."),
    ("Alcohol & Intoxicants (Khamr)", "HARD_FAIL", "Tier 1", "Rule 1.2", re.compile(r"\b(brewery|breweries|brewers|distillery|distilleries|distillers|winery|wineries|vintners|alcoholic beverage|liquor|spirits|beer|wine)\b", re.I), "Production, distribution, or material retail of alcoholic beverages (0% tolerance)."),
    ("Tobacco, Vaping & Cannabis", "HARD_FAIL", "Tier 1", "Rule 1.2", re.compile(r"\b(tobacco|cigarette|cigarettes|cigar|vaping|e-cigarette|nicotine|recreational cannabis|marijuana)\b", re.I), "Production or retail distribution of tobacco, vaping, or recreational cannabis (0% tolerance)."),
    ("Gambling & Betting (Maysir)", "HARD_FAIL", "Tier 1", "Rule 1.2", re.compile(r"\b(casino|casinos|gambling|sportsbook|lottery|lotteries|igaming|wagering|pari-mutuel|betting)\b", re.I), "Real-money gambling, casino, sportsbook, or lottery operations (0% tolerance)."),
    ("Swine & Pork Operations", "HARD_FAIL", "Tier 1", "Rule 1.2", re.compile(r"\b(pork|swine|hog farming|bacon|ham processing)\b", re.I), "Processing, farming, or material retail of pork / swine products (0% tolerance)."),
    ("Adult / Explicit Media", "HARD_FAIL", "Tier 1", "Rule 1.2", _ADULT_MEDIA_RE, "Explicit adult media or prohibited entertainment content (0% tolerance)."),
    ("Kinetic Weapons & Defense Systems", "HARD_FAIL", "Tier 3", "Rule 3.1a", re.compile(r"\b(aerospace & defense|defense contractor|munitions|ordnance|guided missile|missiles|armored vehicle|small arms|ammunition|fighter jet|military drone|weapons system)\b", re.I), "Kinetic weapons, munitions, or military combat systems (0% tolerance)."),
]


_RETAIL_HOSPITALITY_SAFEGUARD_RE = re.compile(
    r"\b(grocery|groceries|supermarket|hypermarket|warehouse club|convenience store|department store|general merchandise|restaurant|dining|fast food|hotel|lodging|resort)\b",
    re.I,
)


def _detect_prohibited_services(
    sym: str,
    company_name: Optional[str],
    sector: Optional[str],
    industry: Optional[str],
    sic_code: Any,
    sic_description: Optional[str],
    description: Optional[str],
    asset_type: str,
    media_flag: Optional[Dict[str, str]],
    tier3_data: Dict[str, Any],
    total_revenue: Optional[float],
    interest_income: float,
    total_debt: Optional[float],
    cash_and_mkt: Optional[float],
    mkt_cap_36m: Optional[float],
    total_assets: Optional[float] = None,
) -> List[Dict[str, str]]:
    items: List[Dict[str, str]] = []
    seen_cats = set()

    def add_item(cat: str, sev: str, tier: str, rule: str, detail: str) -> None:
        key = (cat.lower(), tier)
        if key not in seen_cats:
            seen_cats.add(key)
            items.append({"category": cat, "severity": sev, "tier": tier, "rule": rule, "detail": detail})

    # 1. Explicit multi-segment registry (e.g. COST, WMT, TGT, MAR, etc.)
    for entry in PROHIBITED_SERVICES_REGISTRY.get(sym, []):
        add_item(entry["category"], entry["severity"], entry["tier"], entry["rule"], entry["detail"])

    # 2. Asset structure (Preferred Shares)
    if asset_type == "PFD":
        add_item("Preferred Share Structure", "HARD_FAIL", "Tier 1", "Rule 1.1", "Preferred shares carry prohibited dividend/liquidation seniority under AAOIFI Standard No. 21.")

    # 3. Media content flags
    if media_flag:
        if media_flag.get("type") == "HARD_FAIL":
            add_item("Adult / Explicit Media", "HARD_FAIL", "Tier 1", "Rule 1.2", media_flag.get("reason", "Explicit adult media exclusion."))
        elif media_flag.get("type") == "BORDERLINE":
            add_item("Simulated Gambling / Loot Boxes", "BORDERLINE", "Tier 1", "Borderline Audit", media_flag.get("reason", "Simulated gambling portrayals require manual review."))

    # 4. Automated SIC / sector / industry / description scan
    haystack = f"{company_name or ''} | {sector or ''} | {industry or ''} | {sic_description or ''} | {(description or '')[:1200]}"
    for cat, sev, tier, rule, regex, detail in _PROHIBITED_ACTIVITY_SCANNERS:
        if regex.search(haystack):
            add_item(cat, sev, tier, rule, detail)

    # 4b. Unverified Retailer / Hospitality Haram-Segment Safeguard (Rule 1.3b)
    has_t1_hard_fail = any(i["tier"] == "Tier 1" and i["severity"] == "HARD_FAIL" for i in items)
    if not has_t1_hard_fail and sym not in PROHIBITED_SERVICES_REGISTRY and _RETAIL_HOSPITALITY_SAFEGUARD_RE.search(haystack):
        add_item(
            "Unverified Retail / Hospitality Haram-Segment Exposure",
            "BORDERLINE",
            "Tier 1",
            "Rule 1.3b",
            "SEC XBRL does not separate alcohol, pork, or tobacco sales for retail/hospitality firms; manual segment verification is required before certifying <5.00% impure revenue.",
        )

    # 5. Tier 1 quantitative impure / interest income
    if total_revenue and total_revenue > 0 and interest_income > 0:
        impure_pct = (interest_income / total_revenue) * 100.0
        if impure_pct >= 5.0:
            add_item("Excessive Interest / Impure Revenue", "HARD_FAIL", "Tier 1", "Rule 1.3", f"Non-permissible / interest income is {impure_pct:.2f}% of revenue (exceeds 5.00% AAOIFI cap).")
        elif impure_pct > 0.0:
            add_item("Incidental Interest Income (Tathir)", "TATHIR_REQUIRED", "Tier 1", "Rule 1.3 / Tathir", f"Earns {impure_pct:.2f}% of revenue from interest; permissible under 5% cap with dividend purification.")

    # 6. Tier 2 balance-sheet Riba caps (Dual-Denominator: 36M Avg Market Cap <30% + Total Assets <33% Strict)
    if mkt_cap_36m and mkt_cap_36m > 0:
        if total_debt is not None and (total_debt / mkt_cap_36m) * 100.0 >= 30.0:
            add_item("Excessive Interest-Bearing Debt (Riba)", "HARD_FAIL", "Tier 2", "Clause 3/4/2", f"Debt is {(total_debt / mkt_cap_36m) * 100.0:.2f}% of 36M avg market cap (exceeds 30.00% cap).")
        if cash_and_mkt is not None and (cash_and_mkt / mkt_cap_36m) * 100.0 >= 30.0:
            add_item("Excessive Interest-Bearing Cash/Securities", "HARD_FAIL", "Tier 2", "Clause 3/4/3", f"Cash & short-term securities are {(cash_and_mkt / mkt_cap_36m) * 100.0:.2f}% of 36M avg market cap (exceeds 30.00% cap).")
    if total_assets and total_assets > 0 and total_debt is not None:
        debt_to_assets_pct = (total_debt / total_assets) * 100.0
        if debt_to_assets_pct >= 33.0:
            add_item(
                "High Balance-Sheet Debt / Total Assets (Strict Gate)",
                "STRICT_FAIL",
                "Tier 2",
                "Clause 3/4/2b (Dual-Denominator)",
                f"Interest-bearing debt is {debt_to_assets_pct:.2f}% of Total Assets (>=33.00% cap; closes market-cap inflation loophole in Strict Mode).",
            )

    # 7. Tier 3 Defense, PAC/LDA, and Geopolitical flags
    if tier3_data.get("sipri_match") or (tier3_data.get("kinetic_dod_usd") or 0.0) > 0:
        add_item("SIPRI / Kinetic Weapons Contracting", "HARD_FAIL", "Tier 3", "Rule 3.1a", "Identified on SIPRI Top 100 or holding FPDS kinetic weapons contracts (0% tolerance).")
    dod_ratio = tier3_data.get("dod_ratio_pct") or 0.0
    if dod_ratio >= 1.0:
        add_item("Excessive DoD Military Contracting", "HARD_FAIL", "Tier 3", "Rule 3.1b", f"Dual-use Department of Defense obligations are {dod_ratio:.2f}% of revenue (exceeds 1.00% cap).")
    elif dod_ratio > 0.0:
        add_item("Dual-Use DoD Contracting (Under Cap)", "TATHIR_REQUIRED", "Tier 3", "Rule 3.1b", f"Holds {dod_ratio:.2f}% dual-use DoD revenue (under 1.00% cap; included in Tathir purification).")
    if sym in ETHICS_BORDERLINE_ADVISORIES:
        add_item("Dual-Use Commercial Weapons-Chip Debate", "BORDERLINE", "Tier 3", "Rule 3.1a / Dual-Use Silicon", ETHICS_BORDERLINE_ADVISORIES[sym])
    elif sym in COMMERCIAL_SILICON_ADVISORIES:
        add_item("General-Purpose Commercial Silicon Advisory", "TATHIR_REQUIRED", "Tier 3", "Rule 3.1a / Commercial Silicon", COMMERCIAL_SILICON_ADVISORIES[sym])
    if (tier3_data.get("pac_disbursements_4yr_usd") or 0.0) > 0 or tier3_data.get("lda_flag"):
        matched = tier3_data.get("pac_matched_entity") or tier3_data.get("lda_matched_entity") or "Tracked Excluded Entity"
        add_item("Prohibited PAC / Lobbying Disbursements", "HARD_FAIL", "Tier 3", "Rule 3.2", f"4-year OpenFEC / Senate LDA match: {matched} (0% tolerance).")
    geo = tier3_data.get("geopolitical_flag")
    if geo:
        geo_mode = geo.get("mode", "ALL")
        sev = "STRICT_FAIL" if geo_mode == "STRICT" else "HARD_FAIL"
        rule_lbl = "Rule 3.1c (Strict)" if geo_mode == "STRICT" else "Rule 3.1b / Geopolitical"
        cat_lbl = "Sovereign Capex / R&D Gate (Strict)" if geo_mode == "STRICT" else "Conflict-Zone Surveillance / Occupation"
        add_item(cat_lbl, sev, "Tier 3", rule_lbl, f"{geo.get('source', 'Geopolitical Screen')}: {geo.get('summary', '')}")

    return items

USASPENDING_SUBSIDIARY_ALIASES: Dict[str, List[str]] = {
    "MSFT": ["Microsoft Corporation", "Microsoft"],
    "NVDA": ["NVIDIA Corporation", "Nvidia"],
    "AMZN": ["Amazon Web Services", "Amazon.com"],
    "GOOGL": ["Google Support Services", "Google LLC"],
    "GOOG": ["Google Support Services", "Google LLC"],
    "ORCL": ["Oracle America", "Oracle Corporation"],
    "PLTR": ["Palantir Technologies", "Palantir USG"],
    "LMT": ["Lockheed Martin"],
    "RTX": ["Raytheon", "RTX Corporation", "Pratt & Whitney"],
}


# ---------------------------------------------------------------------------
# Free yfinance Helpers (Live Quotes, Charts, 36M Avg Market Cap, Search)
# ---------------------------------------------------------------------------
def _safe_float(val: Any) -> Optional[float]:
    if val is None:
        return None
    try:
        f = float(val)
        return None if (math.isnan(f) or math.isinf(f)) else f
    except Exception:
        return None


_FALLBACK_FX_TO_USD: Dict[str, float] = {
    "USD": 1.0,
    "TWD": 0.0310,
    "EUR": 1.08,
    "GBP": 1.27,
    "CAD": 0.72,
    "JPY": 0.0066,
    "CHF": 1.13,
    "CNY": 0.138,
    "RMB": 0.138,
    "HKD": 0.128,
    "KRW": 0.00072,
    "INR": 0.0119,
    "BRL": 0.175,
    "AUD": 0.65,
    "SEK": 0.095,
    "DKK": 0.145,
    "NOK": 0.092,
    "SGD": 0.74,
    "MXN": 0.050,
    "ILS": 0.27,
    "ZAR": 0.055,
    "TRY": 0.029,
}
_FX_RATE_CACHE: Dict[str, Tuple[float, float]] = {}


def _resolve_fx_to_usd(ccy: str, allow_yf: bool = True) -> Optional[float]:
    code = (ccy or "USD").strip().upper()
    if code == "USD":
        return 1.0
    now = time.time()
    cached = _FX_RATE_CACHE.get(code)
    if cached and (now - cached[1]) < 43200:
        return cached[0]
    if allow_yf:
        try:
            fx_t = yf.Ticker(f"{code}USD=X")
            fx_val = _safe_float(getattr(fx_t.fast_info, "last_price", None))
            if not fx_val:
                fx_h = fx_t.history(period="5d")
                if fx_h is not None and not fx_h.empty:
                    fx_val = _safe_float(fx_h["Close"].iloc[-1])
            if fx_val and fx_val > 0:
                _FX_RATE_CACHE[code] = (fx_val, now)
                return fx_val
        except Exception as fx_exc:
            logger.warning("Live FX lookup failed for %s->USD: %s", code, fx_exc)
    fallback = _FALLBACK_FX_TO_USD.get(code)
    if fallback:
        _FX_RATE_CACHE[code] = (fallback, now)
        return fallback
    return None


def _df_first_val(df: Any, candidate_rows: List[str]) -> Optional[float]:
    if df is None or getattr(df, "empty", True):
        return None
    for row_name in candidate_rows:
        if row_name in df.index:
            series = df.loc[row_name].dropna()
            if len(series) > 0:
                return _safe_float(series.iloc[0])
    return None


def _yf_fetch_quote_and_36m(sym: str, need_financials: bool = False) -> Dict[str, Any]:
    t = yf.Ticker(sym)
    info: Dict[str, Any] = {}
    try:
        info = t.info or {}
    except Exception as exc:
        logger.warning("yfinance info failed for %s: %s", sym, exc)

    price = _safe_float(info.get("currentPrice") or info.get("regularMarketPrice") or info.get("navPrice"))
    prev_close = _safe_float(info.get("previousClose") or info.get("regularMarketPreviousClose"))
    open_px = _safe_float(info.get("open") or info.get("regularMarketOpen"))
    day_low = _safe_float(info.get("dayLow") or info.get("regularMarketDayLow"))
    day_high = _safe_float(info.get("dayHigh") or info.get("regularMarketDayHigh"))
    w52_low = _safe_float(info.get("fiftyTwoWeekLow"))
    w52_high = _safe_float(info.get("fiftyTwoWeekHigh"))
    volume = _safe_float(info.get("volume") or info.get("regularMarketVolume"))
    mkt_cap_pit = _safe_float(info.get("marketCap"))
    shares_out = _safe_float(info.get("sharesOutstanding"))

    # 1Y daily bars for default chart
    bars_1y: List[Dict[str, Any]] = []
    try:
        hist_1y = t.history(period="1y", interval="1d", auto_adjust=True)
        if hist_1y is not None and not hist_1y.empty:
            for idx, r in hist_1y.iterrows():
                c_val = _safe_float(r.get("Close"))
                if c_val is not None:
                    bars_1y.append({
                        "t": idx.strftime("%Y-%m-%d"),
                        "o": _safe_float(r.get("Open")) or c_val,
                        "h": _safe_float(r.get("High")) or c_val,
                        "l": _safe_float(r.get("Low")) or c_val,
                        "c": c_val,
                        "v": _safe_float(r.get("Volume")) or 0,
                    })
            if price is None and bars_1y:
                price = bars_1y[-1]["c"]
            if prev_close is None and len(bars_1y) >= 2:
                prev_close = bars_1y[-2]["c"]
    except Exception as exc:
        logger.warning("yfinance 1y history failed for %s: %s", sym, exc)

    day_change = (price - prev_close) if (price is not None and prev_close is not None) else None
    change_pct = ((day_change / prev_close) * 100.0) if (day_change is not None and prev_close) else None

    # 36-Month Trailing Average Market Cap
    mkt_cap_36m = mkt_cap_pit
    try:
        hist_3y = t.history(period="3y", interval="1mo", auto_adjust=True)
        if hist_3y is not None and not hist_3y.empty and shares_out and shares_out > 0:
            closes = [_safe_float(x) for x in hist_3y["Close"].tolist()]
            closes = [c for c in closes if c is not None]
            if closes:
                avg_px = sum(closes) / len(closes)
                computed_36m = avg_px * shares_out
                if computed_36m > 0:
                    mkt_cap_36m = computed_36m
    except Exception as exc:
        logger.warning("yfinance 36M avg market cap failed for %s: %s", sym, exc)

    out: Dict[str, Any] = {
        "company_name": info.get("longName") or info.get("shortName"),
        "exchange": info.get("exchange"),
        "sector": info.get("sector"),
        "industry": info.get("industry"),
        "description": info.get("longBusinessSummary"),
        "asset_type": "ETF" if info.get("quoteType") == "ETF" else "CS",
        "price": price,
        "previous_close": prev_close,
        "open": open_px,
        "day_low": day_low,
        "day_high": day_high,
        "fifty_two_week_low": w52_low,
        "fifty_two_week_high": w52_high,
        "volume": volume,
        "day_change": day_change,
        "change_1d_pct": change_pct,
        "market_cap_pit": mkt_cap_pit,
        "market_cap_36m": mkt_cap_36m,
        "shares_outstanding": shares_out,
        "dividend_ttm": _safe_float(info.get("dividendRate")),
        "bars": bars_1y,
    }

    if need_financials:
        try:
            inc = t.income_stmt
            bs = t.balance_sheet
            fin_ccy = (info.get("financialCurrency") or info.get("currency") or "USD").upper()
            fx_rate = _resolve_fx_to_usd(fin_ccy, allow_yf=True)
            if fx_rate is None:
                logger.warning("No FX rate available for %s (%s->USD); skipping unnormalized statements", sym, fin_ccy)
                return out

            rev_raw = _df_first_val(inc, ["Total Revenue", "Operating Revenue"]) or _safe_float(info.get("totalRevenue"))
            int_raw = _df_first_val(inc, ["Interest Income", "Interest Income Non Operating"])
            st_debt = _df_first_val(bs, ["Current Debt", "Short Term Debt"])
            lt_debt = _df_first_val(bs, ["Long Term Debt"])
            cap_lease = _df_first_val(bs, ["Capital Lease Obligations", "Long Term Capital Lease Obligation", "Current Capital Lease Obligation"]) or 0.0
            if st_debt is not None or lt_debt is not None:
                total_debt_bs = (st_debt or 0.0) + (lt_debt or 0.0) + cap_lease
            else:
                raw_td = _df_first_val(bs, ["Total Debt"]) or _safe_float(info.get("totalDebt"))
                op_lease = (_df_first_val(bs, ["Operating Lease Liability", "Long Term Operating Lease Liability"]) or 0.0) + (_df_first_val(bs, ["Current Operating Lease Liability"]) or 0.0)
                total_debt_bs = max(0.0, raw_td - op_lease) if (raw_td is not None and op_lease > 0) else raw_td
            cash_raw = (
                _df_first_val(bs, ["Cash Cash Equivalents And Short Term Investments", "Cash And Cash Equivalents"])
                or _safe_float(info.get("totalCash"))
            )
            assets_raw = _df_first_val(bs, ["Total Assets"])
            out["financial_currency_converted"] = f"{fin_ccy}->USD@{fx_rate:.4f}"
            out["total_revenue"] = rev_raw * fx_rate if rev_raw is not None else None
            out["interest_income"] = int_raw * fx_rate if int_raw is not None else None
            out["total_debt"] = total_debt_bs * fx_rate if total_debt_bs is not None else None
            out["cash_and_marketable"] = cash_raw * fx_rate if cash_raw is not None else None
            out["total_assets"] = assets_raw * fx_rate if assets_raw is not None else None
        except Exception as exc:
            logger.warning("yfinance financials fallback failed for %s: %s", sym, exc)

    return out


def _yf_chart_bars(sym: str, tf: str) -> List[Dict[str, Any]]:
    tf_map = {
        "1D": ("1d", "5m"),
        "5D": ("5d", "15m"),
        "1M": ("1mo", "1d"),
        "6M": ("6mo", "1d"),
        "YTD": ("ytd", "1d"),
        "1Y": ("1y", "1d"),
        "5Y": ("5y", "1wk"),
    }
    period, interval = tf_map.get(tf, ("1y", "1d"))
    hist = yf.Ticker(sym).history(period=period, interval=interval, auto_adjust=True)
    bars: List[Dict[str, Any]] = []
    if hist is not None and not hist.empty:
        for idx, r in hist.iterrows():
            c_val = _safe_float(r.get("Close"))
            if c_val is not None:
                bars.append({
                    "t": idx.strftime("%Y-%m-%d %H:%M" if interval in ("5m", "15m") else "%Y-%m-%d"),
                    "o": _safe_float(r.get("Open")) or c_val,
                    "h": _safe_float(r.get("High")) or c_val,
                    "l": _safe_float(r.get("Low")) or c_val,
                    "c": c_val,
                    "v": _safe_float(r.get("Volume")) or 0,
                })
    return bars


def _yf_search_sync(query: str, limit: int = 10) -> List[Dict[str, Any]]:
    try:
        srch = yf.Search(query, max_results=limit)
        quotes = getattr(srch, "quotes", None) or []
        out = []
        for q in quotes:
            sym = (q.get("symbol") or "").upper()
            if not sym:
                continue
            qtype = str(q.get("quoteType") or "").upper()
            atype = "COMMODITY" if (qtype == "FUTURE" or _is_commodity_symbol(sym)) else ("ETF" if qtype == "ETF" else "CS")
            out.append({
                "ticker": sym,
                "name": q.get("longname") or q.get("shortname") or sym,
                "exchange": q.get("exchange") or "US",
                "asset_type": atype,
            })
        return out
    except Exception as exc:
        logger.warning("yfinance Search fallback failed: %s", exc)
        return []


# ---------------------------------------------------------------------------
# Tickerbot API Client + SEC EDGAR XBRL Fallback
# ---------------------------------------------------------------------------
class TickerbotError(Exception):
    def __init__(self, status_code: int, message: str):
        self.status_code = status_code
        self.message = message
        super().__init__(f"Tickerbot HTTP {status_code}: {message}")


class TickerbotClient:
    def __init__(self) -> None:
        self.api_key = os.getenv("TICKERBOT_API_KEY", "").strip()
        if not self.api_key:
            logger.warning("TICKERBOT_API_KEY is missing from .env.")
        self.headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        self._universe_cache: List[Dict[str, Any]] = []
        self._universe_synced_at: float = 0.0
        self._sec_facts_cache: Dict[str, Dict[str, Any]] = {}

    async def _request(self, method: str, path: str, **kwargs) -> Dict[str, Any]:
        if not self.api_key:
            raise TickerbotError(401, "Missing TICKERBOT_API_KEY in server .env")
        url = f"{TICKERBOT_BASE_URL}{path}"
        try:
            resp = await _get_http_client().request(method, url, headers=self.headers, timeout=12.0, **kwargs)
        except httpx.HTTPError as exc:
            raise TickerbotError(503, f"Upstream data provider temporarily unavailable: {exc}")

        if resp.status_code == 401:
            raise TickerbotError(401, "Invalid or missing Bearer token")
        if resp.status_code == 402:
            raise TickerbotError(402, "Tickerbot plan limit reached")
        if resp.status_code == 404:
            raise TickerbotError(404, "Unknown ticker or resource")
        if resp.status_code == 429:
            retry_after = resp.headers.get("Retry-After", "5")
            raise TickerbotError(429, f"Rate limited; retry after {retry_after}s")
        if resp.status_code >= 400:
            raise TickerbotError(resp.status_code, resp.text[:200])

        return resp.json()

    @staticmethod
    def _unwrap_item(payload: Dict[str, Any]) -> Dict[str, Any]:
        if isinstance(payload.get("data"), dict):
            return payload["data"]
        return payload

    @staticmethod
    def _unwrap_list(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        for key in ("results", "data", "tickers", "bars"):
            val = payload.get(key)
            if isinstance(val, list):
                return val
        return []

    async def health_check(self) -> Dict[str, Any]:
        raw = await self._request("GET", "/v2/tickers/AAPL")
        row = self._unwrap_item(raw)
        return {
            "status": "ok",
            "ticker": "AAPL",
            "name": row.get("name", "Apple Inc."),
            "market_cap": row.get("market_cap"),
        }

    async def sync_universe(self, force: bool = False) -> List[Dict[str, Any]]:
        if not force and self._universe_cache and (time.time() - self._universe_synced_at < 3600):
            return self._universe_cache

        all_items: List[Dict[str, Any]] = []
        cursor: Optional[str] = None
        try:
            while True:
                params: Dict[str, Any] = {"asset_class": "stocks", "limit": 1000}
                if cursor:
                    params["cursor"] = cursor
                page = await self._request("GET", "/v2/tickers", params=params)
                results = self._unwrap_list(page)
                all_items.extend(results)
                cursor = page.get("next_cursor")
                if not cursor or len(all_items) >= 25000:
                    break
        except Exception as exc:
            logger.warning("Tickerbot universe sync partial/failed (%s); falling back to SEC EDGAR.", exc)

        if len(all_items) < 500:
            try:
                r = await _get_http_client().get(
                    "https://www.sec.gov/files/company_tickers_exchange.json",
                    headers={"User-Agent": SEC_USER_AGENT},
                    timeout=12.0,
                )
                if True:
                    if r.status_code == 200:
                        sec_json = r.json()
                        fields = sec_json.get("fields", [])
                        rows = sec_json.get("data", [])
                        idx = {f: i for i, f in enumerate(fields)}
                        seen = {x.get("ticker", "").upper() for x in all_items}
                        for row in rows:
                            t = str(row[idx["ticker"]]).upper()
                            if t and t not in seen:
                                all_items.append({
                                    "ticker": t,
                                    "name": row[idx["name"]],
                                    "exchange": row[idx.get("exchange", 3)] if "exchange" in idx else "US",
                                    "cik": str(row[idx["cik"]]).zfill(10),
                                    "asset_type": "CS",
                                    "active": True,
                                })
                                seen.add(t)
            except Exception as sec_exc:
                logger.warning("SEC EDGAR universe fallback failed: %s", sec_exc)

        self._universe_cache = [r for r in all_items if r.get("active", True)]
        self._universe_synced_at = time.time()
        logger.info("Universe synced: %d active securities.", len(self._universe_cache))
        return self._universe_cache

    async def search_tickers(self, query: str, limit: int = 15) -> List[Dict[str, Any]]:
        q = query.strip()
        if not q:
            return []

        remote_results: List[Dict[str, Any]] = []
        try:
            data = await self._request(
                "GET",
                "/v2/tickers",
                params={"search": q[:64], "asset_class": "stocks", "limit": limit},
            )
            remote_results = self._unwrap_list(data)
        except TickerbotError:
            pass

        if not self._universe_cache:
            await self.sync_universe()

        q_lower = q.lower()
        exact_ticker, prefix_ticker, name_matches = [], [], []
        seen = set()

        for item in remote_results:
            t = (item.get("ticker") or "").upper()
            if t and t not in seen:
                seen.add(t)
                exact_ticker.append(item)

        for item in self._universe_cache:
            t = (item.get("ticker") or "").upper()
            n = (item.get("name") or "").lower()
            if not t or t in seen:
                continue
            if t.lower() == q_lower:
                seen.add(t)
                exact_ticker.append(item)
            elif t.lower().startswith(q_lower):
                seen.add(t)
                prefix_ticker.append(item)
            elif q_lower in n:
                seen.add(t)
                name_matches.append(item)
            if len(exact_ticker) + len(prefix_ticker) + len(name_matches) >= limit * 2:
                break

        combined = (exact_ticker + prefix_ticker + name_matches)[:limit]

        # Fall back to yf.Search if local/Tickerbot search returns few matches (e.g. ADRs/global)
        if len(combined) < 5:
            yf_hits = await asyncio.to_thread(_yf_search_sync, q, 8)
            for item in yf_hits:
                t = item["ticker"]
                if t not in seen:
                    seen.add(t)
                    combined.append(item)

        return combined[:limit]

    async def get_ticker(self, ticker: str) -> Dict[str, Any]:
        raw = await self._request("GET", f"/v2/tickers/{ticker.upper()}")
        return self._unwrap_item(raw)

    async def get_etf_holdings(self, ticker: str) -> Dict[str, Any]:
        raw = await self._request("GET", f"/v2/tickers/{ticker.upper()}/holdings")
        return self._unwrap_item(raw)

    async def scan(self, where_sql: str, limit: int = 20, order: str = "market_cap") -> List[Dict[str, Any]]:
        raw = await self._request(
            "POST",
            "/v2/scan",
            json={"q": where_sql, "asset_class": ["stocks"], "order": order, "dir": "desc", "limit": limit},
        )
        return self._unwrap_list(raw)

    async def resolve_cik_for_ticker(self, sym: str) -> Optional[str]:
        sym_u = sym.upper()
        if not self._universe_cache:
            await self.sync_universe()
        for item in self._universe_cache:
            if (item.get("ticker") or "").upper() == sym_u and item.get("cik"):
                return str(item["cik"]).zfill(10)
        try:
            r = await _get_http_client().get(
                "https://www.sec.gov/files/company_tickers_exchange.json",
                headers={"User-Agent": SEC_USER_AGENT},
                timeout=8.0,
            )
            if True:
                if r.status_code == 200:
                    sec_json = r.json()
                    idx = {f: i for i, f in enumerate(sec_json.get("fields", []))}
                    for row in sec_json.get("data", []):
                        if str(row[idx["ticker"]]).upper() == sym_u:
                            return str(row[idx["cik"]]).zfill(10)
        except Exception:
            pass
        return None

    async def fetch_sec_xbrl_fallback(self, cik: Optional[str]) -> Dict[str, Any]:
        if not cik:
            return {}
        cik10 = str(cik).strip().zfill(10)
        if cik10 in self._sec_facts_cache:
            return self._sec_facts_cache[cik10]

        url = f"https://data.sec.gov/api/xbrl/companyfacts/CIK{cik10}.json"
        try:
            r = await _get_http_client().get(url, headers={"User-Agent": SEC_USER_AGENT}, timeout=8.0)
            if True:
                if r.status_code != 200:
                    return {}
                raw_json = r.json()
                entity_name = raw_json.get("entityName")
                all_facts = raw_json.get("facts", {})
                dei_facts = all_facts.get("dei", {})
                us_facts = all_facts.get("us-gaap", {})
                ifrs_facts = all_facts.get("ifrs-full", {})
        except Exception as exc:
            logger.warning("SEC XBRL fetch failed for CIK %s: %s", cik10, exc)
            return {}

        def _pick_from_source(source: Dict[str, Any], tags: List[str], annual_only: bool = False) -> Optional[float]:
            if not source:
                return None
            for tag in tags:
                units = source.get(tag, {}).get("units", {})
                if not units:
                    continue
                # Prefer USD first, then any supported foreign reporting currency (e.g. TWD, EUR, GBP, JPY)
                ordered_ccys = ["USD"] + [u for u in units.keys() if u != "USD" and u.upper() in _FALLBACK_FX_TO_USD]
                for unit_key in ordered_ccys:
                    node = units.get(unit_key) or []
                    if not node:
                        continue
                    filtered = [x for x in node if x.get("val") is not None and (not annual_only or x.get("form") in ("10-K", "20-F", "40-F"))]
                    if not filtered:
                        filtered = [x for x in node if x.get("val") is not None]
                    sorted_vals = sorted(filtered, key=lambda x: x.get("end", ""), reverse=True)
                    if sorted_vals:
                        raw_val = float(sorted_vals[0]["val"])
                        fx = _resolve_fx_to_usd(unit_key, allow_yf=False)
                        if fx and fx > 0:
                            return raw_val * fx
            return None

        def latest_usd(us_tags: List[str], ifrs_tags: Optional[List[str]] = None, annual_only: bool = False) -> Optional[float]:
            val = _pick_from_source(us_facts, us_tags, annual_only=annual_only)
            if val is not None:
                return val
            if ifrs_tags:
                return _pick_from_source(ifrs_facts, ifrs_tags, annual_only=annual_only)
            return None

        def latest_shares() -> Optional[float]:
            candidates = [
                (dei_facts, "EntityCommonStockSharesOutstanding"),
                (us_facts, "CommonStockSharesOutstanding"),
                (us_facts, "WeightedAverageNumberOfDilutedSharesOutstanding"),
                (us_facts, "WeightedAverageNumberOfSharesOutstandingBasic"),
                (ifrs_facts, "NumberOfSharesIssued"),
                (ifrs_facts, "WeightedAverageShares"),
                (ifrs_facts, "AdjustedWeightedAverageShares"),
            ]
            for source, tag in candidates:
                node = source.get(tag, {}).get("units", {}).get("shares", [])
                if node:
                    valid = [x for x in node if x.get("val") is not None and float(x["val"]) > 0]
                    if valid:
                        sorted_vals = sorted(valid, key=lambda x: x.get("end", ""), reverse=True)
                        return float(sorted_vals[0]["val"])
            return None

        fin_lease_cur = latest_usd(["FinanceLeaseLiabilityCurrent"]) or 0.0
        fin_lease_non = latest_usd(["FinanceLeaseLiabilityNoncurrent", "CapitalLeaseObligations"]) or 0.0
        extracted = {
            "entity_name": entity_name,
            "shares_outstanding": latest_shares(),
            "total_revenue": latest_usd(
                ["RevenueFromContractWithCustomerExcludingAssessedTax", "Revenues", "SalesRevenueNet"],
                ["Revenue", "RevenueFromContractsWithCustomers", "RevenueFromSaleOfGoods"],
                annual_only=True,
            ),
            "interest_income": latest_usd(
                ["InvestmentIncomeInterest", "InterestIncomeNonoperating", "InterestAndDividendIncomeOperating"],
                ["InterestRevenueCalculatedUsingEffectiveInterestMethod", "InterestIncome", "FinanceIncome", "InterestIncomeOnFinancialAssetsMeasuredAtAmortisedCost"],
                annual_only=True,
            ),
            "short_term_debt": latest_usd(
                ["ShortTermBorrowings", "LongTermDebtCurrent", "DebtCurrent"],
                ["ShorttermBorrowings", "CurrentPortionOfLongtermBorrowings", "CurrentBorrowingsAndCurrentPortionOfNoncurrentBorrowings"],
            ),
            "long_term_debt": latest_usd(
                ["LongTermDebtNoncurrent", "LongTermDebt"],
                ["LongtermBorrowings", "NoncurrentPortionOfNoncurrentBondsIssued", "BondsIssued", "NoncurrentBorrowings", "Borrowings"],
            ),
            "finance_leases": fin_lease_cur + fin_lease_non,
            "operating_leases": latest_usd(["OperatingLeaseLiability"]) or ((latest_usd(["OperatingLeaseLiabilityCurrent"]) or 0.0) + (latest_usd(["OperatingLeaseLiabilityNoncurrent"]) or 0.0)),
            "cash": latest_usd(
                ["CashAndCashEquivalentsAtCarryingValue", "CashCashEquivalentsRestrictedCashAndRestrictedCashEquivalents"],
                ["CashAndCashEquivalents", "Cash"],
            ),
            "short_term_investments": latest_usd(
                ["MarketableSecuritiesCurrent", "ShortTermInvestments", "AvailableForSaleSecuritiesDebtSecuritiesCurrent"],
                ["CurrentFinancialAssetsAtFairValueThroughProfitOrLoss", "CurrentFinancialAssetsAtAmortisedCost", "OtherCurrentFinancialAssets", "ShorttermInvestmentsClassifiedAsCashEquivalents"],
            ),
            "total_assets": latest_usd(["Assets"], ["Assets"]),
        }
        self._sec_facts_cache[cik10] = extracted
        return extracted


# ---------------------------------------------------------------------------
# Whitepaper v1.0 Tier 3 Ethical, Defense, PAC & Geopolitical Engine
# ---------------------------------------------------------------------------
async def _usaspending_query(search_names: List[str], psc_require: List[List[str]]) -> float:
    end_dt = datetime.date.today()
    start_dt = end_dt - datetime.timedelta(days=365)
    clean_terms = [n for n in dict.fromkeys(search_names) if n and len(n) >= 3]
    if not clean_terms:
        return 0.0
    try:
        resp = await _get_http_client().post(
            "https://api.usaspending.gov/api/v2/search/spending_by_award/",
            json={
                "fields": ["Award ID", "Award Amount", "generated_internal_id"],
                "filters": {
                    "recipient_search_text": clean_terms,
                    "award_type_codes": ["A", "B", "C", "D"],
                    "agencies": [{"type": "awarding", "tier": "toptier", "name": "Department of Defense"}],
                    "time_period": [{"start_date": start_dt.isoformat(), "end_date": end_dt.isoformat(), "date_type": "action_date"}],
                    "psc_codes": {"require": psc_require},
                },
                "limit": 100,
                "page": 1,
            },
            timeout=5.0,
        )
        if True:
            if resp.status_code == 200:
                results = resp.json().get("results") or []
                seen_ids = set()
                total = 0.0
                for r in results:
                    gid = r.get("generated_internal_id") or r.get("Award ID")
                    if gid and gid in seen_ids:
                        continue
                    if gid:
                        seen_ids.add(gid)
                    amt = float(r.get("Award Amount") or 0.0)
                    if amt > 0:
                        total += amt
                return total
    except Exception:
        pass
    return 0.0


async def _check_openfec_pac(clean_name: str) -> Dict[str, Any]:
    if len(clean_name) < 3:
        return {"checked": False, "disbursements_usd": 0.0, "matched_pac": None}
    api_key = OPENFEC_API_KEY or "DEMO_KEY"
    min_date = (datetime.date.today() - datetime.timedelta(days=1461)).isoformat()
    try:
        client = _get_http_client()
        if True:
            r = await client.get(
                "https://api.open.fec.gov/v1/committees/",
                params={"api_key": api_key, "q": clean_name, "per_page": 10},
                timeout=4.0,
            )
            if r.status_code != 200:
                return {"checked": False, "disbursements_usd": 0.0, "matched_pac": None}
            committees = [c.get("committee_id") for c in (r.json().get("results") or []) if c.get("committee_id")]
            for cid in committees[:3]:
                sb = await client.get(
                    "https://api.open.fec.gov/v1/schedules/schedule_b/",
                    params={"api_key": api_key, "committee_id": cid, "min_date": min_date, "per_page": 100},
                    timeout=4.0,
                )
                if sb.status_code == 200:
                    for row in (sb.json().get("results") or []):
                        rcid = row.get("recipient_committee_id")
                        amt = float(row.get("disbursement_amount") or 0.0)
                        if rcid in EXCLUDED_PAC_FEC_IDS and amt > 0:
                            return {"checked": True, "disbursements_usd": amt, "matched_pac": EXCLUDED_PAC_FEC_IDS[rcid]}
            return {"checked": True, "disbursements_usd": 0.0, "matched_pac": None}
    except Exception:
        return {"checked": False, "disbursements_usd": 0.0, "matched_pac": None}


async def _check_senate_lda(clean_name: str) -> Dict[str, Any]:
    if len(clean_name) < 3:
        return {"checked": False, "flagged": False, "matched_entity": None}
    min_year = datetime.date.today().year - 4
    headers = {"Authorization": f"Token {LDA_API_KEY}"} if LDA_API_KEY else {}
    try:
        r = await _get_http_client().get(
            "https://lda.gov/api/v1/contributions/",
            headers=headers,
            params={"registrant_name": clean_name, "filing_year_after": min_year},
            timeout=4.0,
        )
        if True:
            if r.status_code == 200:
                for filing in (r.json().get("results") or []):
                    for item in (filing.get("contribution_items") or []):
                        payee = f"{item.get('payee_name', '')} {item.get('honoree_name', '')}".lower()
                        for ent in EXCLUDED_LOBBYING_ENTITIES:
                            if ent in payee:
                                return {"checked": True, "flagged": True, "matched_entity": ent.title()}
                return {"checked": True, "flagged": False, "matched_entity": None}
    except Exception:
        pass
    return {"checked": False, "flagged": False, "matched_entity": None}


async def run_tier3_screen(
    sym: str,
    company_name: str,
    total_revenue: Optional[float],
    exchange: str = "",
    country: str = "",
) -> Dict[str, Any]:
    name_lower = (company_name or "").lower()
    clean_name = re.sub(r"\b(inc|corp|corporation|co|ltd|llc|plc|holdings)\b\.?", "", company_name or "", flags=re.I).strip()

    geo_flag = _resolve_geopolitical_flag(sym, company_name=company_name, exchange=exchange, country=country)

    sipri_match = any(kw in name_lower for kw in SIPRI_TOP_100_KEYWORDS)

    search_names = list(USASPENDING_SUBSIDIARY_ALIASES.get(sym, []))
    if company_name:
        search_names.append(company_name)
    if clean_name:
        search_names.append(clean_name)

    async def _zero() -> float:
        return 0.0

    kinetic_dod_usd, dual_use_dod_usd, pac_res, lda_res = await asyncio.gather(
        _usaspending_query(search_names, KINETIC_PSC_GROUPS) if search_names else _zero(),
        _usaspending_query(search_names, DUAL_USE_PSC_CODES) if search_names else _zero(),
        _check_openfec_pac(clean_name),
        _check_senate_lda(clean_name),
    )
    dod_ratio_pct = round((dual_use_dod_usd / total_revenue) * 100, 3) if (total_revenue and total_revenue > 0 and dual_use_dod_usd > 0) else 0.0

    return {
        "sipri_match": sipri_match,
        "kinetic_dod_usd": kinetic_dod_usd,
        "dod_awards_usd": dual_use_dod_usd,
        "dod_ratio_pct": dod_ratio_pct,
        "pac_disbursements_4yr_usd": pac_res["disbursements_usd"],
        "pac_matched_entity": pac_res["matched_pac"],
        "pac_api_checked": pac_res["checked"],
        "lda_flag": lda_res["flagged"],
        "lda_matched_entity": lda_res["matched_entity"],
        "lda_api_checked": lda_res["checked"],
        "geopolitical_flag": geo_flag,
        "ethics_borderline_reason": ETHICS_BORDERLINE_ADVISORIES.get(sym),
    }


# ---------------------------------------------------------------------------
# FastAPI App & Routes
# ---------------------------------------------------------------------------
app = FastAPI(
    title="AuditMAL — Shariah & Ethical Equity Screener",
    docs_url=None if IS_PROD else "/docs",
    redoc_url=None if IS_PROD else "/redoc",
    openapi_url=None if IS_PROD else "/openapi.json",
)
app.add_middleware(GZipMiddleware, minimum_size=500)
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "X-CSRF-Token"],
)


@app.on_event("shutdown")
async def shutdown_http_client():
    global _HTTP_CLIENT
    if _HTTP_CLIENT is not None and not _HTTP_CLIENT.is_closed:
        await _HTTP_CLIENT.aclose()
        _HTTP_CLIENT = None


init_db()
init_user_db()
tb = TickerbotClient()


class AuthCredentialsRequest(BaseModel):
    email: str
    password: str
    username: Optional[str] = None


class UsernameUpdateRequest(BaseModel):
    username: str


def _normalize_email(raw_email: str) -> str:
    return unicodedata.normalize("NFKC", (raw_email or "")).strip().lower()


def _normalize_password(raw_password: str) -> str:
    return unicodedata.normalize("NFKC", raw_password or "")


def _validate_username(raw_username: Optional[str]) -> str:
    raw = unicodedata.normalize("NFKC", raw_username or "")
    if any(ch.isspace() for ch in raw):
        raise HTTPException(status_code=400, detail="Username cannot contain spaces.")
    cleaned = raw.strip()
    if len(cleaned) < 3 or len(cleaned) >= 15:
        raise HTTPException(
            status_code=400,
            detail="Username must be between 3 and 14 characters (under 15 characters).",
        )
    if not USERNAME_RE.match(cleaned):
        raise HTTPException(
            status_code=400,
            detail="Username may only use letters, numbers, underscores (_), dots (.), or hyphens (-).",
        )
    return cleaned


def _pepper_password(normalized_password: str) -> str:
    return hmac.new(
        AUTH_PEPPER_BYTES,
        normalized_password.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _hash_password(raw_password: str) -> str:
    peppered = _pepper_password(_normalize_password(raw_password))
    if _ARGON2_HASHER is not None:
        return _ARGON2_HASHER.hash(peppered)
    salt = secrets.token_bytes(16)
    if hasattr(hashlib, "scrypt"):
        dk = hashlib.scrypt(peppered.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
        return f"scrypt${salt.hex()}${dk.hex()}"
    dk = hashlib.pbkdf2_hmac("sha256", peppered.encode("utf-8"), salt, 600_000, dklen=32)
    return f"pbkdf2_sha256$600000${salt.hex()}${dk.hex()}"


def _verify_password(stored_hash: str, raw_password: str) -> bool:
    peppered = _pepper_password(_normalize_password(raw_password))
    if stored_hash.startswith("$argon2") and _ARGON2_HASHER is not None:
        try:
            return bool(_ARGON2_HASHER.verify(stored_hash, peppered))
        except (_Argon2VerifyMismatchError, _Argon2InvalidHashError):
            return False
    if stored_hash.startswith("scrypt$") and hasattr(hashlib, "scrypt"):
        parts = stored_hash.split("$")
        if len(parts) != 3:
            return False
        try:
            salt = bytes.fromhex(parts[1])
            expected = bytes.fromhex(parts[2])
        except ValueError:
            return False
        actual = hashlib.scrypt(peppered.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
        return hmac.compare_digest(actual, expected)
    if stored_hash.startswith("pbkdf2_sha256$"):
        parts = stored_hash.split("$")
        if len(parts) != 4:
            return False
        try:
            iters = int(parts[1])
            salt = bytes.fromhex(parts[2])
            expected = bytes.fromhex(parts[3])
        except ValueError:
            return False
        actual = hashlib.pbkdf2_hmac("sha256", peppered.encode("utf-8"), salt, iters, dklen=32)
        return hmac.compare_digest(actual, expected)
    return False


_DUMMY_PW_HASH = _hash_password(secrets.token_hex(16))


def _hash_session_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "").strip()
    if forwarded:
        # Use the rightmost hop appended by the trusted reverse proxy (e.g. Render)
        # rather than the client-spoofable leftmost entry.
        return forwarded.split(",")[-1].strip()
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def _is_https_request(request: Request) -> bool:
    proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    if proto == "https":
        return True
    return request.url.scheme == "https"


def _should_use_secure_cookie(request: Request) -> bool:
    host = (request.url.hostname or "").lower()
    if host in {"localhost", "127.0.0.1", "testserver"}:
        return False
    if COOKIE_SECURE_ENV in {"1", "true", "yes"}:
        return True
    if COOKIE_SECURE_ENV in {"0", "false", "no"}:
        return False
    return _is_https_request(request)


def _check_ip_rate_limit(ip: str, bucket: str, limit: int, window_sec: int) -> Tuple[bool, int]:
    now = time.time()
    cutoff = now - window_sec
    key = (ip, bucket)
    hits = [ts for ts in _IP_RATE_BUCKETS[key] if ts > cutoff]
    if len(hits) >= limit:
        _IP_RATE_BUCKETS[key] = hits
        retry_after = max(1, int(window_sec - (now - hits[0])))
        return False, retry_after
    hits.append(now)
    _IP_RATE_BUCKETS[key] = hits
    return True, 0


def _origin_is_allowed(request: Request) -> bool:
    request_origin = f"{request.url.scheme}://{request.url.netloc}".rstrip("/")
    allowed = set(ALLOWED_ORIGINS)
    allowed.add(request_origin)
    host_hdr = request.headers.get("host", "").strip()
    if host_hdr:
        allowed.add(f"http://{host_hdr}")
        allowed.add(f"https://{host_hdr}")
    origin = request.headers.get("origin", "").strip().rstrip("/")
    if origin:
        return origin in allowed
    referer = request.headers.get("referer", "").strip()
    if referer:
        parsed = urlparse(referer)
        if parsed.scheme and parsed.netloc:
            return f"{parsed.scheme}://{parsed.netloc}".rstrip("/") in allowed
        return False
    return True


def verify_csrf(request: Request) -> None:
    if request.method.upper() in {"GET", "HEAD", "OPTIONS"}:
        return
    if not _origin_is_allowed(request):
        raise HTTPException(status_code=403, detail="Origin not permitted")
    cookie_token = request.cookies.get(CSRF_COOKIE_NAME, "")
    header_token = request.headers.get("x-csrf-token", "")
    if not cookie_token or not header_token or not hmac.compare_digest(cookie_token, header_token):
        raise HTTPException(status_code=403, detail="Invalid or missing CSRF token")


def _set_session_cookies(response: Response, request: Request, raw_session_token: str) -> str:
    secure = _should_use_secure_cookie(request)
    csrf_token = secrets.token_urlsafe(32)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_session_token,
        httponly=True,
        secure=secure,
        samesite="lax",
        path="/",
        max_age=SESSION_ABSOLUTE_TTL_SEC,
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        httponly=False,
        secure=secure,
        samesite="lax",
        path="/",
        max_age=SESSION_ABSOLUTE_TTL_SEC,
    )
    return csrf_token


def _clear_session_cookie(response: Response, request: Request) -> None:
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        secure=_should_use_secure_cookie(request),
        httponly=True,
        samesite="lax",
    )


def _create_session(user_id: int, request: Request) -> str:
    now = time.time()
    raw_token = secrets.token_urlsafe(32)
    token_hash = _hash_session_token(raw_token)
    ip = _get_client_ip(request)
    ua = (request.headers.get("user-agent") or "")[:300]
    with user_db_conn() as conn:
        conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
        conn.execute(
            """
            INSERT INTO sessions (token_hash, user_id, created_at, last_seen_at, expires_at, ip_address, user_agent)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (token_hash, user_id, now, now, now + SESSION_ABSOLUTE_TTL_SEC, ip, ua),
        )
    return raw_token


def _resolve_user_from_request(request: Request) -> Optional[Dict[str, Any]]:
    raw_token = request.cookies.get(SESSION_COOKIE_NAME, "").strip()
    if not raw_token:
        return None
    token_hash = _hash_session_token(raw_token)
    now = time.time()
    with user_db_conn() as conn:
        row = conn.execute(
            """
            SELECT s.token_hash, s.user_id, s.last_seen_at, s.expires_at,
                   u.email, u.username, u.is_verified, u.role, u.plan_tier, u.created_at
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = ?
            """,
            (token_hash,),
        ).fetchone()
        if not row:
            return None
        _, user_id, last_seen_at, expires_at, email, username, is_verified, role, plan_tier, created_at = row
        if now >= expires_at or (now - last_seen_at) >= SESSION_IDLE_TTL_SEC:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
            return None
        if _is_permanent_admin_email(email) and (role != "admin" or plan_tier != "PRO_LIFETIME"):
            role, plan_tier = "admin", "PRO_LIFETIME"
            conn.execute(
                "UPDATE users SET role = 'admin', plan_tier = 'PRO_LIFETIME' WHERE id = ?",
                (user_id,),
            )
        if (now - last_seen_at) >= 60:
            conn.execute(
                "UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?",
                (now, token_hash),
            )
    return _format_user_payload(
        user_id=user_id,
        email=email,
        is_verified=bool(is_verified),
        username=username,
        role=role,
        plan_tier=plan_tier,
        created_at=created_at,
    )


def get_current_user(request: Request) -> Dict[str, Any]:
    user = _resolve_user_from_request(request)
    if not user:
        raise HTTPException(status_code=401, detail="Authentication required")
    return user


@app.middleware("http")
async def security_and_rate_limit_middleware(request: Request, call_next):
    path = request.url.path
    method = request.method.upper()
    ip = _get_client_ip(request)

    if method == "POST" and path == "/api/auth/login":
        ok, retry_after = _check_ip_rate_limit(ip, "auth_login", limit=10, window_sec=60)
        if not ok:
            return JSONResponse(
                status_code=429,
                content={"detail": "Too many login attempts. Please wait and try again."},
                headers={"Retry-After": str(retry_after)},
            )
    elif method == "POST" and path == "/api/auth/signup":
        ok, retry_after = _check_ip_rate_limit(ip, "auth_signup", limit=5, window_sec=300)
        if not ok:
            return JSONResponse(
                status_code=429,
                content={"detail": "Too many signup attempts. Please try again later."},
                headers={"Retry-After": str(retry_after)},
            )
    elif method == "POST" and path == "/api/review":
        ok, retry_after = _check_ip_rate_limit(ip, "ai_review", limit=15, window_sec=60)
        if not ok:
            return JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded for AI reviews. Please pause briefly."},
                headers={"Retry-After": str(retry_after)},
            )

    response = await call_next(request)

    if method == "GET" and not request.cookies.get(CSRF_COOKIE_NAME):
        response.set_cookie(
            key=CSRF_COOKIE_NAME,
            value=secrets.token_urlsafe(32),
            httponly=False,
            secure=_should_use_secure_cookie(request),
            samesite="lax",
            path="/",
            max_age=SESSION_ABSOLUTE_TTL_SEC,
        )

    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault("Content-Security-Policy", CSP_HEADER_VALUE)
    if _is_https_request(request):
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
        )
    return response


@app.post("/api/auth/signup")
async def auth_signup(
    req: AuthCredentialsRequest,
    request: Request,
    response: Response,
    _: None = Depends(verify_csrf),
):
    email = _normalize_email(req.email)
    canonical_email = _canonicalize_email(email)
    password = _normalize_password(req.password)
    username = _validate_username(req.username)
    if not EMAIL_RE.match(email) or len(email) > 254:
        raise HTTPException(status_code=400, detail="Please enter a valid email address.")
    if len(password) < 12 or len(password) > 128:
        raise HTTPException(
            status_code=400,
            detail="Password must be between 12 and 128 characters.",
        )

    role, plan_tier = _effective_entitlements(email, "user", "FREE")
    pw_hash = _hash_password(password)
    now = time.time()
    try:
        with user_db_conn() as conn:
            taken_email = conn.execute(
                "SELECT id FROM users WHERE LOWER(TRIM(email)) = LOWER(?) OR canonical_email = ?",
                (email, canonical_email),
            ).fetchone()
            if taken_email:
                raise HTTPException(
                    status_code=409,
                    detail="An account with this email already exists. Please sign in instead.",
                )
            taken_user = conn.execute(
                "SELECT id FROM users WHERE LOWER(username) = LOWER(?)",
                (username,),
            ).fetchone()
            if taken_user:
                raise HTTPException(
                    status_code=409,
                    detail="That username is already taken. Please choose another.",
                )
            row = conn.execute(
                """
                INSERT INTO users (email, canonical_email, username, password_hash, is_verified, role, plan_tier, created_at)
                VALUES (?, ?, ?, ?, 0, ?, ?, ?)
                RETURNING id
                """,
                (email, canonical_email, username, pw_hash, role, plan_tier, now),
            ).fetchone()
            user_id = row[0]
    except HTTPException:
        raise
    except (sqlite3.IntegrityError, _PG_INTEGRITY_ERROR) as exc:
        msg = str(exc).lower()
        if "username" in msg:
            raise HTTPException(
                status_code=409,
                detail="That username is already taken. Please choose another.",
            )
        raise HTTPException(
            status_code=409,
            detail="An account with this email already exists. Please sign in instead.",
        )

    raw_token = _create_session(int(user_id), request)
    _set_session_cookies(response, request, raw_token)
    return {
        "authenticated": True,
        "user": _format_user_payload(
            user_id=int(user_id),
            email=email,
            is_verified=False,
            username=username,
            role=role,
            plan_tier=plan_tier,
            created_at=now,
        ),
    }


@app.post("/api/auth/login")
async def auth_login(
    req: AuthCredentialsRequest,
    request: Request,
    response: Response,
    _: None = Depends(verify_csrf),
):
    email = _normalize_email(req.email)
    canonical_email = _canonicalize_email(email)
    password = _normalize_password(req.password)
    generic_err = HTTPException(status_code=401, detail="Invalid email or password.")

    if not email or not password or len(password) > 128:
        _verify_password(_DUMMY_PW_HASH, password or "x")
        raise generic_err

    now = time.time()
    with user_db_conn() as conn:
        rows = conn.execute(
            """
            SELECT id, email, username, password_hash, is_verified, role, plan_tier, failed_login_count, locked_until
            FROM users
            WHERE LOWER(TRIM(email)) = LOWER(?) OR canonical_email = ?
            ORDER BY CASE WHEN LOWER(TRIM(email)) = LOWER(?) THEN 0 ELSE 1 END, id DESC
            """,
            (email, canonical_email, email),
        ).fetchall()

        if not rows:
            _verify_password(_DUMMY_PW_HASH, password)
            raise generic_err

        matched_row = None
        for cand in rows:
            c_locked = cand[8]
            if c_locked and now < c_locked:
                remaining_min = max(1, int((c_locked - now + 59) // 60))
                raise HTTPException(
                    status_code=429,
                    detail=f"Account temporarily locked after repeated failed attempts. Try again in {remaining_min} min.",
                )
            if _verify_password(cand[3], password):
                matched_row = cand
                break

        if not matched_row:
            primary = rows[0]
            new_failed = (primary[7] or 0) + 1
            new_locked_until = (now + LOCKOUT_DURATION_SEC) if new_failed >= MAX_FAILED_LOGINS else 0.0
            conn.execute(
                "UPDATE users SET failed_login_count = ?, locked_until = ? WHERE id = ?",
                (new_failed, new_locked_until, primary[0]),
            )
            conn.commit()
            raise generic_err

        user_id, stored_email, stored_username, stored_hash, is_verified, role, plan_tier, failed_count, locked_until = matched_row
        eff_role, eff_plan = _effective_entitlements(stored_email, role, plan_tier)
        conn.execute(
            "UPDATE users SET failed_login_count = 0, locked_until = 0, role = ?, plan_tier = ? WHERE id = ?",
            (eff_role, eff_plan, user_id),
        )
        old_cookie = request.cookies.get(SESSION_COOKIE_NAME, "").strip()
        if old_cookie:
            conn.execute(
                "DELETE FROM sessions WHERE token_hash = ?",
                (_hash_session_token(old_cookie),),
            )

    raw_token = _create_session(int(user_id), request)
    _set_session_cookies(response, request, raw_token)
    return {
        "authenticated": True,
        "user": _format_user_payload(
            user_id=int(user_id),
            email=stored_email,
            is_verified=bool(is_verified),
            username=stored_username,
            role=eff_role,
            plan_tier=eff_plan,
        ),
    }


@app.post("/api/auth/username")
async def auth_update_username(
    req: UsernameUpdateRequest,
    user: Dict[str, Any] = Depends(get_current_user),
    _: None = Depends(verify_csrf),
):
    new_username = _validate_username(req.username)
    user_id = int(user["id"])
    try:
        with user_db_conn() as conn:
            existing = conn.execute(
                "SELECT id FROM users WHERE LOWER(username) = LOWER(?) AND id != ?",
                (new_username, user_id),
            ).fetchone()
            if existing:
                raise HTTPException(
                    status_code=409,
                    detail="That username is already taken. Please choose another.",
                )
            conn.execute(
                "UPDATE users SET username = ? WHERE id = ?",
                (new_username, user_id),
            )
    except HTTPException:
        raise
    except (sqlite3.IntegrityError, _PG_INTEGRITY_ERROR):
        raise HTTPException(
            status_code=409,
            detail="That username is already taken. Please choose another.",
        )

    updated = dict(user)
    updated["username"] = new_username
    return {"ok": True, "user": updated}


@app.post("/api/auth/logout")
async def auth_logout(
    request: Request,
    response: Response,
    _: None = Depends(verify_csrf),
):
    raw_token = request.cookies.get(SESSION_COOKIE_NAME, "").strip()
    if raw_token:
        with user_db_conn() as conn:
            conn.execute(
                "DELETE FROM sessions WHERE token_hash = ?",
                (_hash_session_token(raw_token),),
            )
    _clear_session_cookie(response, request)
    return {"authenticated": False, "ok": True}


@app.post("/api/auth/logout-all")
async def auth_logout_all(
    request: Request,
    response: Response,
    user: Dict[str, Any] = Depends(get_current_user),
    _: None = Depends(verify_csrf),
):
    with user_db_conn() as conn:
        conn.execute("DELETE FROM sessions WHERE user_id = ?", (user["id"],))
    _clear_session_cookie(response, request)
    return {"authenticated": False, "ok": True}


@app.get("/api/auth/me")
async def auth_me(request: Request):
    user = _resolve_user_from_request(request)
    if not user:
        return {"authenticated": False, "user": None}
    return {"authenticated": True, "user": user}


class DataReportRequest(BaseModel):
    ticker: str
    policy_mode: str = "STRICT"
    category: str = "Financial Ratio"
    note: str


@app.post("/api/report")
async def submit_data_report(
    req: DataReportRequest,
    request: Request,
    _: None = Depends(verify_csrf),
):
    ip = _get_client_ip(request)
    ok, retry_after = _check_ip_rate_limit(ip, "data_report", limit=10, window_sec=600)
    if not ok:
        raise HTTPException(
            status_code=429,
            detail="Too many reports submitted recently. Please wait a few minutes.",
            headers={"Retry-After": str(retry_after)},
        )
    sym = _validate_ticker(req.ticker)
    mode = "STANDARD" if str(req.policy_mode or "").upper() == "STANDARD" else "STRICT"
    cat = (req.category or "Other").strip()[:60] or "Other"
    note = (req.note or "").strip()[:1000]
    if len(note) < 5:
        raise HTTPException(status_code=400, detail="Please provide a short description (at least 5 characters).")
    user = _resolve_user_from_request(request)
    with user_db_conn() as conn:
        conn.execute(
            """
            INSERT INTO data_reports (ticker, policy_mode, category, note, user_id, ip_address, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (sym, mode, cat, note, user["id"] if user else None, ip, time.time()),
        )
    return {"ok": True, "ticker": sym}


@app.on_event("startup")
async def startup_sync():
    admin_reset_pw = _normalize_password(os.getenv("ADMIN_RESET_PASSWORD", ""))
    if admin_reset_pw and 12 <= len(admin_reset_pw) <= 128:
        try:
            new_hash = _hash_password(admin_reset_pw)
            with user_db_conn() as conn:
                for uid, uemail in conn.execute("SELECT id, email FROM users").fetchall():
                    if _is_permanent_admin_email(uemail):
                        conn.execute(
                            "UPDATE users SET password_hash = ?, failed_login_count = 0, locked_until = 0, role = 'admin', plan_tier = 'PRO_LIFETIME' WHERE id = ?",
                            (new_hash, uid),
                        )
            logger.info("Applied ADMIN_RESET_PASSWORD recovery for permanent admin account(s).")
        except Exception as exc:
            logger.warning("ADMIN_RESET_PASSWORD recovery failed: %s", exc)
    try:
        await tb.sync_universe()
    except Exception as exc:
        logger.warning("Startup sync skipped: %s", exc)


# ---------------------------------------------------------------------------
# Stripe Billing (Subscriptions, Customer Portal & Webhooks)
# ---------------------------------------------------------------------------

class BillingCheckoutRequest(BaseModel):
    interval: str = "month"
    client_request_key: Optional[str] = None


def _stripe_cfg() -> Dict[str, str]:
    return {
        "secret_key": os.getenv("STRIPE_SECRET_KEY", "").strip(),
        "webhook_secret": os.getenv("STRIPE_WEBHOOK_SECRET", "").strip(),
        "price_monthly": os.getenv("STRIPE_PRICE_ID_MONTHLY", "").strip(),
        "price_annual": os.getenv("STRIPE_PRICE_ID_ANNUAL", "").strip(),
        "portal_config_id": os.getenv("STRIPE_PORTAL_CONFIGURATION_ID", "").strip(),
        "app_base_url": os.getenv("APP_BASE_URL", "").strip().rstrip("/"),
    }


def _get_stripe_client() -> Any:
    if _stripe_sdk is None:
        raise HTTPException(status_code=503, detail="Stripe SDK is not installed on this server.")
    secret_key = _stripe_cfg()["secret_key"]
    if not secret_key:
        raise HTTPException(status_code=503, detail="Stripe billing is not configured on this server.")
    return _stripe_sdk.StripeClient(secret_key)


def _resolve_billing_base_url(request: Request) -> str:
    env_url = _stripe_cfg()["app_base_url"]
    if env_url and (env_url.startswith("https://") or env_url.startswith("http://")):
        return env_url
    return str(request.base_url).rstrip("/")


def _stripe_obj_get(obj: Any, key: str, default: Any = None) -> Any:
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _extract_subscription_details(sub: Any) -> Dict[str, Any]:
    sub_id = _stripe_obj_get(sub, "id")
    status = str(_stripe_obj_get(sub, "status") or "").strip().lower()
    cancel_at_period_end = 1 if _stripe_obj_get(sub, "cancel_at_period_end", False) else 0
    customer = _stripe_obj_get(sub, "customer")
    customer_id = _stripe_obj_get(customer, "id") if not isinstance(customer, str) else customer

    period_end = _stripe_obj_get(sub, "current_period_end")
    interval = None
    items = _stripe_obj_get(sub, "items")
    items_data = _stripe_obj_get(items, "data", []) if items is not None else []
    if items_data:
        first_item = items_data[0]
        if period_end is None:
            period_end = _stripe_obj_get(first_item, "current_period_end")
        price = _stripe_obj_get(first_item, "price")
        recurring = _stripe_obj_get(price, "recurring")
        interval = _stripe_obj_get(recurring, "interval")
    if not interval:
        md = _stripe_obj_get(sub, "metadata") or {}
        interval = _stripe_obj_get(md, "plan_interval")

    return {
        "subscription_id": str(sub_id) if sub_id else None,
        "customer_id": str(customer_id) if customer_id else None,
        "status": status or None,
        "interval": str(interval) if interval else None,
        "current_period_end": float(period_end) if period_end is not None else None,
        "cancel_at_period_end": cancel_at_period_end,
    }


def _apply_subscription_state_to_user(
    conn: Any,
    user_id: int,
    sub_obj: Any,
    customer_id: Optional[str] = None,
) -> Dict[str, Any]:
    row = conn.execute(
        """
        SELECT email, role, plan_tier, stripe_customer_id, stripe_subscription_id, subscription_status
        FROM users
        WHERE id = ?
        """,
        (user_id,),
    ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="User not found for billing sync")

    u_email, u_role, u_plan_tier, existing_cust_id, existing_sub_id, existing_status = row
    eff_role, eff_plan = _effective_entitlements(u_email, u_role, u_plan_tier)
    details = _extract_subscription_details(sub_obj)
    new_cust_id = details["customer_id"] or customer_id or existing_cust_id
    new_sub_id = details["subscription_id"] or existing_sub_id
    new_status = details["status"] or existing_status

    # Compare-and-set guard: do not let a stale/canceled old subscription overwrite a newer active subscription
    if (
        existing_sub_id
        and new_sub_id
        and existing_sub_id != new_sub_id
        and (existing_status or "").lower() in ("active", "trialing")
        and (new_status or "").lower() in ("canceled", "incomplete_expired", "unpaid")
    ):
        return {
            "plan_tier": eff_plan,
            "subscription_status": existing_status,
            "skipped_stale_subscription": True,
        }

    # Never downgrade permanent admins or PRO_LIFETIME / LIFETIME accounts
    if eff_role == "admin" or eff_plan in ("PRO_LIFETIME", "LIFETIME"):
        target_plan = eff_plan
    elif new_status in ("active", "trialing", "past_due"):
        target_plan = "PRO"
    else:
        target_plan = "FREE"

    conn.execute(
        """
        UPDATE users
        SET plan_tier = ?,
            stripe_customer_id = COALESCE(?, stripe_customer_id),
            stripe_subscription_id = ?,
            subscription_status = ?,
            subscription_interval = COALESCE(?, subscription_interval),
            current_period_end = COALESCE(?, current_period_end),
            cancel_at_period_end = ?
        WHERE id = ?
        """,
        (
            target_plan,
            new_cust_id,
            new_sub_id,
            new_status,
            details["interval"],
            details["current_period_end"],
            details["cancel_at_period_end"],
            user_id,
        ),
    )
    return {
        "plan_tier": target_plan,
        "subscription_status": new_status,
        "subscription_interval": details["interval"],
        "current_period_end": details["current_period_end"],
        "cancel_at_period_end": bool(details["cancel_at_period_end"]),
    }


def _find_user_id_for_stripe_event(
    conn: Any,
    metadata_user_id: Optional[str] = None,
    client_reference_id: Optional[str] = None,
    customer_id: Optional[str] = None,
    subscription_id: Optional[str] = None,
) -> Optional[int]:
    for raw_uid in (metadata_user_id, client_reference_id):
        if raw_uid and str(raw_uid).strip().isdigit():
            uid = int(str(raw_uid).strip())
            exists = conn.execute("SELECT id FROM users WHERE id = ?", (uid,)).fetchone()
            if exists:
                return uid
    if subscription_id:
        row = conn.execute("SELECT id FROM users WHERE stripe_subscription_id = ?", (subscription_id,)).fetchone()
        if row:
            return int(row[0])
    if customer_id:
        row = conn.execute("SELECT id FROM users WHERE stripe_customer_id = ?", (customer_id,)).fetchone()
        if row:
            return int(row[0])
    return None


@app.get("/api/billing/config")
async def billing_config():
    cfg = _stripe_cfg()
    enabled = bool(_stripe_sdk is not None and cfg["secret_key"] and (cfg["price_monthly"] or cfg["price_annual"]))
    return {
        "enabled": enabled,
        "currency": "CAD",
        "plans": [
            {
                "id": "monthly",
                "interval": "month",
                "label": "AuditMAL Pro Monthly",
                "amount_cents": 899,
                "display_price": "CA$8.99",
                "period_label": "/ month",
                "available": bool(cfg["price_monthly"]),
            },
            {
                "id": "annual",
                "interval": "year",
                "label": "AuditMAL Pro Annual",
                "amount_cents": 7999,
                "display_price": "CA$79.99",
                "period_label": "/ year",
                "savings_label": "Save 26%",
                "available": bool(cfg["price_annual"]),
            },
        ],
    }


@app.get("/api/billing/status")
async def billing_status(
    request: Request,
    session_id: Optional[str] = Query(default=None),
    user: Dict[str, Any] = Depends(get_current_user),
):
    cfg = _stripe_cfg()
    billing_configured = bool(_stripe_sdk is not None and cfg["secret_key"])
    uid = int(user["id"])

    # If returning from Stripe Checkout with a session_id, verify ownership & sync fresh subscription state
    checkout_sync_state = None
    if session_id and session_id.startswith("cs_") and billing_configured:
        try:
            client = _get_stripe_client()
            sess = client.v1.checkout.sessions.retrieve(session_id)
            sess_ref = str(_stripe_obj_get(sess, "client_reference_id") or "")
            sess_md = _stripe_obj_get(sess, "metadata") or {}
            sess_uid = str(_stripe_obj_get(sess_md, "user_id") or sess_ref)
            sess_cust = _stripe_obj_get(sess, "customer")
            sess_cust_id = _stripe_obj_get(sess_cust, "id") if not isinstance(sess_cust, str) else sess_cust

            with user_db_conn() as conn:
                urow = conn.execute("SELECT stripe_customer_id FROM users WHERE id = ?", (uid,)).fetchone()
                owned_cust = urow[0] if urow else None
                if sess_uid != str(uid) and (not owned_cust or owned_cust != sess_cust_id):
                    raise HTTPException(status_code=403, detail="Checkout session does not belong to this account.")

                sess_status = str(_stripe_obj_get(sess, "status") or "").lower()
                payment_status = str(_stripe_obj_get(sess, "payment_status") or "").lower()
                sub_val = _stripe_obj_get(sess, "subscription")
                sub_id = _stripe_obj_get(sub_val, "id") if not isinstance(sub_val, str) else sub_val
                if sub_id:
                    fresh_sub = client.v1.subscriptions.retrieve(sub_id)
                    _apply_subscription_state_to_user(conn, uid, fresh_sub, customer_id=sess_cust_id)
                    conn.execute(
                        "UPDATE stripe_checkout_operations SET status = ?, updated_at = ? WHERE stripe_session_id = ?",
                        ("completed" if sess_status == "complete" else sess_status or "created", time.time(), session_id),
                    )
                checkout_sync_state = {
                    "session_id": session_id,
                    "status": sess_status,
                    "payment_status": payment_status,
                }
        except HTTPException:
            raise
        except Exception as exc:
            logger.warning("Checkout session status sync failed for user=%s: %s", uid, exc)

    with user_db_conn() as conn:
        row = conn.execute(
            """
            SELECT email, role, plan_tier, stripe_customer_id, stripe_subscription_id,
                   subscription_status, subscription_interval, current_period_end, cancel_at_period_end
            FROM users
            WHERE id = ?
            """,
            (uid,),
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="User not found")

    email, role, plan_tier, cust_id, sub_id, sub_status, sub_interval, period_end, cancel_at_end = row
    eff_role, eff_plan = _effective_entitlements(email, role, plan_tier)
    is_pro = eff_role == "admin" or eff_plan in ("PRO", "PRO_LIFETIME", "LIFETIME")
    return {
        "plan_tier": eff_plan,
        "is_pro": is_pro,
        "is_lifetime": eff_role == "admin" or eff_plan in ("PRO_LIFETIME", "LIFETIME"),
        "subscription_status": sub_status,
        "subscription_interval": sub_interval,
        "current_period_end": period_end,
        "cancel_at_period_end": bool(cancel_at_end),
        "has_stripe_customer": bool(cust_id),
        "has_subscription": bool(sub_id),
        "billing_configured": billing_configured,
        "checkout_sync": checkout_sync_state,
    }


@app.post("/api/billing/checkout")
async def billing_create_checkout(
    req: BillingCheckoutRequest,
    request: Request,
    user: Dict[str, Any] = Depends(get_current_user),
    _: None = Depends(verify_csrf),
):
    interval = (req.interval or "month").strip().lower()
    if interval not in ("month", "year"):
        raise HTTPException(status_code=400, detail="Billing interval must be 'month' or 'year'.")

    cfg = _stripe_cfg()
    price_id = cfg["price_monthly"] if interval == "month" else cfg["price_annual"]
    if not price_id:
        raise HTTPException(status_code=503, detail=f"Stripe price for '{interval}' plan is not configured.")

    uid = int(user["id"])
    with user_db_conn() as conn:
        row = conn.execute(
            """
            SELECT email, role, plan_tier, stripe_customer_id, stripe_subscription_id, subscription_status
            FROM users
            WHERE id = ?
            """,
            (uid,),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="User not found")
        email, role, plan_tier, cust_id, sub_id, sub_status = row
        eff_role, eff_plan = _effective_entitlements(email, role, plan_tier)
        if eff_role == "admin" or eff_plan in ("PRO_LIFETIME", "LIFETIME"):
            raise HTTPException(status_code=400, detail="Your account already has permanent Pro Lifetime access.")
        if sub_id and (sub_status or "").lower() in ("active", "trialing", "past_due"):
            raise HTTPException(
                status_code=409,
                detail="You already have an active subscription. Use Manage Billing to switch plans or update your card.",
            )

        raw_key = (req.client_request_key or "").strip()
        if raw_key:
            idempotency_key = f"chk-{uid}-{hashlib.sha256(f'{uid}:{interval}:{price_id}:{raw_key}'.encode()).hexdigest()[:32]}"
        else:
            bucket = int(time.time() // 30)
            idempotency_key = f"chk-{uid}-{interval}-{bucket}"

        existing_op = conn.execute(
            """
            SELECT stripe_session_id, checkout_url, status, plan_interval, price_id
            FROM stripe_checkout_operations
            WHERE idempotency_key = ? AND user_id = ?
            """,
            (idempotency_key, uid),
        ).fetchone()
        if existing_op and existing_op[1] and existing_op[2] in ("created", "completed"):
            return {
                "url": existing_op[1],
                "session_id": existing_op[0],
                "idempotency_key": idempotency_key,
                "reused": True,
            }

        now = time.time()
        if not existing_op:
            conn.execute(
                """
                INSERT INTO stripe_checkout_operations
                    (idempotency_key, user_id, plan_interval, price_id, status, created_at, updated_at)
                VALUES (?, ?, ?, ?, 'pending', ?, ?)
                """,
                (idempotency_key, uid, interval, price_id, now, now),
            )

    client = _get_stripe_client()

    # Ensure durable Stripe Customer exists and is persisted before creating Checkout Session
    if not cust_id:
        customer = client.v1.customers.create(
            params={
                "email": email,
                "metadata": {"user_id": str(uid), "app": "auditmal"},
            },
            options={"idempotency_key": f"auditmal-customer-{uid}"},
        )
        cust_id = str(_stripe_obj_get(customer, "id"))
        with user_db_conn() as conn:
            conn.execute(
                "UPDATE users SET stripe_customer_id = COALESCE(stripe_customer_id, ?) WHERE id = ?",
                (cust_id, uid),
            )

    base_url = _resolve_billing_base_url(request)
    try:
        session = client.v1.checkout.sessions.create(
            params={
                "mode": "subscription",
                "ui_mode": "hosted_page",
                "customer": cust_id,
                "client_reference_id": str(uid),
                "line_items": [{"price": price_id, "quantity": 1}],
                "allow_promotion_codes": True,
                "metadata": {"user_id": str(uid), "app": "auditmal", "plan_interval": interval},
                "subscription_data": {
                    "metadata": {"user_id": str(uid), "app": "auditmal", "plan_interval": interval},
                },
                "success_url": f"{base_url}/?billing=success&session_id={{CHECKOUT_SESSION_ID}}",
                "cancel_url": f"{base_url}/?billing=canceled",
            },
            options={"idempotency_key": idempotency_key},
        )
    except Exception as exc:
        logger.error("Stripe Checkout Session creation failed for user=%s: %s", uid, exc)
        with user_db_conn() as conn:
            conn.execute(
                "UPDATE stripe_checkout_operations SET status = 'failed', updated_at = ? WHERE idempotency_key = ?",
                (time.time(), idempotency_key),
            )
        raise HTTPException(status_code=502, detail="Could not start Stripe Checkout. Please try again.")

    sess_id = str(_stripe_obj_get(session, "id") or "")
    sess_url = str(_stripe_obj_get(session, "url") or "")
    with user_db_conn() as conn:
        conn.execute(
            """
            UPDATE stripe_checkout_operations
            SET stripe_session_id = ?, checkout_url = ?, status = 'created', updated_at = ?
            WHERE idempotency_key = ?
            """,
            (sess_id, sess_url, time.time(), idempotency_key),
        )
    return {
        "url": sess_url,
        "session_id": sess_id,
        "idempotency_key": idempotency_key,
        "reused": False,
    }


@app.post("/api/billing/portal")
async def billing_create_portal(
    request: Request,
    user: Dict[str, Any] = Depends(get_current_user),
    _: None = Depends(verify_csrf),
):
    uid = int(user["id"])
    with user_db_conn() as conn:
        row = conn.execute("SELECT stripe_customer_id FROM users WHERE id = ?", (uid,)).fetchone()
    cust_id = row[0] if row else None
    if not cust_id:
        raise HTTPException(status_code=400, detail="No Stripe billing profile exists for this account yet.")

    client = _get_stripe_client()
    cfg = _stripe_cfg()
    base_url = _resolve_billing_base_url(request)
    portal_params: Dict[str, Any] = {
        "customer": cust_id,
        "return_url": f"{base_url}/?billing=portal_return",
    }
    if cfg["portal_config_id"]:
        portal_params["configuration"] = cfg["portal_config_id"]

    try:
        portal_session = client.v1.billing_portal.sessions.create(params=portal_params)
    except Exception as exc:
        logger.error("Stripe Customer Portal creation failed for user=%s: %s", uid, exc)
        raise HTTPException(status_code=502, detail="Could not open Stripe Customer Portal.")

    return {"url": str(_stripe_obj_get(portal_session, "url") or "")}


@app.post("/api/webhooks/stripe")
async def stripe_webhook(request: Request):
    if _stripe_sdk is None:
        raise HTTPException(status_code=503, detail="Stripe SDK unavailable.")
    cfg = _stripe_cfg()
    webhook_secret = cfg["webhook_secret"]
    if not webhook_secret:
        raise HTTPException(status_code=503, detail="Stripe webhook secret is not configured.")

    raw_body = await request.body()
    sig_header = request.headers.get("stripe-signature", "")
    if not sig_header:
        raise HTTPException(status_code=400, detail="Missing Stripe-Signature header.")

    try:
        event = _stripe_sdk.Webhook.construct_event(raw_body, sig_header, webhook_secret)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid Stripe webhook payload.")
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid Stripe webhook signature.")

    event_id = str(_stripe_obj_get(event, "id") or "")
    event_type = str(_stripe_obj_get(event, "type") or "")
    data_obj = _stripe_obj_get(_stripe_obj_get(event, "data"), "object")

    if not event_id or not event_type:
        raise HTTPException(status_code=400, detail="Malformed Stripe event.")

    # Fast deduplication check before external Stripe retrieval
    with user_db_conn() as conn:
        seen = conn.execute("SELECT 1 FROM stripe_webhook_events WHERE event_id = ?", (event_id,)).fetchone()
        if seen:
            return {"received": True, "duplicate": True, "event_id": event_id}

    handled_types = {
        "checkout.session.completed",
        "invoice.paid",
        "invoice.payment_failed",
        "customer.subscription.created",
        "customer.subscription.updated",
        "customer.subscription.deleted",
    }

    if event_type not in handled_types:
        with user_db_conn() as conn:
            conn.execute(
                "INSERT INTO stripe_webhook_events (event_id, event_type, processed_at) VALUES (?, ?, ?)",
                (event_id, event_type, time.time()),
            )
        return {"received": True, "ignored": True, "event_type": event_type}

    client = _get_stripe_client()
    sub_id: Optional[str] = None
    cust_id: Optional[str] = None
    metadata_uid: Optional[str] = None
    client_ref_id: Optional[str] = None
    session_id_for_op: Optional[str] = None

    if event_type == "checkout.session.completed":
        session_id_for_op = _stripe_obj_get(data_obj, "id")
        sub_val = _stripe_obj_get(data_obj, "subscription")
        sub_id = _stripe_obj_get(sub_val, "id") if not isinstance(sub_val, str) else sub_val
        cust_val = _stripe_obj_get(data_obj, "customer")
        cust_id = _stripe_obj_get(cust_val, "id") if not isinstance(cust_val, str) else cust_val
        md = _stripe_obj_get(data_obj, "metadata") or {}
        metadata_uid = _stripe_obj_get(md, "user_id")
        client_ref_id = _stripe_obj_get(data_obj, "client_reference_id")
    elif event_type in ("invoice.paid", "invoice.payment_failed"):
        sub_val = _stripe_obj_get(data_obj, "subscription")
        if not sub_val:
            parent = _stripe_obj_get(data_obj, "parent")
            sub_details = _stripe_obj_get(parent, "subscription_details") if parent else None
            sub_val = _stripe_obj_get(sub_details, "subscription") if sub_details else None
        sub_id = _stripe_obj_get(sub_val, "id") if not isinstance(sub_val, str) else sub_val
        cust_val = _stripe_obj_get(data_obj, "customer")
        cust_id = _stripe_obj_get(cust_val, "id") if not isinstance(cust_val, str) else cust_val
        md = _stripe_obj_get(data_obj, "metadata") or {}
        metadata_uid = _stripe_obj_get(md, "user_id")
    elif event_type.startswith("customer.subscription."):
        sub_id = _stripe_obj_get(data_obj, "id")
        cust_val = _stripe_obj_get(data_obj, "customer")
        cust_id = _stripe_obj_get(cust_val, "id") if not isinstance(cust_val, str) else cust_val
        md = _stripe_obj_get(data_obj, "metadata") or {}
        metadata_uid = _stripe_obj_get(md, "user_id")

    # Retrieve fresh authoritative Subscription object from Stripe (prevents stale/out-of-order overwrites)
    fresh_sub = None
    if sub_id:
        fresh_sub = client.v1.subscriptions.retrieve(sub_id)
        sub_md = _stripe_obj_get(fresh_sub, "metadata") or {}
        if not metadata_uid:
            metadata_uid = _stripe_obj_get(sub_md, "user_id")
        if not cust_id:
            sc = _stripe_obj_get(fresh_sub, "customer")
            cust_id = _stripe_obj_get(sc, "id") if not isinstance(sc, str) else sc

    with user_db_conn() as conn:
        # Re-check deduplication inside transaction
        if conn.execute("SELECT 1 FROM stripe_webhook_events WHERE event_id = ?", (event_id,)).fetchone():
            return {"received": True, "duplicate": True, "event_id": event_id}

        uid = _find_user_id_for_stripe_event(
            conn,
            metadata_user_id=metadata_uid,
            client_reference_id=client_ref_id,
            customer_id=cust_id,
            subscription_id=sub_id,
        )
        if uid is None:
            # Record not ready yet (e.g. webhook arrived before checkout save completed) -> ask Stripe to retry
            raise HTTPException(status_code=500, detail="Matching user record not ready; retry webhook.")

        if fresh_sub is not None:
            _apply_subscription_state_to_user(conn, uid, fresh_sub, customer_id=cust_id)
        if session_id_for_op:
            conn.execute(
                "UPDATE stripe_checkout_operations SET status = 'completed', updated_at = ? WHERE stripe_session_id = ?",
                (time.time(), session_id_for_op),
            )
        conn.execute(
            "INSERT INTO stripe_webhook_events (event_id, event_type, processed_at) VALUES (?, ?, ?)",
            (event_id, event_type, time.time()),
        )

    return {"received": True, "event_id": event_id, "event_type": event_type}


@app.get("/api/health")
async def health():
    active_sources = []
    if ALPACA_API_KEY and ALPACA_API_SECRET:
        active_sources.append("Alpaca")
    if FINNHUB_API_KEY:
        active_sources.append("Finnhub")
    if MARKETAUX_API_KEY:
        active_sources.append("Marketaux")
    active_sources.append("SEC EDGAR")

    pg_active = _use_postgres()
    return {
        "status": "ok",
        "quarter": _current_quarter_key(),
        "data_sources": active_sources,
        "user_db": "postgresql" if pg_active else "sqlite",
        "user_db_persistent": pg_active,
        "auth_pepper_persistent": bool(os.getenv("AUTH_PEPPER", "").strip() or pg_active),
    }


@app.get("/api/health/tickerbot")
async def health_tickerbot():
    try:
        return await tb.health_check()
    except TickerbotError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)


async def _yahoo_v8_chart_fallback(sym: str, tf: str = "1Y") -> Dict[str, Any]:
    """Lightweight direct Yahoo v8 chart JSON fetch for commodities/futures & fallback charts."""
    cfg = {
        "1D": ("1d", "5m"),
        "5D": ("5d", "15m"),
        "1M": ("1mo", "1d"),
        "6M": ("6mo", "1d"),
        "YTD": ("ytd", "1d"),
        "1Y": ("1y", "1d"),
        "5Y": ("5y", "1wk"),
    }
    rng, interval = cfg.get(tf, ("1y", "1d"))
    headers = {"User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36"}
    for host in ("query1.finance.yahoo.com", "query2.finance.yahoo.com"):
        try:
            url = f"https://{host}/v8/finance/chart/{quote_plus(sym)}"
            resp = await _get_http_client().get(url, params={"range": rng, "interval": interval}, headers=headers, timeout=7.0)
            if resp.status_code != 200:
                continue
            payload = resp.json() or {}
            res_list = ((payload.get("chart") or {}).get("result")) or []
            if not res_list:
                continue
            r0 = res_list[0]
            meta = r0.get("meta") or {}
            timestamps = r0.get("timestamp") or []
            ind = ((r0.get("indicators") or {}).get("quote") or [{}])[0]
            opens = ind.get("open") or []
            highs = ind.get("high") or []
            lows = ind.get("low") or []
            closes = ind.get("close") or []
            vols = ind.get("volume") or []
            bars: List[Dict[str, Any]] = []
            fmt = "%Y-%m-%d %H:%M" if interval in ("5m", "15m") else "%Y-%m-%d"
            for i, ts in enumerate(timestamps):
                c_val = _safe_float(closes[i]) if i < len(closes) else None
                if c_val is None:
                    continue
                dt_str = datetime.datetime.fromtimestamp(int(ts), tz=datetime.timezone.utc).strftime(fmt)
                bars.append({
                    "t": dt_str,
                    "o": _safe_float(opens[i]) if i < len(opens) and _safe_float(opens[i]) is not None else c_val,
                    "h": _safe_float(highs[i]) if i < len(highs) and _safe_float(highs[i]) is not None else c_val,
                    "l": _safe_float(lows[i]) if i < len(lows) and _safe_float(lows[i]) is not None else c_val,
                    "c": c_val,
                    "v": _safe_float(vols[i]) if i < len(vols) and _safe_float(vols[i]) is not None else 0,
                })
            px = _safe_float(meta.get("regularMarketPrice")) or (bars[-1]["c"] if bars else None)
            prev = _safe_float(meta.get("chartPreviousClose")) or _safe_float(meta.get("previousClose")) or (bars[-2]["c"] if len(bars) >= 2 else px)
            chg = (px - prev) if (px is not None and prev is not None) else None
            chg_pct = ((chg / prev) * 100.0) if (chg is not None and prev) else None
            return {
                "company_name": meta.get("longName") or meta.get("shortName"),
                "exchange": meta.get("fullExchangeName") or meta.get("exchangeName"),
                "price": px,
                "previous_close": prev,
                "open": _safe_float(meta.get("regularMarketOpen")) or (bars[-1]["o"] if bars else None),
                "day_low": _safe_float(meta.get("regularMarketDayLow")) or (bars[-1]["l"] if bars else None),
                "day_high": _safe_float(meta.get("regularMarketDayHigh")) or (bars[-1]["h"] if bars else None),
                "fifty_two_week_low": _safe_float(meta.get("fiftyTwoWeekLow")) or (min(b["l"] for b in bars) if bars else None),
                "fifty_two_week_high": _safe_float(meta.get("fiftyTwoWeekHigh")) or (max(b["h"] for b in bars) if bars else None),
                "volume": _safe_float(meta.get("regularMarketVolume")) or (bars[-1]["v"] if bars else None),
                "day_change": chg,
                "change_1d_pct": chg_pct,
                "bars": bars,
            }
        except Exception as exc:
            logger.warning("Yahoo v8 chart fallback failed on %s for %s: %s", host, sym, exc)
    return {}


@app.get("/api/search")
async def search_stocks(q: str = Query(..., min_length=1)):
    comm_hits = _search_commodities(q)
    try:
        eq_hits = await tb.search_tickers(q)
    except TickerbotError:
        eq_hits = []
    seen = set()
    merged: List[Dict[str, Any]] = []
    for item in comm_hits + (eq_hits or []):
        t = str(item.get("ticker") or "").upper()
        if t and t not in seen:
            seen.add(t)
            merged.append(item)
    return {"results": merged[:15]}


@app.get("/api/discovery")
async def discovery_tab(cap: str = Query("large", pattern="^(large|mid|small)$")):
    where_map = {
        "large": "market_cap >= 10000000000",
        "mid": "market_cap >= 2000000000 AND market_cap < 10000000000",
        "small": "market_cap >= 300000000 AND market_cap < 2000000000",
    }
    try:
        return {"results": await tb.scan(where_map[cap], limit=24)}
    except TickerbotError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)


_CHART_MEM_CACHE: Dict[str, Tuple[float, List[Dict[str, Any]]]] = {}


@app.get("/api/stock/{ticker}/chart")
async def stock_chart(ticker: str, tf: str = Query("1Y", pattern="^(1D|5D|1M|6M|YTD|1Y|5Y)$")):
    sym = _validate_ticker(ticker)
    cache_key = f"{sym}:{tf}"
    ttl = 60.0 if tf in ("1D", "5D") else 300.0
    cached = _CHART_MEM_CACHE.get(cache_key)
    if cached and (time.time() - cached[0]) < ttl:
        return {"ticker": sym, "tf": tf, "bars": cached[1]}
    bars: List[Dict[str, Any]] = []
    if not _is_commodity_symbol(sym):
        bars = await _alpaca_chart_bars(sym, tf)
    if not bars:
        try:
            bars = await asyncio.wait_for(asyncio.to_thread(_yf_chart_bars, sym, tf), timeout=6.0)
        except Exception as exc:
            logger.warning("yfinance chart fallback timed out/failed for %s (%s): %s", sym, tf, exc)
            bars = []
    if not bars:
        yv8 = await _yahoo_v8_chart_fallback(sym, tf)
        bars = yv8.get("bars") or []
    if bars:
        if len(_CHART_MEM_CACHE) >= 500:
            oldest_key = min(_CHART_MEM_CACHE, key=lambda k: _CHART_MEM_CACHE[k][0])
            _CHART_MEM_CACHE.pop(oldest_key, None)
        _CHART_MEM_CACHE[cache_key] = (time.time(), bars)
    return {"ticker": sym, "tf": tf, "bars": bars}


async def _enrich_quote_with_official_apis(sym: str, quote_data: Dict[str, Any], skip_1y_bars: bool = False) -> Dict[str, Any]:
    """Fill missing quote, 52W range, profile, shares, and 36M avg price via Alpaca + Finnhub."""
    q = dict(quote_data or {})
    now = datetime.datetime.now(datetime.timezone.utc)

    async def _fetch_alpaca_bundle() -> Dict[str, Any]:
        if not ALPACA_API_KEY or not ALPACA_API_SECRET:
            return {}
        headers = {"APCA-API-KEY-ID": ALPACA_API_KEY, "APCA-API-SECRET-KEY": ALPACA_API_SECRET}
        res: Dict[str, Any] = {}
        try:
            client = _get_http_client()
            if True:
                alpaca_sym = _alpaca_symbol(sym)
                snap_url = f"https://data.alpaca.markets/v2/stocks/{quote_plus(alpaca_sym)}/snapshot"
                bars_url = f"https://data.alpaca.markets/v2/stocks/{quote_plus(alpaca_sym)}/bars"
                reqs = [
                    client.get(snap_url, params={"feed": "iex"}, headers=headers, timeout=8.0),
                    client.get(bars_url, params={
                        "timeframe": "1Month",
                        "start": (now - datetime.timedelta(days=1100)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "limit": 40,
                        "adjustment": "split",
                        "feed": "iex",
                    }, headers=headers, timeout=8.0),
                ]
                need_1y = (not skip_1y_bars) and ((not q.get("bars")) or (q.get("fifty_two_week_low") is None))
                if need_1y:
                    reqs.append(client.get(bars_url, params={
                        "timeframe": "1Day",
                        "start": (now - datetime.timedelta(days=370)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "limit": 300,
                        "adjustment": "split",
                        "feed": "iex",
                    }, headers=headers, timeout=8.0))
                responses = await asyncio.gather(*reqs, return_exceptions=True)
                if not isinstance(responses[0], Exception) and responses[0].status_code == 200:
                    snap = responses[0].json() or {}
                    daily = snap.get("dailyBar") or {}
                    prev = snap.get("prevDailyBar") or {}
                    latest = snap.get("latestTrade") or {}
                    res["price"] = _safe_float(latest.get("p") or daily.get("c"))
                    res["previous_close"] = _safe_float(prev.get("c"))
                    res["open"] = _safe_float(daily.get("o"))
                    res["day_low"] = _safe_float(daily.get("l"))
                    res["day_high"] = _safe_float(daily.get("h"))
                    res["volume"] = _safe_float(daily.get("v"))
                if not isinstance(responses[1], Exception) and responses[1].status_code == 200:
                    m_bars = responses[1].json().get("bars") or []
                    closes = [_safe_float(b.get("c")) for b in m_bars if _safe_float(b.get("c"))]
                    if closes:
                        res["avg_price_36m"] = sum(closes) / len(closes)
                if need_1y and len(responses) > 2 and not isinstance(responses[2], Exception) and responses[2].status_code == 200:
                    d_bars = responses[2].json().get("bars") or []
                    parsed = []
                    for b in d_bars:
                        c_val = _safe_float(b.get("c"))
                        ts = str(b.get("t") or "")[:10]
                        if c_val is not None and ts:
                            parsed.append({
                                "t": ts,
                                "o": _safe_float(b.get("o")) or c_val,
                                "h": _safe_float(b.get("h")) or c_val,
                                "l": _safe_float(b.get("l")) or c_val,
                                "c": c_val,
                                "v": _safe_float(b.get("v")) or 0,
                            })
                    if parsed:
                        res["bars"] = parsed
        except Exception as exc:
            logger.warning("Alpaca quote enrichment failed for %s: %s", sym, exc)
        return res

    async def _fetch_finnhub_bundle() -> Dict[str, Any]:
        if not FINNHUB_API_KEY:
            return {}
        res: Dict[str, Any] = {}
        try:
            client = _get_http_client()
            if True:
                reqs = [
                    client.get("https://finnhub.io/api/v1/stock/profile2", params={"symbol": sym, "token": FINNHUB_API_KEY}, timeout=8.0),
                    client.get("https://finnhub.io/api/v1/quote", params={"symbol": sym, "token": FINNHUB_API_KEY}, timeout=8.0),
                    client.get("https://finnhub.io/api/v1/stock/metric", params={"symbol": sym, "metric": "all", "token": FINNHUB_API_KEY}, timeout=8.0),
                ]
                responses = await asyncio.gather(*reqs, return_exceptions=True)
                if not isinstance(responses[0], Exception) and responses[0].status_code == 200:
                    prof = responses[0].json() or {}
                    if prof.get("name"):
                        res["company_name"] = prof.get("name")
                    if prof.get("exchange"):
                        res["exchange"] = prof.get("exchange")
                    if prof.get("finnhubIndustry"):
                        res["industry"] = prof.get("finnhubIndustry")
                        res["sector"] = prof.get("finnhubIndustry")
                    mc_m = _safe_float(prof.get("marketCapitalization"))
                    if mc_m and mc_m > 0:
                        res["market_cap_pit"] = mc_m * 1_000_000.0
                    sh_m = _safe_float(prof.get("shareOutstanding"))
                    if sh_m and sh_m > 0:
                        res["shares_outstanding"] = sh_m * 1_000_000.0
                if not isinstance(responses[1], Exception) and responses[1].status_code == 200:
                    fq = responses[1].json() or {}
                    if _safe_float(fq.get("c")):
                        res["price"] = _safe_float(fq.get("c"))
                        res["previous_close"] = _safe_float(fq.get("pc"))
                        res["open"] = _safe_float(fq.get("o"))
                        res["day_low"] = _safe_float(fq.get("l"))
                        res["day_high"] = _safe_float(fq.get("h"))
                        res["day_change"] = _safe_float(fq.get("d"))
                        res["change_1d_pct"] = _safe_float(fq.get("dp"))
                if not isinstance(responses[2], Exception) and responses[2].status_code == 200:
                    m = (responses[2].json() or {}).get("metric") or {}
                    res["fifty_two_week_low"] = _safe_float(m.get("52WeekLow"))
                    res["fifty_two_week_high"] = _safe_float(m.get("52WeekHigh"))
                    res["dividend_ttm"] = _safe_float(m.get("dividendPerShareAnnual"))
                    if not res.get("market_cap_pit") and _safe_float(m.get("marketCapitalization")):
                        res["market_cap_pit"] = _safe_float(m.get("marketCapitalization")) * 1_000_000.0
        except Exception as exc:
            logger.warning("Finnhub quote enrichment failed for %s: %s", sym, exc)
        return res

    needs_enrichment = any(
        q.get(k) is None for k in ("market_cap_36m", "market_cap_pit", "shares_outstanding", "open", "day_low", "fifty_two_week_low", "company_name")
    ) or not q.get("bars")
    if needs_enrichment:
        alp, fin = await asyncio.gather(_fetch_alpaca_bundle(), _fetch_finnhub_bundle())
        for src in (fin, alp):
            for k, v in src.items():
                if v is not None and (q.get(k) is None or (k == "bars" and not q.get("bars"))):
                    q[k] = v

    return _normalize_adr_quote_metrics(q)


def _normalize_adr_quote_metrics(q: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize USD 52W ranges and ADR share-ratio market cap metrics so foreign ADRs
    (e.g. TSM 5:1 ADR vs TWD ordinary shares) never get TWD 52W ranges or 5x inflated 36M caps."""
    bars = q.get("bars") or []
    if bars:
        last_b = bars[-1]
        if q.get("price") is None:
            q["price"] = _safe_float(last_b.get("c"))
        if q.get("previous_close") is None and len(bars) >= 2:
            q["previous_close"] = _safe_float(bars[-2].get("c"))
        if q.get("open") is None:
            q["open"] = _safe_float(last_b.get("o"))
        if q.get("day_low") is None:
            q["day_low"] = _safe_float(last_b.get("l"))
        if q.get("day_high") is None:
            q["day_high"] = _safe_float(last_b.get("h"))
        if q.get("volume") is None:
            q["volume"] = _safe_float(last_b.get("v"))

    px = _safe_float(q.get("price"))
    w52_lo = _safe_float(q.get("fifty_two_week_low"))
    w52_hi = _safe_float(q.get("fifty_two_week_high"))
    # Guard against Finnhub returning home-exchange currency (e.g. TWD for TSM) for 52W range
    if px and px > 0:
        bad_lo = w52_lo is not None and (w52_lo <= 0 or w52_lo > px * 1.35)
        bad_hi = w52_hi is not None and (w52_hi <= 0 or w52_hi < px * 0.65 or w52_hi > px * 5.0)
        if bad_lo or bad_hi or (w52_lo is not None and w52_hi is not None and w52_lo > w52_hi):
            q["fifty_two_week_low"] = None
            q["fifty_two_week_high"] = None

    if bars:
        lows = [_safe_float(b.get("l")) for b in bars if _safe_float(b.get("l")) is not None]
        highs = [_safe_float(b.get("h")) for b in bars if _safe_float(b.get("h")) is not None]
        if q.get("fifty_two_week_low") is None and lows:
            q["fifty_two_week_low"] = min(lows)
        if q.get("fifty_two_week_high") is None and highs:
            q["fifty_two_week_high"] = max(highs)

    if q.get("day_change") is None and q.get("price") is not None and q.get("previous_close") is not None:
        q["day_change"] = q["price"] - q["previous_close"]
    if q.get("change_1d_pct") is None and q.get("day_change") is not None and q.get("previous_close"):
        q["change_1d_pct"] = (q["day_change"] / q["previous_close"]) * 100.0

    shares = _safe_float(q.get("shares_outstanding"))
    mc_pit = _safe_float(q.get("market_cap_pit"))
    avg_36 = _safe_float(q.get("avg_price_36m"))

    # Normalize ADR ordinary shares (e.g. TSM 25.9B ordinary shares vs 5.18B ADR equivalents)
    eff_shares = shares
    if mc_pit and mc_pit > 0 and px and px > 0:
        implied_shares = mc_pit / px
        if not shares or (shares * px) > mc_pit * 1.5 or (shares * px) < mc_pit * 0.67:
            eff_shares = implied_shares
            q["shares_outstanding"] = implied_shares
    elif mc_pit is None and shares and px and px > 0:
        mc_pit = shares * px
        q["market_cap_pit"] = mc_pit

    if q.get("market_cap_36m") is None:
        if eff_shares and avg_36 and avg_36 > 0:
            q["market_cap_36m"] = eff_shares * avg_36
        elif mc_pit:
            q["market_cap_36m"] = mc_pit
    elif mc_pit and mc_pit > 0 and px and px > 0 and avg_36 and avg_36 > 0:
        expected_36m = (mc_pit / px) * avg_36
        if q["market_cap_36m"] > expected_36m * 1.5 or q["market_cap_36m"] < expected_36m * 0.67:
            q["market_cap_36m"] = expected_36m

    return q


_INFLIGHT_AUDITS: Dict[Tuple[str, bool], asyncio.Task] = {}


@app.get("/api/stock/{ticker}")
async def audit_stock(ticker: str, refresh: bool = Query(False), skip_chart: bool = Query(False)):
    sym = _validate_ticker(ticker)
    if refresh:
        now = time.time()
        last_ref = _REFRESH_LAST_TS.get(f"stock:{sym}", 0.0)
        if (now - last_ref) < _REFRESH_COOLDOWN_SEC:
            refresh = False
        else:
            if len(_REFRESH_LAST_TS) >= 1000:
                oldest_rk = min(_REFRESH_LAST_TS, key=_REFRESH_LAST_TS.get)
                _REFRESH_LAST_TS.pop(oldest_rk, None)
            _REFRESH_LAST_TS[f"stock:{sym}"] = now
    if not refresh:
        sf_key = (sym, bool(skip_chart))
        existing = _INFLIGHT_AUDITS.get(sf_key)
        if existing is not None and not existing.done():
            return await asyncio.shield(existing)
        task = asyncio.create_task(_audit_stock_impl(sym, False, skip_chart))
        _INFLIGHT_AUDITS[sf_key] = task
        try:
            return await asyncio.shield(task)
        finally:
            if _INFLIGHT_AUDITS.get(sf_key) is task:
                _INFLIGHT_AUDITS.pop(sf_key, None)
    return await _audit_stock_impl(sym, refresh, skip_chart)


async def _audit_stock_impl(sym: str, refresh: bool, skip_chart: bool):

    # 1. Live Quote & 36M Market Cap (cached 60s in SQLite unless refresh=true)
    prev_quote_cached = get_cached_quote(sym, ttl_sec=3600) if (refresh and skip_chart) else None
    quote_data = None if refresh else get_cached_quote(sym, ttl_sec=60)
    quote_cached = quote_data is not None

    # 2. Quarterly Audit (cached per quarter in SQLite unless refresh=true)
    audit_data = None if refresh else get_cached_audit(sym)
    audit_cached = audit_data is not None

    tb_row: Dict[str, Any] = {}
    if not audit_cached and tb.api_key:
        try:
            tb_row = await tb.get_ticker(sym)
        except TickerbotError:
            tb_row = {}

    # Dedicated fast path for exchange-traded commodity futures (e.g. GC=F, SI=F, CL=F)
    if _is_commodity_symbol(sym):
        if not quote_cached or quote_data.get("price") is None or (not skip_chart and not quote_data.get("bars")):
            seed_q = dict(quote_data or {})
            try:
                yf_q = await asyncio.wait_for(asyncio.to_thread(_yf_fetch_quote_and_36m, sym, False), timeout=6.0)
                for k, v in (yf_q or {}).items():
                    if v is not None and (seed_q.get(k) is None or (k == "bars" and not seed_q.get("bars"))):
                        seed_q[k] = v
            except Exception as exc:
                logger.warning("yfinance commodity fetch failed for %s: %s", sym, exc)
            if seed_q.get("price") is None or (not skip_chart and not seed_q.get("bars")):
                yv8 = await _yahoo_v8_chart_fallback(sym, "1Y")
                for k, v in (yv8 or {}).items():
                    if v is not None and (seed_q.get(k) is None or (k == "bars" and not seed_q.get("bars"))):
                        seed_q[k] = v
            quote_data = seed_q
            if quote_data.get("price") is not None or quote_data.get("bars"):
                save_cached_quote(sym, quote_data)

        meta = COMMODITY_CATALOG.get(sym)
        if not meta and quote_data.get("price") is None and not quote_data.get("company_name"):
            raise HTTPException(status_code=404, detail=f"Commodity symbol {sym} not found on Yahoo Finance")
        c_name = (meta or {}).get("name") or quote_data.get("company_name") or f"{sym} Futures"
        c_exch = (meta or {}).get("exchange") or quote_data.get("exchange") or "FUTURES"
        c_ind = (meta or {}).get("industry") or "Commodity Futures"
        underlying_halal = (meta or {}).get("underlying_halal", True)
        is_ribawi = (meta or {}).get("ribawi", False)
        alts = (meta or {}).get("alternatives") or "Spot physical delivery or 100% physically-backed Shariah-compliant funds"
        if underlying_halal:
            ribawi_note = " As a Ribawi precious metal (AAOIFI Standard 57), ownership must be spot and hand-to-hand (no deferred settlement)." if is_ribawi else ""
            c_desc = (
                f"{c_name} ({sym}) is an exchange-traded commodity futures contract on {c_exch}. "
                f"While the underlying physical commodity is permissible (Halal),{ribawi_note} standard futures contracts involve deferred settlement of both countervalues (Bay' al-Kali bil-Kali) and margin leverage, making the futures contract itself non-compliant under AAOIFI Standards 20 & 57. "
                f"Shariah-aligned alternatives: {alts}."
            )
            prohibited_svcs = [{
                "tier": "Tier 1",
                "rule": "Rule 1.1 / AAOIFI Std 20 & 57",
                "category": "Conventional Commodity Futures Contract",
                "severity": "HARD_FAIL",
                "detail": f"Deferred-settlement derivatives contract (Bay' al-Kali bil-Kali). Underlying physical commodity is Halal; consider {alts}.",
            }]
        else:
            c_desc = (
                f"{c_name} ({sym}) is an exchange-traded commodity futures contract on {c_exch}. "
                f"Both the underlying commodity (swine/pork) and the conventional futures contract structure are strictly prohibited (Haram) under AAOIFI Shariah Standards."
            )
            prohibited_svcs = [{
                "tier": "Tier 1",
                "rule": "Rule 1.2 / AAOIFI Std 20",
                "category": "Prohibited Commodity & Futures Contract",
                "severity": "HARD_FAIL",
                "detail": "Both the underlying asset (swine/pork) and the deferred futures contract are strictly prohibited (0% tolerance).",
            }]
        audit_data = {
            "ticker": sym,
            "company_name": c_name,
            "exchange": c_exch,
            "cik": None,
            "asset_type": "COMMODITY",
            "sector": "Commodities",
            "industry": c_ind,
            "sic_code": None,
            "sic_description": "Exchange-Traded Commodity Futures",
            "description": c_desc,
            "media_content_flag": None,
            "prohibited_services": prohibited_svcs,
            "total_revenue": None,
            "interest_income": 0.0,
            "total_debt": None,
            "total_assets": None,
            "operating_leases_excluded": 0.0,
            "cash_and_marketable": None,
            "shares_outstanding": None,
            "dividend_ttm": None,
            "sipri_match": False,
            "kinetic_dod_usd": 0.0,
            "dod_awards_usd": 0.0,
            "dod_ratio_pct": 0.0,
            "pac_disbursements_4yr_usd": 0.0,
            "pac_matched_entity": None,
            "pac_api_checked": False,
            "lda_flag": False,
            "lda_matched_entity": None,
            "lda_api_checked": False,
            "geopolitical_flag": None,
            "etf_holdings": None,
            "commodity_meta": await _build_commodity_spot_meta(meta or {}, quote_data.get("price"), c_exch, underlying_halal, is_ribawi, alts),
            "quarter": _current_quarter_key(),
        }
        return {
            **audit_data,
            "price": quote_data.get("price"),
            "previous_close": quote_data.get("previous_close"),
            "open": quote_data.get("open"),
            "day_low": quote_data.get("day_low"),
            "day_high": quote_data.get("day_high"),
            "fifty_two_week_low": quote_data.get("fifty_two_week_low"),
            "fifty_two_week_high": quote_data.get("fifty_two_week_high"),
            "volume": quote_data.get("volume"),
            "day_change": quote_data.get("day_change"),
            "change_1d_pct": quote_data.get("change_1d_pct"),
            "market_cap_pit": None,
            "market_cap_36m": None,
            "bars": quote_data.get("bars") or [],
            "quote_cached": quote_cached,
            "from_cache": False,
        }

    has_official_keys = bool((ALPACA_API_KEY and ALPACA_API_SECRET) or FINNHUB_API_KEY)
    yf_called = False
    if not quote_cached or quote_data.get("market_cap_36m") is None:
        seed_q = dict(quote_data or {})
        if skip_chart and prev_quote_cached and prev_quote_cached.get("bars"):
            seed_q["bars"] = prev_quote_cached["bars"]
        if has_official_keys:
            # Official cloud-safe APIs FIRST (Alpaca + Finnhub ~0.4s) so Yahoo Finance never blocks Render
            quote_data = await _enrich_quote_with_official_apis(sym, seed_q, skip_1y_bars=skip_chart)
            if quote_data.get("price") is None:
                yf_called = True
                try:
                    yf_q = await asyncio.wait_for(asyncio.to_thread(_yf_fetch_quote_and_36m, sym, not audit_cached), timeout=6.0)
                    for k, v in (yf_q or {}).items():
                        if v is not None and (quote_data.get(k) is None or (k == "bars" and not quote_data.get("bars"))):
                            quote_data[k] = v
                except Exception as exc:
                    logger.warning("yfinance fallback timed out/failed for %s: %s", sym, exc)
        else:
            yf_called = True
            try:
                quote_data = await asyncio.wait_for(asyncio.to_thread(_yf_fetch_quote_and_36m, sym, not audit_cached), timeout=8.0)
            except Exception as exc:
                logger.warning("yfinance primary timed out/failed for %s: %s", sym, exc)
                quote_data = quote_data or {}
            quote_data = await _enrich_quote_with_official_apis(sym, quote_data)
        if quote_data.get("price") is not None or quote_data.get("bars"):
            save_cached_quote(sym, quote_data)

    if not audit_cached:
        if not tb_row and not quote_data.get("company_name") and quote_data.get("price") is None:
            raise HTTPException(status_code=404, detail=f"Ticker {sym} not found on Tickerbot, Alpaca, Finnhub, or Yahoo Finance")

        holdings = None
        asset_type = tb_row.get("asset_type") or quote_data.get("asset_type") or "CS"
        if asset_type == "ETF":
            try:
                holdings = await tb.get_etf_holdings(sym)
            except TickerbotError:
                pass

        # Priority 1: USD-normalized yfinance statements -> Priority 2: Tickerbot -> Priority 3: SEC EDGAR XBRL
        total_revenue = quote_data.get("total_revenue") or tb_row.get("revenue_ttm") or tb_row.get("revenue_fy") or tb_row.get("revenues")
        tb_long_debt = tb_row.get("long_term_debt")
        tb_short_debt = tb_row.get("short_term_debt") or tb_row.get("debt_current")
        tb_debt = (tb_long_debt or 0.0) + (tb_short_debt or 0.0) if (tb_long_debt is not None and tb_short_debt is not None) else tb_row.get("total_debt")
        total_debt = quote_data.get("total_debt") if quote_data.get("total_debt") is not None else tb_debt
        cash_and_mkt = (
            quote_data.get("cash_and_marketable")
            if quote_data.get("cash_and_marketable") is not None
            else (tb_row.get("cash_and_short_term_investments") or tb_row.get("cash_on_hand") or tb_row.get("cash_and_equivalents"))
        )

        non_op = tb_row.get("nonoperating_income_loss")
        est_interest = quote_data.get("interest_income") if quote_data.get("interest_income") is not None else tb_row.get("interest_income")
        if est_interest is None and non_op is not None and non_op > 0:
            est_interest = non_op * 4

        cik = tb_row.get("cik") or await tb.resolve_cik_for_ticker(sym)
        # Run SEC EDGAR XBRL + Tier 3 (USAspending/FEC/LDA) concurrently to slash audit latency
        need_xbrl_interest = (est_interest is None or est_interest == 0.0) and ((cash_and_mkt or 0) > 50_000_000)
        need_xbrl_shares = (quote_data.get("shares_outstanding") is None or quote_data.get("market_cap_36m") is None)
        need_sec = total_revenue is None or total_debt is None or cash_and_mkt is None or need_xbrl_interest or need_xbrl_shares
        prelim_name = tb_row.get("name") or quote_data.get("company_name") or sym

        async def _empty_dict() -> Dict[str, Any]:
            return {}

        sec_data, tier3_data = await asyncio.gather(
            tb.fetch_sec_xbrl_fallback(cik) if need_sec else _empty_dict(),
            run_tier3_screen(
                sym,
                prelim_name,
                total_revenue,
                exchange=str(tb_row.get("exchange") or quote_data.get("exchange") or ""),
                country=str(quote_data.get("country") or ""),
            ),
        )

        operating_leases_excluded = 0.0
        if sec_data:
            if total_revenue is None:
                total_revenue = sec_data.get("total_revenue")
            if sec_data.get("short_term_debt") is not None or sec_data.get("long_term_debt") is not None:
                xbrl_debt = (sec_data.get("short_term_debt") or 0.0) + (sec_data.get("long_term_debt") or 0.0) + (sec_data.get("finance_leases") or 0.0)
                if total_debt is None or (sec_data.get("operating_leases") or 0.0) > 0:
                    total_debt = xbrl_debt
                    operating_leases_excluded = sec_data.get("operating_leases") or 0.0
            if cash_and_mkt is None and (sec_data.get("cash") is not None or sec_data.get("short_term_investments") is not None):
                cash_and_mkt = (sec_data.get("cash") or 0.0) + (sec_data.get("short_term_investments") or 0.0)
            if (est_interest is None or est_interest == 0.0) and sec_data.get("interest_income") is not None:
                est_interest = sec_data.get("interest_income")
            if quote_data.get("shares_outstanding") is None and sec_data.get("shares_outstanding"):
                quote_data["shares_outstanding"] = sec_data["shares_outstanding"]
                _normalize_adr_quote_metrics(quote_data)
                save_cached_quote(sym, quote_data)

        # Foreign/ADR fallback: if SEC EDGAR XBRL lacked financials and we skipped yfinance, try a 6s-capped fetch
        total_assets = sec_data.get("total_assets") or quote_data.get("total_assets") or tb_row.get("total_assets")
        if (total_revenue is None or total_debt is None or cash_and_mkt is None or total_assets is None) and not yf_called:
            try:
                yf_fin = await asyncio.wait_for(asyncio.to_thread(_yf_fetch_quote_and_36m, sym, True), timeout=6.0)
                if total_revenue is None:
                    total_revenue = yf_fin.get("total_revenue")
                if total_debt is None:
                    total_debt = yf_fin.get("total_debt")
                if cash_and_mkt is None:
                    cash_and_mkt = yf_fin.get("cash_and_marketable")
                if total_assets is None:
                    total_assets = yf_fin.get("total_assets")
                if (est_interest is None or est_interest == 0.0) and yf_fin.get("interest_income") is not None:
                    est_interest = yf_fin.get("interest_income")
            except Exception as exc:
                logger.warning("yfinance foreign financials fallback timed out/failed for %s: %s", sym, exc)

        if est_interest is None:
            est_interest = 0.0

        # Recompute DoD ratio now that SEC EDGAR total_revenue is resolved
        if total_revenue and total_revenue > 0 and tier3_data.get("dod_awards_usd", 0) > 0:
            tier3_data["dod_ratio_pct"] = round((tier3_data["dod_awards_usd"] / total_revenue) * 100, 3)

        sec_entity = sec_data.get("entity_name")
        if sec_entity and sec_entity.isupper():
            sec_entity = sec_entity.title()
        company_name = tb_row.get("name") or quote_data.get("company_name") or sec_entity or sym
        sector_val = tb_row.get("sector") or quote_data.get("sector")
        industry_val = tb_row.get("industry") or tb_row.get("sic_description") or quote_data.get("industry")
        desc_val = tb_row.get("description") or quote_data.get("description")
        media_flag = _evaluate_media_content_flag(sym, company_name, sector_val, industry_val, desc_val)
        mkt_cap_36m_est = quote_data.get("market_cap_36m") or quote_data.get("market_cap_pit") or tb_row.get("market_cap")
        prohibited_services = _detect_prohibited_services(
            sym=sym,
            company_name=company_name,
            sector=sector_val,
            industry=industry_val,
            sic_code=tb_row.get("sic_code"),
            sic_description=tb_row.get("sic_description"),
            description=desc_val,
            asset_type=asset_type,
            media_flag=media_flag,
            tier3_data=tier3_data,
            total_revenue=total_revenue,
            interest_income=est_interest,
            total_debt=total_debt,
            cash_and_mkt=cash_and_mkt,
            mkt_cap_36m=mkt_cap_36m_est,
            total_assets=total_assets,
        )

        audit_data = {
            "ticker": sym,
            "company_name": company_name,
            "exchange": tb_row.get("exchange") or quote_data.get("exchange") or "US",
            "cik": cik,
            "asset_type": asset_type,
            "sector": sector_val,
            "industry": industry_val,
            "sic_code": tb_row.get("sic_code"),
            "sic_description": tb_row.get("sic_description"),
            "description": desc_val,
            "media_content_flag": media_flag,
            "prohibited_services": prohibited_services,
            "total_revenue": total_revenue,
            "interest_income": est_interest,
            "total_debt": total_debt,
            "total_assets": total_assets,
            "operating_leases_excluded": operating_leases_excluded,
            "cash_and_marketable": cash_and_mkt,
            "shares_outstanding": tb_row.get("shares_outstanding") or tb_row.get("weighted_shares_outstanding") or quote_data.get("shares_outstanding") or sec_data.get("shares_outstanding"),
            "dividend_ttm": tb_row.get("dividend_ttm") or quote_data.get("dividend_ttm"),
            "sipri_match": tier3_data["sipri_match"],
            "kinetic_dod_usd": tier3_data["kinetic_dod_usd"],
            "dod_awards_usd": tier3_data["dod_awards_usd"],
            "dod_ratio_pct": tier3_data["dod_ratio_pct"],
            "pac_disbursements_4yr_usd": tier3_data["pac_disbursements_4yr_usd"],
            "pac_matched_entity": tier3_data["pac_matched_entity"],
            "pac_api_checked": tier3_data["pac_api_checked"],
            "lda_flag": tier3_data["lda_flag"],
            "lda_matched_entity": tier3_data["lda_matched_entity"],
            "lda_api_checked": tier3_data["lda_api_checked"],
            "geopolitical_flag": tier3_data["geopolitical_flag"],
            "ethics_borderline_reason": tier3_data.get("ethics_borderline_reason"),
            "etf_holdings": holdings,
            "quarter": _current_quarter_key(),
        }
        save_cached_audit(sym, audit_data)

    # Merge live 60s quote + quarterly audit (with SEC shares fallback if market cap still missing)
    shares_fallback = quote_data.get("shares_outstanding") or audit_data.get("shares_outstanding")
    if not shares_fallback and quote_data.get("market_cap_36m") is None and audit_data.get("cik"):
        sec_sh = (await tb.fetch_sec_xbrl_fallback(audit_data.get("cik"))).get("shares_outstanding")
        if sec_sh:
            shares_fallback = sec_sh
    mkt_cap_pit = quote_data.get("market_cap_pit") or tb_row.get("market_cap") or (shares_fallback * quote_data["price"] if shares_fallback and quote_data.get("price") else None)
    avg_px_36 = quote_data.get("avg_price_36m") or quote_data.get("price")
    mkt_cap_36m = quote_data.get("market_cap_36m") or (shares_fallback * avg_px_36 if shares_fallback and avg_px_36 else mkt_cap_pit)

    if not audit_data.get("ethics_borderline_reason") and sym in ETHICS_BORDERLINE_ADVISORIES:
        audit_data["ethics_borderline_reason"] = ETHICS_BORDERLINE_ADVISORIES[sym]
    if not audit_data.get("geopolitical_flag"):
        resolved_geo = _resolve_geopolitical_flag(
            sym,
            company_name=str(audit_data.get("company_name") or quote_data.get("company_name") or ""),
            exchange=str(audit_data.get("exchange") or quote_data.get("exchange") or ""),
            country=str(audit_data.get("country") or quote_data.get("country") or ""),
        )
        if resolved_geo:
            audit_data["geopolitical_flag"] = resolved_geo
            svcs = list(audit_data.get("prohibited_services") or [])
            if not any(s.get("tier") == "Tier 3" and s.get("severity") == "HARD_FAIL" for s in svcs):
                svcs.append({
                    "category": "Conflict-Zone Surveillance / Geopolitical Exclusion",
                    "severity": "HARD_FAIL",
                    "tier": "Tier 3",
                    "rule": "Rule 3.1b / Geopolitical",
                    "detail": f"{resolved_geo.get('source', 'Geopolitical Screen')}: {resolved_geo.get('summary', '')}",
                })
                audit_data["prohibited_services"] = svcs

    return {
        **audit_data,
        "price": quote_data.get("price"),
        "previous_close": quote_data.get("previous_close"),
        "open": quote_data.get("open"),
        "day_low": quote_data.get("day_low"),
        "day_high": quote_data.get("day_high"),
        "fifty_two_week_low": quote_data.get("fifty_two_week_low"),
        "fifty_two_week_high": quote_data.get("fifty_two_week_high"),
        "volume": quote_data.get("volume"),
        "day_change": quote_data.get("day_change"),
        "change_1d_pct": quote_data.get("change_1d_pct"),
        "market_cap_pit": mkt_cap_pit,
        "market_cap_36m": mkt_cap_36m,
        "bars": quote_data.get("bars") or [],
        "quote_cached": quote_cached,
        "from_cache": audit_cached,
    }


class ReviewRequest(BaseModel):
    ticker: str
    company_name: str
    sector: str
    industry: Optional[str] = None
    description: Optional[str] = None
    policy_mode: str = "STRICT"
    overall_status: str
    total_score: Optional[float] = None
    impure_revenue_pct: Optional[float] = None
    debt_ratio_pct: Optional[float] = None
    cash_ratio_pct: Optional[float] = None
    dod_ratio_pct: float = 0.0
    sipri_match: bool = False
    kinetic_dod_usd: float = 0.0
    pac_disbursements_4yr_usd: float = 0.0
    pac_api_checked: bool = False
    lda_flag: bool = False
    lda_api_checked: bool = False
    geopolitical_reason: Optional[str] = None
    ethics_borderline_reason: Optional[str] = None
    hard_gate_reasons: List[str] = []


def _scan_whitepaper_text_flags(req: ReviewRequest) -> Dict[str, Optional[str]]:
    text = f"{req.company_name} | {req.sector} | {req.industry or ''} | {req.description or ''}".lower()
    t1_borderline = None
    if _GAMBLING_PORTRAYAL_RE.search(text):
        t1_borderline = "Tier 1 Borderline Audit: Portrayals of gambling, simulated casinos, or loot-box wagering in business description."

    t1_rules = [
        (r"\b(commercial bank|regional bank|consumer lending|mortgage lending|credit card issuing|investment banking|brokerage|conventional insurance|reinsurance|property and casualty insurance|life insurance)\b", "Tier 1 Rule 1.2: Conventional Riba-based banking or commercial insurance in business description."),
        (r"\b(brewery|breweries|distillery|distilleries|winery|wineries|alcoholic beverage|beer|wine|spirits|liquor)\b", "Tier 1 Rule 1.2: Alcohol / Khamr production or distribution in business description."),
        (r"\b(sportsbook|lottery|lotteries|igaming|real-money gambling|online casino|land-based casino|casino resort|pari-mutuel)\b", "Tier 1 Rule 1.2: Real-money gambling / Maysir operations in business description."),
        (r"\b(tobacco|cigarette|cigarettes|e-cigarette|vaping|recreational cannabis|marijuana)\b", "Tier 1 Rule 1.2: Tobacco, vaping, or recreational cannabis in business description."),
        (r"\b(pork|swine|hog farming)\b", "Tier 1 Rule 1.2: Swine / non-halal meat operations in business description."),
        (r"\b(adult entertainment|pornography|adult club|strip club|explicit sexual|erotic|prostitution|brothel|escort service|onlyfans)\b", "Tier 1 Rule 1.2: Adult media / explicit sexual content in business description."),
    ]
    t1_flag = None
    for pat, msg in t1_rules:
        if re.search(pat, text):
            t1_flag = msg
            break
    if not t1_flag and not t1_borderline and re.search(r"\b(casino|casinos|gambling|betting|wagering)\b", text):
        t1_flag = "Tier 1 Rule 1.2: Gambling / Maysir operations in business description."

    media_entry = _evaluate_media_content_flag(req.ticker.upper(), req.company_name, req.sector, req.industry, req.description)
    if media_entry:
        if media_entry["type"] == "HARD_FAIL" and not t1_flag:
            t1_flag = media_entry["reason"]
        elif media_entry["type"] == "BORDERLINE" and not t1_borderline:
            t1_borderline = media_entry["reason"]

    t3_rules = [
        (r"\b(missiles|munitions|ordnance|ammunition|armored vehicle|fighter jet|combat aircraft|military drone|weapons system|defense contractor|nuclear weapons)\b", "Tier 3 Rule 3.1a: Kinetic weapons / defense systems in business description (0% tolerance)."),
        (r"\b(occupied territories|west bank settlement|military targeting|biometric surveillance)\b", "Tier 3 Geopolitical Screen: Conflict-zone surveillance or settlement complicity."),
    ]
    t3_flag = None
    for pat, msg in t3_rules:
        if re.search(pat, text):
            t3_flag = msg
            break
    return {"t1_flag": t1_flag, "t1_borderline": t1_borderline, "t3_flag": t3_flag}


def _deterministic_review_dict(req: ReviewRequest, provider: str = "DETERMINISTIC_TEMPLATE_FALLBACK") -> Dict[str, Any]:
    text_flags = _scan_whitepaper_text_flags(req)
    t1_qual_flag = text_flags["t1_flag"]
    t1_borderline_flag = None if t1_qual_flag else text_flags["t1_borderline"]
    ai_geo_flag = req.geopolitical_reason or text_flags["t3_flag"]

    hard_fail_t3 = bool(
        req.sipri_match
        or req.kinetic_dod_usd > 0
        or req.dod_ratio_pct >= 1.0
        or req.pac_disbursements_4yr_usd > 0
        or req.lda_flag
        or ai_geo_flag
    )
    t3_borderline_flag = None if hard_fail_t3 else (req.ethics_borderline_reason or ETHICS_BORDERLINE_ADVISORIES.get(req.ticker.upper()))
    if hard_fail_t3:
        defense_score = 0.0
        pac_geo_score = 0.0
        ethics_score = 0.0
        t3_status = "FAIL"
    elif t3_borderline_flag:
        defense_score = None
        pac_geo_score = None
        ethics_score = None
        t3_status = "DOUBTFUL"
    else:
        defense_score = round(max(0.0, 15.0 - req.dod_ratio_pct * 15.0), 1)
        pac_geo_score = 15.0
        ethics_score = round(defense_score + pac_geo_score, 1)
        t3_status = "PASS"

    if (req.overall_status == "DOUBTFUL_AUDIT_REQUIRED" or t1_borderline_flag or t3_borderline_flag) and not t1_qual_flag and not hard_fail_t3:
        borderline_msg = t1_borderline_flag or t3_borderline_flag
        summary_msg = (
            f"{req.company_name} ({req.ticker}) is flagged for manual review: {borderline_msg.rstrip('.')}."
            if borderline_msg
            else f"{req.company_name} ({req.ticker}) cannot be fully scored right now because some of its required balance-sheet or revenue figures are missing from the latest filings, so it is flagged for manual review."
        )
        return {
            "summaryText": summary_msg,
            "tier1Verdict": t1_borderline_flag or (f"{req.impure_revenue_pct:.2f}% impure" if req.impure_revenue_pct is not None else "Pending XBRL verification"),
            "tier2Verdict": "Missing balance-sheet fields" if req.debt_ratio_pct is None else f"{req.debt_ratio_pct:.2f}% debt | {req.cash_ratio_pct:.2f}% cash",
            "tier3Verdict": t3_borderline_flag or f"DoD {req.dod_ratio_pct:.2f}% | Geo: {'Flagged' if ai_geo_flag else 'Clear'}",
            "ethicsScore": ethics_score,
            "defenseScore": defense_score,
            "pacGeoScore": pac_geo_score,
            "tier3Status": t3_status,
            "ethicsHardGate": hard_fail_t3,
            "aiGeopoliticalFlag": ai_geo_flag,
            "tier1QualitativeFlag": t1_qual_flag,
            "tier1BorderlineFlag": t1_borderline_flag,
            "tier3BorderlineFlag": t3_borderline_flag,
            "provider": provider,
            "cached": False,
        }

    t1_failed = bool(t1_qual_flag) or any("Tier 1" in r for r in req.hard_gate_reasons)
    t1_reason = (t1_qual_flag or "its primary business or non-permissible revenue exceeds the 5% Shariah limit").rstrip(".")
    if t1_failed:
        t1_txt = f"{req.company_name} ({req.ticker}) does not pass the core business screen because of {t1_reason}."
    elif req.impure_revenue_pct is not None:
        t1_txt = f"{req.company_name} ({req.ticker}) operates in a permissible {req.sector} business, with {req.impure_revenue_pct:.2f}% of revenue coming from interest or incidental non-permissible sources (under the 5% limit)."
    else:
        t1_txt = f"{req.company_name} ({req.ticker}) operates in {req.sector}, though its exact interest-income breakdown is still pending verification."

    if req.debt_ratio_pct is not None and req.cash_ratio_pct is not None:
        if req.debt_ratio_pct < 30.0 and req.cash_ratio_pct < 30.0:
            t2_txt = f"Its balance sheet is healthy, with debt at {req.debt_ratio_pct:.2f}% and cash reserves at {req.cash_ratio_pct:.2f}% of its 36-month average market cap (both below the 30% cap)."
        else:
            t2_txt = f"However, its balance sheet breaches the 30% Shariah cap, with debt at {req.debt_ratio_pct:.2f}% and cash reserves at {req.cash_ratio_pct:.2f}% of its 36-month average market cap."
    else:
        t2_txt = "Balance-sheet debt and cash ratios could not be verified from the available filing data."

    if req.hard_gate_reasons or hard_fail_t3 or t1_failed:
        reason_str = (ai_geo_flag or t1_qual_flag or (req.hard_gate_reasons[0] if req.hard_gate_reasons else "a whitepaper hard-gate rule")).rstrip(".")
        t3_txt = f"Because of {reason_str}, the stock is marked non-compliant with a score of 0 out of 100."
    else:
        t3_txt = f"It also clears the ethical and geopolitical screen ({ethics_score:.1f}/30), giving it an overall compliance score of {(req.total_score or 0):.1f} out of 100."

    return {
        "summaryText": f"{t1_txt} {t2_txt} {t3_txt}",
        "tier1Verdict": t1_qual_flag or (f"{req.impure_revenue_pct:.2f}% impure" if req.impure_revenue_pct is not None else "N/A"),
        "tier2Verdict": f"{req.debt_ratio_pct:.2f}% debt | {req.cash_ratio_pct:.2f}% cash" if req.debt_ratio_pct is not None else "N/A",
        "tier3Verdict": ai_geo_flag or f"Ethics {ethics_score:.1f}/30 (DoD {req.dod_ratio_pct:.2f}%)",
        "ethicsScore": ethics_score,
        "defenseScore": defense_score,
        "pacGeoScore": pac_geo_score,
        "tier3Status": t3_status,
        "ethicsHardGate": hard_fail_t3,
        "aiGeopoliticalFlag": ai_geo_flag,
        "tier1QualitativeFlag": t1_qual_flag,
        "tier1BorderlineFlag": t1_borderline_flag,
        "provider": provider,
        "cached": False,
    }


def _resolve_ai_provider() -> str:
    if AI_PROVIDER in ("gemini", "ollama"):
        return AI_PROVIDER
    return "gemini" if GEMINI_API_KEY else "ollama"


def _parse_ai_review_payload(parsed: Dict[str, Any], req: ReviewRequest, provider_label: str) -> Optional[Dict[str, Any]]:
    if not isinstance(parsed, dict) or not isinstance(parsed.get("summaryText"), str) or len(parsed["summaryText"].strip()) <= 20:
        return None
    det = _deterministic_review_dict(req, provider=provider_label)

    ai_geo = parsed.get("aiGeopoliticalFlag")
    ai_geo_clean = ai_geo.strip() if isinstance(ai_geo, str) and ai_geo.strip() and ai_geo.strip().lower() not in ("null", "none", "n/a", "clear") else None
    t1_qual = parsed.get("tier1QualitativeFlag")
    t1_qual_clean = t1_qual.strip() if isinstance(t1_qual, str) and t1_qual.strip() and t1_qual.strip().lower() not in ("null", "none", "n/a", "clear") else None
    t1_border = parsed.get("tier1BorderlineFlag")
    t1_border_clean = t1_border.strip() if isinstance(t1_border, str) and t1_border.strip() and t1_border.strip().lower() not in ("null", "none", "n/a", "clear") else None

    # Combine deterministic flags with AI-detected flags (deterministic hard gates can never be softened)
    final_geo_flag = det["aiGeopoliticalFlag"] or ai_geo_clean
    final_t1_flag = det["tier1QualitativeFlag"] or t1_qual_clean
    final_t1_borderline = None if final_t1_flag else (det.get("tier1BorderlineFlag") or t1_border_clean)
    hard_gate = bool(det["ethicsHardGate"] or parsed.get("ethicsHardGate") or final_geo_flag)
    final_t3_borderline = None if hard_gate else det.get("tier3BorderlineFlag")

    if hard_gate:
        defense_score = 0.0
        pac_geo_score = 0.0
        ethics_score = 0.0
        t3_status = "FAIL"
    elif final_t3_borderline:
        defense_score = None
        pac_geo_score = None
        ethics_score = None
        t3_status = "DOUBTFUL"
    else:
        raw_def = _safe_float(parsed.get("defenseScore"))
        raw_pac = _safe_float(parsed.get("pacGeoScore"))
        raw_eth = _safe_float(parsed.get("ethicsScore"))
        defense_score = round(max(0.0, min(15.0, raw_def if raw_def is not None else det["defenseScore"])), 1)
        pac_geo_score = round(max(0.0, min(15.0, raw_pac if raw_pac is not None else det["pacGeoScore"])), 1)
        combined_eth = round(defense_score + pac_geo_score, 1)
        chosen_eth = raw_eth if (raw_eth is not None and raw_eth > 0) else (combined_eth if combined_eth > 0 else det["ethicsScore"])
        ethics_score = round(max(0.0, min(30.0, chosen_eth)), 1)
        t3_status = "PASS"

    return {
        "summaryText": parsed["summaryText"].strip(),
        "tier1Verdict": str(parsed.get("tier1Verdict") or det["tier1Verdict"]),
        "tier2Verdict": str(parsed.get("tier2Verdict") or det["tier2Verdict"]),
        "tier3Verdict": str(parsed.get("tier3Verdict") or det["tier3Verdict"]),
        "ethicsScore": ethics_score,
        "defenseScore": defense_score,
        "pacGeoScore": pac_geo_score,
        "tier3Status": t3_status,
        "ethicsHardGate": hard_gate,
        "aiGeopoliticalFlag": final_geo_flag,
        "tier1QualitativeFlag": final_t1_flag,
        "tier1BorderlineFlag": final_t1_borderline,
        "tier3BorderlineFlag": final_t3_borderline,
        "provider": provider_label,
        "cached": False,
    }


def _build_ai_stock_context(auth_stock: Dict[str, Any], sym: str, policy_mode: str = "STRICT") -> Dict[str, Any]:
    """Build a grounded, non-null context dict for /api/review and /api/ask from the flat
    audit_stock() payload, including explicit CLEAR statuses so LLMs never mistake
    'no violation found' (None) for missing data."""
    stock = auth_stock if isinstance(auth_stock, dict) else {}
    snap = _evaluate_holding_snapshot(stock, policy_mode=policy_mode) if stock else {}
    geo_flag = stock.get("geopolitical_flag") if isinstance(stock.get("geopolitical_flag"), dict) else _resolve_geopolitical_flag(
        sym,
        company_name=str(stock.get("company_name") or stock.get("name") or ""),
        exchange=str(stock.get("exchange") or ""),
        country=str(stock.get("country") or ""),
    )
    geo_summary = str((geo_flag or {}).get("summary") or stock.get("geopolitical_reason") or "").strip()[:320]
    geo_strict_only = bool(geo_flag and str(geo_flag.get("mode") or "ALL").upper() == "STRICT")

    sipri_match = bool(stock.get("sipri_match", False))
    kinetic_dod = float(stock.get("kinetic_dod_usd") or 0.0)
    dod_ratio = round(float(stock.get("dod_ratio_pct") or 0.0), 3)
    dod_awards = float(stock.get("dod_awards_usd") or 0.0)
    pac_usd = float(stock.get("pac_disbursements_4yr_usd") or 0.0)
    lda_flag = bool(stock.get("lda_flag", False))

    if sipri_match or kinetic_dod > 0:
        defense_status = f"FLAGGED — SIPRI Top 100 match={sipri_match}, kinetic DoD=${kinetic_dod:,.0f}"
    elif dod_ratio >= 1.0:
        defense_status = f"FLAGGED — Dual-use DoD obligations {dod_ratio:.2f}% (${dod_awards:,.0f}) exceed 1.00% cap"
    else:
        defense_status = f"CLEAR — Not on SIPRI Top 100; $0 kinetic DoD; {dod_ratio:.2f}% dual-use DoD (<1.00% cap)"

    if pac_usd > 0 or lda_flag:
        pac_status = f"FLAGGED — 4-year flagged PAC=${pac_usd:,.0f}, flagged lobbying={lda_flag}"
    else:
        pac_status = "CLEAR — $0 flagged 4-year PAC disbursements; no flagged lobbying"

    if geo_summary:
        if geo_strict_only and policy_mode == "STANDARD":
            geo_status = f"STRICT-ONLY NOTE (passes Standard Mode) — {geo_summary}"
        else:
            geo_status = f"FLAGGED — {geo_summary}"
    else:
        geo_status = "CLEAR — No Rule 3.1c sovereign R&D/capex, occupation surveillance, or conflict-zone violation detected"

    total_debt = stock.get("total_debt")
    total_assets = stock.get("total_assets")
    debt_to_assets_pct = (
        round((total_debt / total_assets) * 100.0, 2)
        if (total_debt is not None and total_assets and total_assets > 0)
        else None
    )
    impure_pct = snap.get("impure_revenue_pct")
    debt_pct = snap.get("debt_ratio_pct")
    cash_pct = snap.get("cash_ratio_pct")
    overall_status = snap.get("status")
    t1_score = round(15.0 + max(0.0, 20.0 * (1.0 - impure_pct / 5.0)), 1) if (impure_pct is not None and impure_pct < 5.0) else (0.0 if impure_pct is not None else None)
    t2_score = round(17.5 * (1.0 - debt_pct / 30.0) + 17.5 * (1.0 - cash_pct / 30.0), 1) if (debt_pct is not None and cash_pct is not None and debt_pct < 30.0 and cash_pct < 30.0) else (0.0 if (debt_pct is not None or cash_pct is not None) else None)
    t3_borderline = stock.get("ethics_borderline_reason") or ETHICS_BORDERLINE_ADVISORIES.get(sym)
    if t3_borderline and not (sipri_match or kinetic_dod > 0 or dod_ratio >= 1.0):
        defense_status = f"MANUAL REVIEW (Ethics N/A) — {t3_borderline}"
    t3_failed = bool(sipri_match or kinetic_dod > 0 or dod_ratio >= 1.0 or pac_usd > 0 or lda_flag or (geo_summary and (policy_mode == "STRICT" or not geo_strict_only)))
    t3_score = 0.0 if t3_failed else (None if t3_borderline else round(max(0.0, 30.0 - dod_ratio * 15.0 - (8.0 if (geo_summary and geo_strict_only and policy_mode == "STANDARD") else 0.0)), 1))
    if overall_status == "NON_COMPLIANT":
        total_score = 0.0
    elif overall_status in ("COMPLIANT", "COMPLIANT_WITH_PURIFICATION", "COMPLIANT_WITH_VOLATILITY_WARNING") and t1_score is not None and t2_score is not None and t3_score is not None:
        total_score = round(min(100.0, t1_score + t2_score + t3_score), 1)
    else:
        total_score = None

    return {
        "ticker": sym,
        "company_name": str(stock.get("company_name") or stock.get("name") or sym)[:160],
        "sector": str(stock.get("sector") or "")[:100],
        "industry": str(stock.get("industry") or "")[:100],
        "policy_mode": policy_mode,
        "price": stock.get("price"),
        "quarter": stock.get("quarter"),
        "overall_status": overall_status,
        "total_score": total_score,
        "business_score_out_of_35": t1_score,
        "balance_sheet_score_out_of_35": t2_score,
        "ethics_score_out_of_30": t3_score,
        "impure_revenue_pct": impure_pct,
        "debt_ratio_pct": debt_pct,
        "debt_to_assets_pct": debt_to_assets_pct,
        "cash_ratio_pct": cash_pct,
        "operating_leases_excluded_usd": float(stock.get("operating_leases_excluded") or 0.0),
        "dod_ratio_pct": dod_ratio,
        "dod_awards_usd": dod_awards,
        "sipri_match": sipri_match,
        "kinetic_dod_usd": kinetic_dod,
        "pac_disbursements_4yr_usd": pac_usd,
        "lda_flag": lda_flag,
        "geopolitical_reason": geo_summary or None,
        "strict_only_flag": geo_strict_only,
        "defense_and_sipri_status": defense_status,
        "pac_and_lda_status": pac_status,
        "rule_3_1c_and_geopolitical_status": geo_status,
        "description": str(stock.get("description") or "")[:550],
    }


@app.post("/api/review")
async def generate_analyst_review(
    req: ReviewRequest,
    refresh: bool = Query(False),
    _: None = Depends(verify_csrf),
):
    sym = _validate_ticker(req.ticker)
    policy_mode = "STANDARD" if str(req.policy_mode or "").upper() == "STANDARD" else "STRICT"
    overall_status = re.sub(r"[^A-Z0-9_]", "", str(req.overall_status or "UNKNOWN").upper())[:40] or "UNKNOWN"

    if refresh:
        now = time.time()
        last_ref = _REFRESH_LAST_TS.get(f"review:{sym}:{policy_mode}", 0.0)
        if (now - last_ref) < _REFRESH_COOLDOWN_SEC:
            refresh = False
        else:
            if len(_REFRESH_LAST_TS) >= 1000:
                oldest_rk = min(_REFRESH_LAST_TS, key=_REFRESH_LAST_TS.get)
                _REFRESH_LAST_TS.pop(oldest_rk, None)
            _REFRESH_LAST_TS[f"review:{sym}:{policy_mode}"] = now

    cache_key = f"{sym}_{policy_mode}_{overall_status}_{_current_quarter_key()}_{CACHE_VERSION}"
    cached = None if refresh else get_cached_review(cache_key)
    if cached:
        return cached

    # Ground prompt context in authoritative server-side audited data rather than
    # trusting client-supplied descriptions or compliance flags (prevents cache poisoning).
    try:
        auth_stock = await audit_stock(sym, refresh=False, skip_chart=True)
    except Exception:
        auth_stock = {}

    compact_context = _build_ai_stock_context(auth_stock, sym, policy_mode)
    compact_context["overall_status"] = overall_status
    if req.total_score is not None:
        compact_context["total_score"] = req.total_score
    if compact_context.get("impure_revenue_pct") is None and req.impure_revenue_pct is not None:
        compact_context["impure_revenue_pct"] = req.impure_revenue_pct
    if compact_context.get("debt_ratio_pct") is None and req.debt_ratio_pct is not None:
        compact_context["debt_ratio_pct"] = req.debt_ratio_pct
    if compact_context.get("cash_ratio_pct") is None and req.cash_ratio_pct is not None:
        compact_context["cash_ratio_pct"] = req.cash_ratio_pct
    if compact_context.get("dod_ratio_pct") is None and req.dod_ratio_pct is not None:
        compact_context["dod_ratio_pct"] = req.dod_ratio_pct
    compact_context["hard_gate_reasons"] = [str(r)[:200] for r in (req.hard_gate_reasons or [])[:6]]

    prompt = (
        "You are AuditMAL, an Islamic & Ethical Equity Screening Analyst enforcing the Shariah & Ethical Equity Screening Methodology Whitepaper (v2.0).\n"
        "Evaluate the company in DATA strictly against the whitepaper, inspecting BOTH the business description AND the company's known flagship products, franchises, and content catalog:\n"
        "- Tier 1 Hard Fail (0% core tolerance -> tier1QualitativeFlag): Set tier1QualitativeFlag to a concise factual reason if the company or its flagship products/franchises involve explicit adult media, pornography, strip clubs, prostitution, graphic sexual themes (e.g. Grand Theft Auto / Rockstar), conventional banking/lending, commercial insurance, alcohol, REAL-MONEY gambling/casinos/sportsbooks, tobacco/vaping/cannabis, pork, or kinetic weapons; otherwise null. Do NOT set tier1QualitativeFlag for simulated gambling, loot boxes, or in-game casino minigames.\n"
        "- Tier 1 Borderline Content (tier1BorderlineFlag): Set tier1BorderlineFlag to a concise factual reason if the company's products feature portrayals of gambling, simulated casinos, casino minigames, loot boxes, gacha mechanics, or virtual wagering WITHOUT real-money payouts or explicit adult media; otherwise null.\n"
        "- Tier 3 Ethics & Geopolitical Score (0 to 30 total = defenseScore 0-15 + pacGeoScore 0-15):\n"
        "  * Rule 3.1a: 0% tolerance for kinetic weapons/munitions/SIPRI arms producers (sets ethicsHardGate=true, ethicsScore=0).\n"
        "  * Rule 3.1b: <1.0% cap for dual-use military cloud/AI/surveillance; if conflict-zone surveillance/occupation complicity (e.g. Project Nimbus, occupied territory settlements, UFLPA forced labor) or anti-Islamic PAC/lobbying (Rule 3.2) applies, set ethicsHardGate=true, ethicsScore=0, and set aiGeopoliticalFlag to a concise factual reason.\n"
        "  * Otherwise score defenseScore (0-15) and pacGeoScore (0-15) objectively and set aiGeopoliticalFlag=null.\n"
        "- Write summaryText as 2–3 clear, natural sentences in plain, everyday English explaining what the company does, whether it passes, fails, or is borderline under Shariah/ethical screening and why, using ONLY the exact numbers in DATA (avoid robotic shorthand like 'Tier 1/2/3' or code-like brackets).\n"
        'Return ONLY valid JSON with exact keys: "summaryText", "tier1Verdict", "tier2Verdict", "tier3Verdict", "ethicsScore", "defenseScore", "pacGeoScore", "tier3Status", "ethicsHardGate", "aiGeopoliticalFlag", "tier1QualitativeFlag", "tier1BorderlineFlag".\n\n'
        f"DATA:\n{json.dumps(compact_context)}"
    )

    raw_text, provider_label = await _call_llm_text(prompt, json_mode=True, temperature=0.1, retries=2)
    if raw_text:
        try:
            cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw_text, flags=re.S).strip() if raw_text.startswith("```") else raw_text
            m_json = re.search(r"\{.*\}", cleaned, flags=re.S)
            parsed_json = json.loads(m_json.group(0) if m_json else cleaned)
            result = _parse_ai_review_payload(parsed_json, req, provider_label)
            if result:
                save_cached_review(cache_key, result)
                return result
        except Exception as exc:
            logger.warning("LLM review JSON parse failed (%s): %s", provider_label, exc)

    return _deterministic_review_dict(req, provider="AUDITMAL ENGINE")


async def _call_llm_text(
    prompt: str,
    json_mode: bool = False,
    temperature: float = 0.2,
    max_tokens: Optional[int] = None,
    retries: int = 1,
) -> Tuple[Optional[str], str]:
    provider_choice = _resolve_ai_provider()
    client = _get_http_client()
    if provider_choice == "gemini" and GEMINI_API_KEY:
        deprecated = {"gemini-2.5-flash", "gemini-2.5-flash-lite"}
        models = list(dict.fromkeys(m for m in (GEMINI_MODEL, "gemini-3.5-flash-lite", "gemini-3.8-flash") if m and m not in deprecated))
        gen_cfg: Dict[str, Any] = {"temperature": temperature}
        if json_mode:
            gen_cfg["responseMimeType"] = "application/json"
        if max_tokens:
            gen_cfg["maxOutputTokens"] = max_tokens
        for model_name in models:
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent"
            for attempt in range(retries):
                try:
                    resp = await client.post(
                        url,
                        headers={"x-goog-api-key": GEMINI_API_KEY},
                        json={"contents": [{"parts": [{"text": prompt}]}], "generationConfig": gen_cfg},
                        timeout=20.0,
                    )
                    if resp.status_code == 200:
                        cands = resp.json().get("candidates") or []
                        if cands:
                            return cands[0]["content"]["parts"][0]["text"].strip(), f"GEMINI ({model_name})"
                        break
                    if resp.status_code in (429, 500, 503) and attempt + 1 < retries:
                        await asyncio.sleep(1.0)
                        continue
                    logger.warning("Gemini model %s returned HTTP %s: %s", model_name, resp.status_code, resp.text[:200])
                    break
                except Exception as exc:
                    logger.warning("Gemini model %s attempt %d failed (%s).", model_name, attempt + 1, exc)
                    if attempt + 1 < retries:
                        await asyncio.sleep(0.8)
    if provider_choice == "ollama" or not GEMINI_API_KEY:
        try:
            body: Dict[str, Any] = {"model": OLLAMA_MODEL, "prompt": prompt, "stream": False}
            if json_mode:
                body["format"] = "json"
            resp = await client.post(OLLAMA_URL, json=body, timeout=15.0)
            if resp.status_code == 200:
                txt = (resp.json().get("response") or "").strip()
                if txt:
                    return txt, f"OLLAMA_LOCAL ({OLLAMA_MODEL})" if json_mode else f"OLLAMA ({OLLAMA_MODEL})"
        except Exception as exc:
            logger.info("Ollama unavailable (%s); using deterministic grounded fallback.", exc)
    return None, "AUDITMAL ENGINE"


ASK_FREE_DAILY_LIMIT = max(1, int(os.getenv("ASK_FREE_DAILY_LIMIT", "3")))


class AskRequest(BaseModel):
    ticker: str
    policy_mode: str = "STRICT"
    question: str
    history: List[Dict[str, str]] = []


def _ask_quota_key(request: Request) -> str:
    user = _resolve_user_from_request(request)
    if user:
        return f"user:{user['id']}"
    return f"ip:{_get_client_ip(request)}"


def _ask_day_key() -> str:
    return time.strftime("%Y-%m-%d", time.gmtime())


def _get_ask_quota(request: Request) -> Dict[str, Any]:
    user = _resolve_user_from_request(request)
    qkey = f"user:{user['id']}" if user else f"ip:{_get_client_ip(request)}"
    dkey = _ask_day_key()
    used = 0
    try:
        with user_db_conn() as conn:
            row = conn.execute(
                "SELECT COUNT(*) FROM chat_usage WHERE quota_key = ? AND day_key = ?",
                (qkey, dkey),
            ).fetchone()
            used = int(row[0]) if row else 0
    except Exception as exc:
        logger.warning("chat_usage quota read failed: %s", exc)
    if user and (user.get("is_pro") or user.get("is_admin")):
        return {
            "limit": 0,
            "used": used,
            "remaining": 999999,
            "plan": user.get("plan_tier") or "PRO_LIFETIME",
            "unlimited": True,
        }
    remaining = max(0, ASK_FREE_DAILY_LIMIT - used)
    return {
        "limit": ASK_FREE_DAILY_LIMIT,
        "used": used,
        "remaining": remaining,
        "plan": "FREE",
        "unlimited": False,
    }


def _record_ask_usage(request: Request, ticker: str) -> Dict[str, Any]:
    qkey = _ask_quota_key(request)
    dkey = _ask_day_key()
    try:
        with user_db_conn() as conn:
            conn.execute(
                "INSERT INTO chat_usage (quota_key, day_key, ticker, created_at) VALUES (?, ?, ?, ?)",
                (qkey, dkey, ticker, time.time()),
            )
    except Exception as exc:
        logger.warning("chat_usage insert failed: %s", exc)
    return _get_ask_quota(request)


def _deterministic_ask_reply(ctx: Dict[str, Any], question: str) -> str:
    sym = ctx.get("ticker", "")
    name = ctx.get("company_name") or sym
    mode = ctx.get("policy_mode", "STRICT")
    imp = ctx.get("impure_revenue_pct")
    debt = ctx.get("debt_ratio_pct")
    cash = ctx.get("cash_ratio_pct")
    dod = ctx.get("dod_ratio_pct")
    pac = ctx.get("pac_disbursements_4yr_usd") or 0.0
    geo = ctx.get("geopolitical_reason")
    q_low = (question or "").lower()
    if "tathir" in q_low or "purif" in q_low or "dividend" in q_low:
        ratio = float(imp or 0.0)
        per_1k = round(1000.0 * (ratio / 100.0), 2)
        return (
            f"{name} ({sym}) currently shows an audited impure/interest revenue ratio of {ratio:.2f}% (cap: <5.00%). "
            f"Under the Dividend-Proportional Tathir formula (Dividends × Impure Revenue %), $1,000 in annual dividends "
            f"requires donating ${per_1k:.2f} to charity to cleanse the impure portion."
        )
    parts = [
        f"In {mode} Mode, {name} ({sym}) reports {float(imp or 0.0):.2f}% impure/interest revenue (cap <5.00%), "
        f"{float(debt or 0.0):.2f}% interest-bearing debt to 36-month average market cap (cap <30.00%, excluding ASC 842 operating leases), "
        f"and {float(cash or 0.0):.2f}% cash/marketable securities ratio (cap <30.00%)."
    ]
    parts.append(
        f"On Tier 3 ethics, dual-use DoD contracts stand at {float(dod or 0.0):.2f}% of revenue (cap <1.00%), "
        f"4-year flagged PAC disbursements are ${float(pac):,.0f}, and SIPRI Top 100 match is {'Yes' if ctx.get('sipri_match') else 'No'}."
    )
    if geo:
        parts.append(f"Geopolitical / Rule 3.1c note: {geo}")
    return " ".join(parts)


@app.get("/api/ask/quota")
async def ask_auditmal_quota(request: Request):
    return _get_ask_quota(request)


@app.post("/api/ask")
async def ask_auditmal_chat(
    req: AskRequest,
    request: Request,
    _: None = Depends(verify_csrf),
):
    sym = _validate_ticker(req.ticker)
    policy_mode = "STANDARD" if str(req.policy_mode or "").upper() == "STANDARD" else "STRICT"
    question = (req.question or "").strip()[:500]
    if len(question) < 2:
        raise HTTPException(status_code=400, detail="Please enter a question (at least 2 characters).")

    quota = _get_ask_quota(request)
    if not quota.get("unlimited") and quota["remaining"] <= 0:
        raise HTTPException(
            status_code=429,
            detail=f"Daily free preview limit reached ({quota['limit']}/{quota['limit']}). AuditMAL Pro unlocks unlimited analyst Q&A.",
        )

    try:
        auth_stock = await audit_stock(sym, refresh=False, skip_chart=True)
    except Exception:
        auth_stock = {}

    compact_ctx = _build_ai_stock_context(auth_stock, sym, policy_mode)

    history_lines = []
    for turn in (req.history or [])[-6:]:
        if not isinstance(turn, dict):
            continue
        role = "User" if str(turn.get("role", "")).lower() == "user" else "AuditMAL"
        txt = str(turn.get("text") or "").strip()[:400]
        if txt:
            history_lines.append(f"{role}: {txt}")
    history_block = "\n".join(history_lines)

    prompt = (
        "You are Ask AuditMAL, a grounded Shariah & Ethical Equity Screening analyst speaking directly with an investor about ONE audited stock.\n"
        "Rules:\n"
        "1. Ground every metric, ratio, dollar figure, and compliance status strictly in the authoritative DATA below and AuditMAL Whitepaper v2.0 (Business/Tier 1 <5% impure revenue, Balance Sheet/Tier 2 <30% debt & cash vs 36M avg market cap excluding ASC 842 operating leases as Ijarah plus Strict <33% Debt/Assets, Ethics/Tier 3 0% SIPRI/kinetic/PAC/occupation surveillance & <1% dual-use DoD, Strict Mode Rule 3.1c sovereign R&D >=10% or >$100M capex, Tathir = Dividends * Impure Revenue %).\n"
        "2. Never confuse a 'CLEAR' screening status with missing data: when defense_and_sipri_status, pac_and_lda_status, or rule_3_1c_and_geopolitical_status starts with 'CLEAR', state clearly that the company passed that screen with no violations found.\n"
        "3. Never fabricate numbers or cite unverified filings. Only say a figure is unavailable if that specific numeric metric is actually null.\n"
        "4. Write in clean, natural plain text (3–5 sentences or short dash bullets). Do NOT use markdown **bold** asterisks or raw JSON tokens like 'null' or 'false'.\n"
        "5. Never give buy/sell investment advice or issue a personal religious fatwa.\n\n"
        f"AUTHORITATIVE DATA:\n{json.dumps(compact_ctx)}\n\n"
        + (f"RECENT CONVERSATION:\n{history_block}\n\n" if history_block else "")
        + f"USER QUESTION: {question}\n\nANSWER:"
    )

    answer_text, used_provider = await _call_llm_text(prompt, json_mode=False, temperature=0.25, max_tokens=450, retries=1)
    if not answer_text:
        answer_text = _deterministic_ask_reply(compact_ctx, question)

    updated_quota = _record_ask_usage(request, sym)
    return {
        "answer": answer_text,
        "provider": used_provider,
        "ticker": sym,
        "policy_mode": policy_mode,
        "quota": updated_quota,
    }



# ---------------------------------------------------------------------------
# Portfolio Holdings Tracking, Live P&L & Combined Tathir Purification
# ---------------------------------------------------------------------------
class HoldingUpsertRequest(BaseModel):
    ticker: str
    shares: float
    avg_cost: float
    dividends_received: float = 0.0


_SERVER_PROHIBITED_RE = re.compile(
    r"\b(bank|bancorp|bancshares|banking|credit union|credit services|mortgage finance|"
    r"investment banking|brokerage|capital markets|asset management|financial services|"
    r"insurance|reinsurance|breweries|brewers|distillers|winery|wineries|liquor|spirits|"
    r"casino|casinos|gambling|sportsbook|lottery|igaming|wagering|tobacco|cigarette|vaping|"
    r"cannabis|marijuana|aerospace & defense|defense contractor|munitions|ordnance|swine|pork)\b",
    re.I,
)


def _evaluate_holding_snapshot(stock: Dict[str, Any], policy_mode: str = "STRICT") -> Dict[str, Any]:
    rev = stock.get("total_revenue")
    int_inc = stock.get("interest_income") or 0.0
    dod_usd = stock.get("dod_awards_usd") or 0.0
    dod_ratio = stock.get("dod_ratio_pct") or 0.0
    impure_num = int_inc + (dod_usd if dod_usd > 0 and dod_ratio < 1.0 else 0.0)
    impure_pct = round((impure_num / rev) * 100.0, 2) if (rev and rev > 0) else None

    mc36 = stock.get("market_cap_36m") or stock.get("market_cap_pit")
    debt = stock.get("total_debt")
    cash = stock.get("cash_and_marketable")
    total_assets = stock.get("total_assets")
    debt_pct = round((debt / mc36) * 100.0, 2) if (mc36 and mc36 > 0 and debt is not None) else None
    cash_pct = round((cash / mc36) * 100.0, 2) if (mc36 and mc36 > 0 and cash is not None) else None
    debt_to_assets_pct = round((debt / total_assets) * 100.0, 2) if (total_assets and total_assets > 0 and debt is not None) else None

    haystack = " | ".join(
        str(stock.get(k) or "")
        for k in ("company_name", "sector", "industry", "sic_description")
    )
    media_flag = stock.get("media_content_flag") or _evaluate_media_content_flag(
        str(stock.get("ticker") or "").upper(),
        stock.get("company_name"),
        stock.get("sector"),
        stock.get("industry"),
        stock.get("description"),
    )
    prohibited_svcs = stock.get("prohibited_services") or []
    t1_registry_hard_fail = any(s.get("tier") == "Tier 1" and s.get("severity") == "HARD_FAIL" for s in prohibited_svcs)
    t1_registry_borderline = any(s.get("tier") == "Tier 1" and s.get("severity") == "BORDERLINE" for s in prohibited_svcs)
    prohibited_sector = (
        bool(_SERVER_PROHIBITED_RE.search(haystack))
        or stock.get("asset_type") == "PFD"
        or (media_flag is not None and media_flag.get("type") == "HARD_FAIL")
        or t1_registry_hard_fail
    )

    geo_flag = stock.get("geopolitical_flag") or _resolve_geopolitical_flag(
        str(stock.get("ticker") or ""),
        company_name=str(stock.get("company_name") or stock.get("name") or ""),
        exchange=str(stock.get("exchange") or ""),
        country=str(stock.get("country") or ""),
    )
    geo_triggers = bool(geo_flag and (policy_mode == "STRICT" or geo_flag.get("mode", "ALL") != "STRICT"))
    t3_fail = bool(
        geo_triggers
        or stock.get("sipri_match")
        or (stock.get("kinetic_dod_usd") or 0.0) > 0
        or dod_ratio >= 1.0
        or (stock.get("pac_disbursements_4yr_usd") or 0.0) > 0
        or stock.get("lda_flag")
    )
    t1_fail = prohibited_sector or (impure_pct is not None and impure_pct >= 5.0)
    t2_fail = (
        (debt_pct is not None and debt_pct >= 30.0)
        or (cash_pct is not None and cash_pct >= 30.0)
        or (policy_mode == "STRICT" and debt_to_assets_pct is not None and debt_to_assets_pct >= 33.0)
    )
    t3_registry_borderline = any(s.get("tier") == "Tier 3" and s.get("severity") == "BORDERLINE" for s in prohibited_svcs)
    is_borderline_t1 = (media_flag is not None and media_flag.get("type") == "BORDERLINE") or t1_registry_borderline
    is_borderline_t3 = bool(stock.get("ethics_borderline_reason") or ETHICS_BORDERLINE_ADVISORIES.get(str(stock.get("ticker") or "").upper())) or t3_registry_borderline

    if t1_fail or t2_fail or t3_fail:
        status = "NON_COMPLIANT"
    elif is_borderline_t1 or is_borderline_t3 or impure_pct is None or debt_pct is None or cash_pct is None:
        status = "DOUBTFUL_AUDIT_REQUIRED"
    elif impure_pct > 0:
        status = "COMPLIANT_WITH_PURIFICATION"
    else:
        status = "COMPLIANT"

    return {
        "status": status,
        "impure_revenue_pct": impure_pct,
        "debt_ratio_pct": debt_pct,
        "cash_ratio_pct": cash_pct,
    }


async def _build_portfolio_summary(user_id: int) -> Dict[str, Any]:
    with user_db_conn() as conn:
        rows = conn.execute(
            "SELECT ticker, shares, avg_cost, dividends_received, updated_at "
            "FROM portfolio_holdings WHERE user_id = ? ORDER BY ticker ASC",
            (user_id,),
        ).fetchall()

    async def _lookup_holding(row: Tuple[Any, ...]) -> Dict[str, Any]:
        ticker, shares, avg_cost, dividends_received, updated_at = row
        sym = ticker.upper()
        try:
            stock = await audit_stock(sym, refresh=False, skip_chart=True)
        except Exception as exc:
            logger.warning("Portfolio lookup failed for %s: %s", sym, exc)
            stock = {"ticker": sym, "company_name": sym, "price": avg_cost}
        price = _safe_float(stock.get("price")) or avg_cost
        market_value = round(shares * price, 2)
        cost_basis = round(shares * avg_cost, 2)
        pnl = round(market_value - cost_basis, 2)
        snap = _evaluate_holding_snapshot(stock)
        impure_pct = snap["impure_revenue_pct"]
        return {
            "ticker": sym,
            "company_name": stock.get("company_name") or sym,
            "shares": shares,
            "avg_cost": avg_cost,
            "current_price": price,
            "market_value": market_value,
            "cost_basis": cost_basis,
            "unrealized_pnl": pnl,
            "unrealized_pnl_pct": round((pnl / cost_basis) * 100.0, 2) if cost_basis > 0 else 0.0,
            "dividends_received": dividends_received,
            "impure_revenue_pct": impure_pct,
            "tathir_due": round(dividends_received * ((impure_pct or 0.0) / 100.0), 2),
            "compliance_status": snap["status"],
            "updated_at": updated_at,
        }

    holdings_out = list(await asyncio.gather(*[_lookup_holding(r) for r in rows])) if rows else []
    total_value = round(sum(h["market_value"] for h in holdings_out), 2)
    total_cost = round(sum(h["cost_basis"] for h in holdings_out), 2)
    total_pnl = round(total_value - total_cost, 2)
    compliant_value = sum(h["market_value"] for h in holdings_out if h["compliance_status"].startswith("COMPLIANT"))
    return {
        "holdings": holdings_out,
        "summary": {
            "count": len(holdings_out),
            "total_value": total_value,
            "total_cost": total_cost,
            "total_pnl": total_pnl,
            "total_pnl_pct": round((total_pnl / total_cost) * 100.0, 2) if total_cost > 0 else 0.0,
            "compliant_weight_pct": round((compliant_value / total_value) * 100.0, 1) if total_value > 0 else 0.0,
            "total_dividends_received": round(sum(h["dividends_received"] for h in holdings_out), 2),
            "total_tathir_due": round(sum(h["tathir_due"] for h in holdings_out), 2),
        },
    }


@app.get("/api/portfolio")
async def get_portfolio(user: Dict[str, Any] = Depends(get_current_user)):
    return await _build_portfolio_summary(user["id"])


@app.post("/api/portfolio/holdings")
async def upsert_portfolio_holding(
    req: HoldingUpsertRequest,
    user: Dict[str, Any] = Depends(get_current_user),
    _: None = Depends(verify_csrf),
):
    sym = req.ticker.strip().upper()
    if not sym:
        raise HTTPException(status_code=400, detail="Ticker symbol is required")
    if req.shares <= 0 or req.avg_cost < 0 or req.dividends_received < 0:
        raise HTTPException(status_code=400, detail="Shares must be > 0 and cost/dividends >= 0")

    with user_db_conn() as conn:
        conn.execute(
            """
            INSERT INTO portfolio_holdings (user_id, ticker, shares, avg_cost, dividends_received, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(user_id, ticker) DO UPDATE SET
                shares = excluded.shares,
                avg_cost = excluded.avg_cost,
                dividends_received = excluded.dividends_received,
                updated_at = excluded.updated_at
            """,
            (user["id"], sym, req.shares, req.avg_cost, req.dividends_received, time.time()),
        )
    return await _build_portfolio_summary(user["id"])


@app.delete("/api/portfolio/holdings/{ticker}")
async def delete_portfolio_holding(
    ticker: str,
    user: Dict[str, Any] = Depends(get_current_user),
    _: None = Depends(verify_csrf),
):
    sym = ticker.strip().upper()
    with user_db_conn() as conn:
        conn.execute(
            "DELETE FROM portfolio_holdings WHERE user_id = ? AND ticker = ?",
            (user["id"], sym),
        )
    return await _build_portfolio_summary(user["id"])


APPROVED_CANDIDATES_STRICT = ["HIMS", "AMD", "SMCI", "ACLS", "TSM", "ENPH", "SNPS", "CDNS"]
APPROVED_CANDIDATES_STANDARD = ["AMD", "TSM", "NVDA", "AAPL", "HIMS", "SMCI", "ACLS", "ENPH"]


_APPROVED_CACHE: Dict[str, Tuple[float, Dict[str, Any]]] = {}
_APPROVED_CACHE_TTL = 300.0


@app.get("/api/approved")
async def get_approved_stocks(mode: str = Query("STRICT", pattern="^(STRICT|STANDARD)$")):
    now = time.time()
    cached = _APPROVED_CACHE.get(mode)
    if cached and (now - cached[0] < _APPROVED_CACHE_TTL):
        return cached[1]
    candidates = APPROVED_CANDIDATES_STANDARD if mode == "STANDARD" else APPROVED_CANDIDATES_STRICT

    async def _screen_one(sym: str) -> Optional[Dict[str, Any]]:
        try:
            stock = await audit_stock(sym, refresh=False, skip_chart=True)
        except Exception as exc:
            logger.warning("Approved list lookup failed for %s: %s", sym, exc)
            return None
        snap = _evaluate_holding_snapshot(stock, policy_mode=mode)
        if not snap["status"].startswith("COMPLIANT"):
            return None
        impure_pct = snap["impure_revenue_pct"] or 0.0
        debt_pct = snap["debt_ratio_pct"] or 0.0
        cash_pct = snap["cash_ratio_pct"] or 0.0
        dod_ratio = stock.get("dod_ratio_pct") or 0.0
        t1_score = 15.0 + max(0.0, 20.0 * (1.0 - impure_pct / 5.0))
        t2_score = 17.5 * (1.0 - debt_pct / 30.0) + 17.5 * (1.0 - cash_pct / 30.0)
        geo = stock.get("geopolitical_flag")
        strict_only_deduction = 8.0 if (mode == "STANDARD" and geo and geo.get("mode") == "STRICT") else 0.0
        t3_score = max(0.0, 30.0 - dod_ratio * 15.0 - strict_only_deduction)
        total_score = round(min(100.0, t1_score + t2_score + t3_score), 1)
        return {
            "ticker": stock.get("ticker", sym),
            "company_name": stock.get("company_name") or sym,
            "sector": stock.get("sector") or "Public Equity",
            "price": _safe_float(stock.get("price")),
            "change_1d_pct": _safe_float(stock.get("change_1d_pct")),
            "compliance_status": snap["status"],
            "total_score": total_score,
            "impure_revenue_pct": snap["impure_revenue_pct"],
        }

    results = await asyncio.gather(*[_screen_one(s) for s in candidates])
    payload = {"results": [r for r in results if r is not None], "mode": mode}
    if payload["results"]:
        _APPROVED_CACHE[mode] = (now, payload)
    return payload


HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>AuditMAL — Private-Wealth Shariah &amp; Ethical Equity Screener</title>
  <link rel="icon" type="image/svg+xml" href="/favicon.svg" />
  <link rel="shortcut icon" href="/favicon.svg" />
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link rel="preconnect" href="https://unpkg.com" crossorigin />
  <link rel="preconnect" href="https://cdn.tailwindcss.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600;700&family=Source+Serif+4:opsz,wght@8..60,400;8..60,500;8..60,600;8..60,700&display=swap" rel="stylesheet" />
  <script src="https://cdn.tailwindcss.com"></script>
  <script crossorigin src="https://unpkg.com/react@18/umd/react.production.min.js"></script>
  <script crossorigin src="https://unpkg.com/react-dom@18/umd/react-dom.production.min.js"></script>
  <script src="https://unpkg.com/@babel/standalone/babel.min.js"></script>
  <script src="https://unpkg.com/lightweight-charts@4.2.1/dist/lightweight-charts.standalone.production.js"></script>
  <style>
    :root {
      color-scheme: dark;
      /* High-Contrast Obsidian-Emerald Canvas & Elevation Hierarchy */
      --bg-canvas: #040706;
      --bg-inset: #070D0A;
      --bg-surface: #0C1813;
      --bg-elevated: #11231B;
      --bg-hover: #162E23;
      --bg-gold-surface: #121D16;
      --bg-crimson-surface: #1A0D0F;

      /* Crisp Luminous Borders & Structural Depth (Zero Neon Glow) */
      --border-subtle: #1D3B2C;
      --border-strong: #2A543E;
      --border-gold: rgba(212, 175, 55, 0.44);
      --border-gold-strong: rgba(243, 220, 139, 0.72);
      --tile-shadow: inset 0 1px 0 rgba(243, 220, 139, 0.06), 0 10px 28px -14px rgba(0, 0, 0, 0.78);

      /* Luminous Brushed Gold Accents */
      --gold-primary: #D4AF37;
      --gold-bright: #F3DC8B;
      --gold-muted: #9E8032;
      --gold-tint: rgba(212, 175, 55, 0.12);

      /* Institutional Emerald Accents */
      --emerald-deep: #0B3323;
      --emerald-primary: #10B981;
      --emerald-bright: #34D399;
      --emerald-ink: #6EE7B7;

      /* Semantic Crimson & Amber */
      --crimson-bg: rgba(220, 38, 38, 0.15);
      --crimson-border: rgba(248, 113, 113, 0.48);
      --crimson-ink: #FCA5A5;
      --crimson-accent: #EF4444;

      --amber-bg: rgba(212, 175, 55, 0.14);
      --amber-border: rgba(243, 220, 139, 0.48);
      --amber-ink: #F3DC8B;

      /* Warm Ivory Typography */
      --ink-primary: #F7F2E2;
      --ink-secondary: #CBD7D0;
      --ink-muted: #869D90;
      --ink-dim: #5A7064;

      /* Semantic Status Stamps */
      --status-halal-bg: rgba(16, 185, 129, 0.16);
      --status-halal-border: rgba(52, 211, 153, 0.46);
      --status-halal-ink: #6EE7B7;

      --status-haram-bg: rgba(220, 38, 38, 0.15);
      --status-haram-border: rgba(248, 113, 113, 0.48);
      --status-haram-ink: #FCA5A5;

      --status-doubtful-bg: rgba(212, 175, 55, 0.14);
      --status-doubtful-border: rgba(243, 220, 139, 0.48);
      --status-doubtful-ink: #F3DC8B;

      --status-na-bg: rgba(134, 157, 144, 0.12);
      --status-na-border: rgba(134, 157, 144, 0.34);
      --status-na-ink: #9EB3A7;

      /* Rounded Rectangular Tile Radii (Strict Anti-Pill) */
      --radius-tile: 12px;
      --radius-sub: 8px;
      --radius-stamp: 5px;
    }
    html, body {
      overflow-x: clip;
    }
    body {
      background-color: var(--bg-canvas);
      color: var(--ink-primary);
      font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
      line-height: 1.55;
    }
    .font-luxury { font-family: 'Source Serif 4', Georgia, serif; letter-spacing: -0.015em; line-height: 1.18; }
    .font-tabular { font-variant-numeric: tabular-nums; font-family: 'JetBrains Mono', 'SF Mono', ui-monospace, Menlo, monospace; }
    .ledger-eyebrow {
      font-family: 'JetBrains Mono', 'SF Mono', ui-monospace, Menlo, monospace;
      font-size: 10px;
      text-transform: uppercase;
      letter-spacing: 0.18em;
      color: var(--gold-primary);
    }
    @keyframes fadeSlide { from { opacity: 0; transform: translateY(6px); } to { opacity: 1; transform: translateY(0); } }
    @keyframes blinkCaret { 0%, 100% { opacity: 1; } 50% { opacity: 0; } }
    .anim-fade { animation: fadeSlide 0.25s cubic-bezier(0.22, 1, 0.36, 1) both; }
    .tw-caret { display: inline-block; width: 2px; height: 1.05em; background: var(--gold-primary); margin-left: 4px; vertical-align: middle; animation: blinkCaret 0.9s steps(1) infinite; }
    .gauge-ring { transition: stroke-dashoffset 0.85s cubic-bezier(0.22, 1, 0.36, 1), stroke 0.3s ease; }
    .tier-bar { transition: width 0.7s cubic-bezier(0.22, 1, 0.36, 1); }

    /* Architectural Manuscript Frame with Inset 6px Gold L-Ticks (Harmonized with rounded-xl) */
    .manuscript-frame {
      position: relative;
      background: var(--bg-surface);
      border: 1px solid var(--border-subtle);
      border-top: 2px solid rgba(212, 175, 55, 0.75);
      border-radius: var(--radius-tile);
      box-shadow: var(--tile-shadow);
    }
    .manuscript-frame::before,
    .manuscript-frame::after {
      content: "";
      position: absolute;
      width: 9px;
      height: 9px;
      pointer-events: none;
      border-color: var(--gold-primary);
      z-index: 2;
    }
    .manuscript-frame::before { top: 6px; left: 6px; border-top: 1.5px solid var(--gold-primary); border-left: 1.5px solid var(--gold-primary); }
    .manuscript-frame::after  { bottom: 6px; right: 6px; border-bottom: 1.5px solid var(--gold-primary); border-right: 1.5px solid var(--gold-primary); }

    /* Institutional Rectangular Status Stamps */
    .stamp-halal, .stamp-haram, .stamp-doubtful, .stamp-na {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 2px 8px;
      border-radius: var(--radius-stamp);
      border: 1px solid;
      font-size: 10px;
      font-weight: 600;
      letter-spacing: 0.12em;
      text-transform: uppercase;
    }
    .stamp-halal { background: var(--status-halal-bg); border-color: var(--status-halal-border); color: var(--status-halal-ink); }
    .stamp-haram { background: var(--status-haram-bg); border-color: var(--status-haram-border); color: var(--status-haram-ink); }
    .stamp-doubtful { background: var(--status-doubtful-bg); border-color: var(--status-doubtful-border); color: var(--status-doubtful-ink); }
    .stamp-na { background: var(--status-na-bg); border-color: var(--status-na-border); color: var(--status-na-ink); }

    .verdict-rim {
      position: relative;
      background: #0E1E17;
      border: 1px solid rgba(212, 175, 55, 0.50);
      border-radius: var(--radius-tile);
      box-shadow: var(--tile-shadow);
    }
    .verdict-rim::before,
    .verdict-rim::after {
      content: "";
      position: absolute;
      width: 9px;
      height: 9px;
      pointer-events: none;
      z-index: 2;
    }
    .verdict-rim::before { top: 6px; left: 6px; border-top: 1.5px solid var(--gold-primary); border-left: 1.5px solid var(--gold-primary); }
    .verdict-rim::after  { bottom: 6px; right: 6px; border-bottom: 1.5px solid var(--gold-primary); border-right: 1.5px solid var(--gold-primary); }
    .verdict-inner {
      background: transparent;
      border-radius: var(--radius-tile);
    }
    .obsidian-card {
      background: var(--bg-surface);
      border: 1px solid var(--border-subtle);
      border-radius: var(--radius-tile);
      box-shadow: var(--tile-shadow);
    }
    .obsidian-card-gold {
      background: var(--bg-gold-surface);
      border: 1px solid rgba(212, 175, 55, 0.38);
      border-radius: var(--radius-tile);
      box-shadow: var(--tile-shadow);
    }
    .obsidian-card-crimson {
      background: var(--bg-crimson-surface);
      border: 1px solid rgba(239, 68, 68, 0.50);
      border-radius: var(--radius-tile);
      box-shadow: var(--tile-shadow);
    }
    .card-teal-grad {
      background: var(--bg-surface);
      border: 1px solid var(--border-subtle);
      border-radius: var(--radius-tile);
      box-shadow: var(--tile-shadow);
    }
    .card-amber-grad {
      background: var(--bg-gold-surface);
      border: 1px solid rgba(212, 175, 55, 0.38);
      border-radius: var(--radius-tile);
      box-shadow: var(--tile-shadow);
    }
    .card-crimson-grad {
      background: var(--bg-crimson-surface);
      border: 1px solid rgba(239, 68, 68, 0.50);
      border-radius: var(--radius-tile);
      box-shadow: var(--tile-shadow);
    }
    .gold-text-grad {
      color: var(--gold-bright);
    }
    .tile-hover {
      transition: border-color 180ms ease, background-color 180ms ease;
    }
    .tile-hover:hover {
      border-color: var(--border-gold) !important;
    }
    @keyframes live-blink {
      0%, 100% { opacity: 1; }
      50% { opacity: 0.35; }
    }
    .live-blinker {
      display: inline-block;
      width: 7px;
      height: 7px;
      transform: rotate(45deg);
      background: var(--crimson-accent);
      animation: live-blink 1.4s ease-in-out infinite;
    }
    .news-reel-card {
      position: relative;
      z-index: 15;
      width: 100%;
      transition: border-color 180ms ease, background-color 180ms ease;
    }
    .news-reel-card:hover {
      border-color: var(--border-gold) !important;
      background-color: var(--bg-elevated);
    }
    .news-reel-headline {
      display: -webkit-box;
      -webkit-line-clamp: 2;
      -webkit-box-orient: vertical;
      overflow: hidden;
    }
    .news-reel-card:hover .news-reel-headline {
      -webkit-line-clamp: unset;
    }
    .news-item {
      transition: border-color 180ms ease, background-color 180ms ease;
    }
    .news-item:hover {
      border-color: var(--border-gold);
      background-color: var(--bg-hover);
    }
    @keyframes auditSpin { to { transform: rotate(360deg); } }
    @keyframes progressSweep {
      0% { transform: translateX(-100%); }
      50% { transform: translateX(65%); }
      100% { transform: translateX(220%); }
    }
    @keyframes shimmerWave {
      0% { background-position: 180% 50%; opacity: 0.72; }
      50% { background-position: 0% 50%; opacity: 1; }
      100% { background-position: -180% 50%; opacity: 0.72; }
    }
    @keyframes shimmerTextSweep {
      0% { background-position: 200% center; }
      100% { background-position: -200% center; }
    }
    @keyframes swapInLeft {
      0% { opacity: 0; transform: translateX(-10px); filter: blur(1.5px); }
      100% { opacity: 1; transform: translateX(0); filter: blur(0); }
    }
    @keyframes swapInRight {
      0% { opacity: 0; transform: translateX(10px); filter: blur(1.5px); }
      100% { opacity: 1; transform: translateX(0); filter: blur(0); }
    }
    @keyframes swapInUp {
      0% { opacity: 0; transform: translateY(6px); filter: blur(1px); }
      100% { opacity: 1; transform: translateY(0); filter: blur(0); }
    }
    .top-progress-track {
      position: fixed; top: 0; left: 0; right: 0; height: 2px; z-index: 9999;
      background: var(--border-subtle); overflow: hidden; pointer-events: none;
    }
    .top-progress-bar {
      height: 100%; width: 38%;
      background: var(--gold-primary);
      animation: progressSweep 1.35s cubic-bezier(0.4, 0, 0.2, 1) infinite;
    }
    .audit-spinner {
      width: 36px; height: 36px; border-radius: 50%;
      border: 2px solid var(--border-strong);
      border-top-color: var(--gold-primary);
      animation: auditSpin 0.85s linear infinite;
    }
    .audit-spinner-sm {
      width: 15px; height: 15px; border-radius: 50%; flex-shrink: 0;
      border: 2px solid var(--border-strong);
      border-top-color: var(--gold-bright);
      animation: auditSpin 0.8s linear infinite;
    }
    .shimmer-line, .shimmer-organic {
      background-color: #0E1F17;
      background-image: linear-gradient(
        108deg,
        #0E1F17 0%,
        #163125 32%,
        rgba(212, 175, 55, 0.16) 48%,
        #1B3B2C 56%,
        #0E1F17 100%
      );
      background-size: 260% 100%;
      animation: shimmerWave 2.1s cubic-bezier(0.42, 0, 0.28, 1) infinite;
    }
    .shimmer-delay-1 { animation-delay: 140ms; }
    .shimmer-delay-2 { animation-delay: 280ms; }
    .shimmer-delay-3 { animation-delay: 420ms; }
    .shimmer-text-gold {
      background-image: linear-gradient(
        100deg,
        #C8A24A 0%,
        #E6CA7A 28%,
        #FFF7DB 48%,
        #D4AF37 66%,
        #C8A24A 100%
      );
      background-size: 240% auto;
      -webkit-background-clip: text;
      background-clip: text;
      color: transparent;
      animation: shimmerTextSweep 4.8s linear infinite;
    }
    .shimmer-text-loading {
      background-image: linear-gradient(
        95deg,
        #9E8032 0%,
        #F3DC8B 40%,
        #FFF9E6 50%,
        #D4AF37 62%,
        #9E8032 100%
      );
      background-size: 220% auto;
      -webkit-background-clip: text;
      background-clip: text;
      color: transparent;
      animation: shimmerTextSweep 2.2s ease-in-out infinite;
    }
    .tilt-3d {
      transform: perspective(920px) rotateX(var(--rx, 0deg)) rotateY(var(--ry, 0deg)) translateZ(0);
      transition: transform 360ms cubic-bezier(0.22, 1, 0.36, 1), border-color 180ms ease, background-color 180ms ease;
      transform-style: preserve-3d;
      will-change: transform;
    }
    .tilt-3d.tilt-active {
      transition: transform 90ms linear, border-color 180ms ease, background-color 180ms ease;
    }
    .tab-underline-item {
      position: relative;
      transition: color 200ms cubic-bezier(0.22, 1, 0.36, 1), border-color 220ms cubic-bezier(0.22, 1, 0.36, 1);
    }
    .tab-underline-item::after {
      content: "";
      position: absolute;
      left: 0;
      right: 0;
      bottom: -2px;
      height: 2px;
      background: currentColor;
      transform: scaleX(0);
      transform-origin: center;
      transition: transform 240ms cubic-bezier(0.22, 1, 0.36, 1), opacity 200ms ease;
      opacity: 0;
      pointer-events: none;
    }
    .tab-underline-item[data-active="true"]::after {
      transform: scaleX(1);
      opacity: 1;
    }
    .swap-in-left { animation: swapInLeft 250ms cubic-bezier(0.22, 1, 0.36, 1) both; }
    .swap-in-right { animation: swapInRight 250ms cubic-bezier(0.22, 1, 0.36, 1) both; }
    .swap-in-up { animation: swapInUp 240ms cubic-bezier(0.22, 1, 0.36, 1) both; }
    @media (prefers-reduced-motion: reduce) {
      .tilt-3d { transform: none !important; transition: none !important; }
      .shimmer-text-gold, .shimmer-text-loading { animation: none !important; color: var(--gold-bright) !important; background-image: none !important; }
      .shimmer-line, .shimmer-organic { animation: none !important; }
      .swap-in-left, .swap-in-right, .swap-in-up { animation: none !important; }
    }
    ::-webkit-scrollbar { width: 8px; height: 8px; }
    ::-webkit-scrollbar-track { background: var(--bg-canvas); }
    ::-webkit-scrollbar-thumb { background: var(--border-strong); border-radius: 4px; }
    ::-webkit-scrollbar-thumb:hover { background: var(--gold-muted); }
    .reveal-up {
      opacity: 0;
      transform: translateY(24px);
      transition: opacity 0.75s cubic-bezier(0.22, 1, 0.36, 1), transform 0.75s cubic-bezier(0.22, 1, 0.36, 1);
      will-change: opacity, transform;
    }
    .reveal-up.reveal-visible {
      opacity: 1;
      transform: translateY(0);
    }
    @keyframes floatSlow {
      0%, 100% { transform: translateY(0px); }
      50% { transform: translateY(5px); }
    }
    .float-slow {
      animation: floatSlow 2.6s ease-in-out infinite;
    }
  </style>
</head>
<body class="bg-[#040706] text-[#F7F2E2] antialiased selection:bg-[#D4AF37]/30 selection:text-[#F3DC8B]">
  <div id="root"></div>
  <script type="text/babel">
    const { useState, useEffect, useMemo, useCallback, useRef } = React;

    const API_BASE_URL = window.location.origin;
    const PREFERRED_SHARE_REGEX = /(\\.PR|-P|\\^|p[A-Z]$)/;

    function safeHttpUrl(url) {
      try {
        const parsed = new URL(String(url || ''), window.location.origin);
        return (parsed.protocol === 'https:' || parsed.protocol === 'http:') ? parsed.href : '#';
      } catch (_) {
        return '#';
      }
    }

    function getCookieValue(name) {
      const prefix = `${name}=`;
      const parts = (document.cookie || '').split(';');
      for (const part of parts) {
        const trimmed = part.trim();
        if (trimmed.startsWith(prefix)) {
          return decodeURIComponent(trimmed.slice(prefix.length));
        }
      }
      return '';
    }

    async function fetchWithTimeout(url, options = {}, timeoutMs = 35000) {
      const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
      const extSignal = options.signal;
      const onExtAbort = () => { if (controller) controller.abort(); };
      if (extSignal && controller) {
        if (extSignal.aborted) controller.abort();
        else extSignal.addEventListener('abort', onExtAbort, { once: true });
      }
      const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
      const method = String(options.method || 'GET').toUpperCase();
      const headers = new Headers(options.headers || {});
      if (!['GET', 'HEAD', 'OPTIONS'].includes(method)) {
        const csrfToken = getCookieValue('auditmal_csrf');
        if (csrfToken && !headers.has('X-CSRF-Token')) {
          headers.set('X-CSRF-Token', csrfToken);
        }
      }
      try {
        return await fetch(url, {
          ...options,
          headers,
          credentials: 'same-origin',
          signal: controller ? controller.signal : undefined
        });
      } finally {
        if (timer) clearTimeout(timer);
        if (extSignal && controller) extSignal.removeEventListener('abort', onExtAbort);
      }
    }

    const PROHIBITED_SIC_RANGES = [
      { min: 6021, max: 6199, reason: 'Tier 1 Rule 1.2: Conventional Riba-Based Banking & Credit Services (SIC 6021–6199, 0% Tolerance).' },
      { min: 6211, max: 6282, reason: 'Tier 1 Rule 1.2: Conventional Securities Brokerage & Investment Banking (SIC 6211–6282, 0% Tolerance).' },
      { min: 6311, max: 6411, reason: 'Tier 1 Rule 1.2: Conventional Commercial Insurance / Gharar (SIC 6311–6411, 0% Tolerance).' },
      { min: 2082, max: 2085, reason: 'Tier 1 Rule 1.2: Alcohol & Intoxicants / Khamr Manufacturing (SIC 2082–2085, 0% Tolerance).' },
      { min: 2111, max: 2141, reason: 'Tier 1 Rule 1.2: Tobacco & Cigarette Manufacturing (SIC 2111–2141, 0% Tolerance).' },
      { min: 3482, max: 3489, reason: 'Tier 1 Rule 1.2 / 3.1a: Small Arms, Ammunition & Ordnance (SIC 3482–3489, 0% Tolerance).' },
      { min: 3761, max: 3769, reason: 'Tier 1 Rule 1.2 / 3.1a: Guided Missiles & Space Weapons (SIC 3761–3769, 0% Tolerance).' },
      { min: 3795, max: 3795, reason: 'Tier 1 Rule 1.2 / 3.1a: Tanks & Armored Combat Vehicles (SIC 3795, 0% Tolerance).' }
    ];

    const PROHIBITED_SECTOR_PATTERNS = [
      { regex: /\\b(bank|bancorp|bancshares|banking|credit union|credit services|savings & loan|savings and loan|mortgage finance|consumer finance|investment banking|brokerage|capital markets|asset management|financial services|banks - diversified|banks - regional)\\b/i, reason: 'Tier 1 Rule 1.2: Conventional Riba-Based Banking & Financial Services (0% Tolerance).' },
      { regex: /\\b(insurance|reinsurance|property & casualty|life & health insurance|underwriters)\\b/i, reason: 'Tier 1 Rule 1.2: Conventional Commercial Insurance / Gharar (0% Tolerance).' },
      { regex: /\\b(breweries|brewers|distillers|vintners|winery|wineries|liquor|spirits|alcoholic|beverages - wineries|beverages - brewers)\\b/i, reason: 'Tier 1 Rule 1.2: Alcohol & Intoxicants / Khamr (0% Tolerance).' },
      { regex: /\\b(casino|casinos|gambling|sportsbook|lottery|lotteries|igaming|wagering|resorts & casinos)\\b/i, reason: 'Tier 1 Rule 1.2: Gambling & Betting / Maysir (0% Tolerance).' },
      { regex: /\\b(tobacco|cigarette|vaping|cannabis|marijuana)\\b/i, reason: 'Tier 1 Rule 1.2: Tobacco, Vaping & Recreational Cannabis (0% Tolerance).' },
      { regex: /\\b(aerospace & defense|defense contractor|munitions|ordnance|guided missile|armored vehicle|small arms)\\b/i, reason: 'Tier 1 Rule 1.2 / 3.1a: Defense & Kinetic Weapons Manufacturing (0% Tolerance).' },
      { regex: /\\b(swine|pork|hog farming)\\b/i, reason: 'Tier 1 Rule 1.2: Swine & Non-Halal Meat Production (0% Tolerance).' }
    ];

    function classifyProhibitedSector(entry) {
      if (entry.assetType === 'PFD' || PREFERRED_SHARE_REGEX.test(entry.ticker || '')) {
        return { isProhibited: true, reason: 'Tier 1 Rule 1.1: Preferred share prohibited under AAOIFI Standard No. 21.' };
      }
      if (entry.sicCode) {
        const sicNum = Number(entry.sicCode);
        if (!Number.isNaN(sicNum)) {
          for (const r of PROHIBITED_SIC_RANGES) {
            if (sicNum >= r.min && sicNum <= r.max) return { isProhibited: true, reason: r.reason };
          }
        }
      }
      const haystack = `${entry.name || ''} | ${entry.sector || ''} | ${entry.industry || ''} | ${entry.sicDescription || ''}`;
      for (const rule of PROHIBITED_SECTOR_PATTERNS) {
        if (rule.regex.test(haystack)) return { isProhibited: true, reason: rule.reason };
      }
      return { isProhibited: false, reason: null };
    }

    function evaluateDeterministicAudit(stock, policyMode = 'STRICT', aiReview = null) {
      const t1 = stock.tier1, t2 = stock.tier2, t3 = stock.tier3;
      const hardGateReasons = [];
      if (t1.prohibitedSectorFlag || !t1.corePermissible) hardGateReasons.push(t1.prohibitedReason || 'Tier 1 Rule 1.2: Prohibited sector (0% tolerance).');
      if (aiReview?.tier1QualitativeFlag) hardGateReasons.push(aiReview.tier1QualitativeFlag);
      if (t1.preferredShareFlag || PREFERRED_SHARE_REGEX.test(stock.ticker)) hardGateReasons.push('Tier 1 Rule 1.1: Preferred share prohibited.');
      if (t1.impureRevenueRatioPct !== null && t1.impureRevenueRatioPct !== undefined && t1.impureRevenueRatioPct >= 5.0) {
        hardGateReasons.push(`Tier 1 Rule 1.3: Impure revenue (${t1.impureRevenueRatioPct.toFixed(2)}%) >= 5.00% ceiling.`);
      }
      if (t2.debtRatio36mPct !== null && t2.debtRatio36mPct !== undefined && t2.debtRatio36mPct >= 30.0) {
        hardGateReasons.push(`Tier 2 Clause 3/4/2: Debt / 36M Avg Market Cap (${t2.debtRatio36mPct.toFixed(2)}%) >= 30.00% ceiling.`);
      }
      if (policyMode === 'STRICT' && t2.debtToAssetsPct !== null && t2.debtToAssetsPct !== undefined && t2.debtToAssetsPct >= 33.0) {
        hardGateReasons.push(`Tier 2 Clause 3/4/2b (Strict Dual-Denominator): Debt / Total Assets (${t2.debtToAssetsPct.toFixed(2)}%) >= 33.00% ceiling.`);
      }
      if (t2.cashRatio36mPct !== null && t2.cashRatio36mPct !== undefined && t2.cashRatio36mPct >= 30.0) {
        hardGateReasons.push(`Tier 2 Clause 3/4/3: Cash / 36M Avg Market Cap (${t2.cashRatio36mPct.toFixed(2)}%) >= 30.00% ceiling.`);
      }
      if (t3.sipriMatch || t3.kineticDodUsd > 0) {
        hardGateReasons.push('Tier 3 Rule 3.1a: Kinetic weapons / SIPRI Top 100 exclusion (0% tolerance).');
      }
      const geoIsStrictOnly = Boolean(t3.geopoliticalFlag && (t3.geopoliticalFlag.mode || 'ALL') === 'STRICT');
  const geoTriggers = Boolean(t3.geopoliticalFlag && (policyMode === 'STRICT' || !geoIsStrictOnly));
  if (geoTriggers) {
    hardGateReasons.push(`Tier 3 Geopolitical Screen (${t3.geopoliticalFlag.source}): ${t3.geopoliticalFlag.summary}`);
  } else if ((aiReview?.aiGeopoliticalFlag || aiReview?.ethicsHardGate) && !(geoIsStrictOnly && policyMode === 'STANDARD')) {
    hardGateReasons.push(`Tier 3 AI Whitepaper Screen: ${aiReview.aiGeopoliticalFlag || 'Ethical / geopolitical hard-gate violation'}`);
  }
      if (t3.dodRatioPct >= 1.0) hardGateReasons.push(`Tier 3 Rule 3.1b: DoD obligations (${t3.dodRatioPct.toFixed(2)}%) >= 1.00% cap.`);
      if (t3.pacDisbursements4yrUsd > 0 || t3.ldaFlag) hardGateReasons.push('Tier 3 Rule 3.2: PAC/lobbying disbursements violate zero-tolerance rule.');

      const ethicsBorderlineReason = t3.ethicsBorderlineReason || aiReview?.tier3BorderlineFlag || null;
      const detT3Score = policyMode === 'STRICT' ? t3.strictScore : t3.standardScore;
      const hasAiEthics = typeof aiReview?.ethicsScore === 'number' && Number.isFinite(aiReview.ethicsScore) && aiReview.ethicsScore > 0;
      const effectiveT3 = (ethicsBorderlineReason || detT3Score == null)
        ? null
        : (hasAiEthics ? Math.min(detT3Score, aiReview.ethicsScore) : detT3Score);
      const clampedT3 = effectiveT3 == null ? null : Math.max(0, Math.min(30, Number(Number(effectiveT3).toFixed(1))));
      const t1Failed = Boolean(
        t1.prohibitedSectorFlag || !t1.corePermissible || aiReview?.tier1QualitativeFlag
        || t1.preferredShareFlag || PREFERRED_SHARE_REGEX.test(stock.ticker)
        || (t1.impureRevenueRatioPct !== null && t1.impureRevenueRatioPct !== undefined && t1.impureRevenueRatioPct >= 5.0)
      );
      const t2Failed = Boolean(
        (t2.debtRatio36mPct !== null && t2.debtRatio36mPct !== undefined && t2.debtRatio36mPct >= 30.0)
        || (t2.cashRatio36mPct !== null && t2.cashRatio36mPct !== undefined && t2.cashRatio36mPct >= 30.0)
        || (policyMode === 'STRICT' && t2.debtToAssetsPct !== null && t2.debtToAssetsPct !== undefined && t2.debtToAssetsPct >= 33.0)
      );
      const t3Failed = Boolean(
        t3.sipriMatch || t3.kineticDodUsd > 0 || geoTriggers
        || ((aiReview?.aiGeopoliticalFlag || aiReview?.ethicsHardGate) && !(geoIsStrictOnly && policyMode === 'STANDARD'))
        || t3.dodRatioPct >= 1.0 || t3.pacDisbursements4yrUsd > 0 || t3.ldaFlag
      );
      const computedT1 = t1Failed ? 0.0 : (t1.impureRevenueRatioPct !== null && t1.impureRevenueRatioPct !== undefined ? t1.score : null);
      const computedT2 = t2Failed ? 0.0 : (t2.debtRatio36mPct !== null && t2.cashRatio36mPct !== null ? t2.score : null);
      const computedT3 = t3Failed ? 0.0 : clampedT3;
      if (hardGateReasons.length > 0) {
        return {
          overallStatus: 'NON_COMPLIANT',
          totalScore: 0.0,
          t1Score: computedT1,
          t2Score: computedT2,
          t3Score: computedT3,
          t1Failed, t2Failed, t3Failed,
          hardGateTriggered: true,
          hardGateReasons
        };
      }
      const t1BorderlineReason = t1.mediaBorderlineReason || aiReview?.tier1BorderlineFlag || null;
      const borderlineReason = t1BorderlineReason || ethicsBorderlineReason || null;
      if (borderlineReason || t1.impureRevenueRatioPct === null || t2.debtRatio36mPct === null || t2.cashRatio36mPct === null || clampedT3 === null) {
        return {
          overallStatus: 'DOUBTFUL_AUDIT_REQUIRED',
          totalScore: null,
          t1Score: t1BorderlineReason ? null : computedT1,
          t2Score: computedT2,
          t3Score: ethicsBorderlineReason ? null : computedT3,
          t1Failed: false, t2Failed: false, t3Failed: false,
          hardGateTriggered: false,
          borderlineTriggered: Boolean(borderlineReason),
          hardGateReasons: [borderlineReason || 'Missing XBRL fields — manual review required.']
        };
      }
      const totalScore = Math.min(100, Number((t1.score + t2.score + clampedT3).toFixed(1)));
      const pitWarn = t2.pitVolatilityWarning;
      return {
        overallStatus: pitWarn ? 'COMPLIANT_WITH_VOLATILITY_WARNING' : (t1.impureRevenueRatioPct > 0 ? 'COMPLIANT_WITH_PURIFICATION' : 'COMPLIANT'),
        totalScore, t1Score: t1.score, t2Score: t2.score, t3Score: clampedT3,
        t1Failed: false, t2Failed: false, t3Failed: false,
        hardGateTriggered: false, hardGateReasons: []
      };
    }

    function buildStockRecordFromBackend(data) {
      const sectorCheck = classifyProhibitedSector({
        ticker: data.ticker, name: data.company_name || data.name, sector: data.sector,
        industry: data.industry, sicCode: data.sic_code, sicDescription: data.sic_description, assetType: data.asset_type
      });
      const mediaFlag = data.media_content_flag || null;
      const prohibitedServices = Array.isArray(data.prohibited_services) ? data.prohibited_services : [];
  const t1RegistryFail = prohibitedServices.find((s) => s.tier === 'Tier 1' && s.severity === 'HARD_FAIL');
  const t1BorderlineItem = prohibitedServices.find((s) => s.tier === 'Tier 1' && s.severity === 'BORDERLINE');
  const prohibited = sectorCheck.isProhibited || mediaFlag?.type === 'HARD_FAIL' || Boolean(t1RegistryFail);
      const prohibitedReason = sectorCheck.reason || (mediaFlag?.type === 'HARD_FAIL' ? mediaFlag.reason : null) || (t1RegistryFail ? `${t1RegistryFail.tier} ${t1RegistryFail.rule}: ${t1RegistryFail.category} — ${t1RegistryFail.detail}` : null);
      const mediaBorderlineReason = (mediaFlag?.type === 'BORDERLINE' ? mediaFlag.reason : null) || (t1BorderlineItem ? `${t1BorderlineItem.tier} ${t1BorderlineItem.rule}: ${t1BorderlineItem.category} — ${t1BorderlineItem.detail}` : null);
      const rev = data.total_revenue > 0 ? data.total_revenue : null;
      const intInc = data.interest_income ?? 0;
      const dodUsd = data.dod_awards_usd ?? 0;
      const impureNumerator = intInc + (dodUsd > 0 && (data.dod_ratio_pct || 0) < 1.0 ? dodUsd : 0);
      const impurePct = rev ? Number(((impureNumerator / rev) * 100).toFixed(2)) : null;
      const mc36 = data.market_cap_36m || data.market_cap_pit || null;
      const mcPit = data.market_cap_pit || mc36;
      const debtPct36 = mc36 && data.total_debt != null ? Number(((data.total_debt / mc36) * 100).toFixed(2)) : null;
      const debtToAssetsPct = data.total_assets > 0 && data.total_debt != null ? Number(((data.total_debt / data.total_assets) * 100).toFixed(2)) : null;
      const cashPct36 = mc36 && data.cash_and_marketable != null ? Number(((data.cash_and_marketable / mc36) * 100).toFixed(2)) : null;
      const debtPctPit = mcPit && data.total_debt != null ? Number(((data.total_debt / mcPit) * 100).toFixed(2)) : null;
      const cashPctPit = mcPit && data.cash_and_marketable != null ? Number(((data.cash_and_marketable / mcPit) * 100).toFixed(2)) : null;
      const pitVolatilityWarning = (debtPct36 !== null && debtPct36 < 30 && debtPctPit !== null && debtPctPit >= 30) || (cashPct36 !== null && cashPct36 < 30 && cashPctPit !== null && cashPctPit >= 30) || (debtToAssetsPct !== null && debtToAssetsPct >= 33.0);

      const t1Pass = !prohibited && impurePct !== null && impurePct < 5.0;
      const t1Score = !t1Pass ? 0.0 : Number((15.0 + Math.max(0, 20.0 * (1 - impurePct / 5.0))).toFixed(1));
      const t2Pass = debtPct36 !== null && cashPct36 !== null && debtPct36 < 30.0 && cashPct36 < 30.0;
      const t2Score = t2Pass ? Number((17.5 * (1 - debtPct36 / 30.0) + 17.5 * (1 - cashPct36 / 30.0)).toFixed(1)) : 0.0;

      const geoFlag = data.geopolitical_flag || null;
      const dodRatio = data.dod_ratio_pct || 0.0;
      const sipriMatch = Boolean(data.sipri_match);
      const kineticDodUsd = data.kinetic_dod_usd || 0.0;
      const pacUsd = data.pac_disbursements_4yr_usd || 0.0;
      const ldaFlag = Boolean(data.lda_flag);
      const t3BorderlineItem = prohibitedServices.find((s) => s.tier === 'Tier 3' && s.severity === 'BORDERLINE');
      const ethicsBorderlineReason = data.ethics_borderline_reason || (t3BorderlineItem ? `${t3BorderlineItem.tier} ${t3BorderlineItem.rule}: ${t3BorderlineItem.category} — ${t3BorderlineItem.detail}` : null);
      const geoTriggersStrict = Boolean(geoFlag);
      const geoTriggersStandard = Boolean(geoFlag && (geoFlag.mode || 'ALL') !== 'STRICT');
      const t3PassStrict = !geoTriggersStrict && !sipriMatch && kineticDodUsd === 0 && dodRatio < 1.0 && pacUsd === 0 && !ldaFlag;
      const t3PassStandard = !geoTriggersStandard && !sipriMatch && kineticDodUsd === 0 && dodRatio < 1.0 && pacUsd === 0 && !ldaFlag;
      const t3Pass = t3PassStrict && !ethicsBorderlineReason;
      const t3StrictScore = !t3PassStrict ? 0.0 : (ethicsBorderlineReason ? null : Number(Math.max(0, 30.0 - dodRatio * 15.0).toFixed(1)));
      const t3StandardScore = !t3PassStandard ? 0.0 : (ethicsBorderlineReason ? null : Number(Math.max(0, 30.0 - dodRatio * 15.0 - (geoFlag && geoFlag.mode === 'STRICT' ? 8.0 : 0.0)).toFixed(1)));

      const etfHoldings = Array.isArray(data.etf_holdings?.holdings)
        ? data.etf_holdings.holdings.slice(0, 8).map((h) => ({
            name: `${h.ticker || ''} — ${h.name || 'ETF Constituent'}`,
            jurisdiction: `${((h.weight || 0) * 100).toFixed(2)}% Weight`,
            status: 'LOOK_THROUGH',
            note: h.sector || 'ETF Look-Through Constituent'
          }))
        : null;

      return {
        ticker: data.ticker,
        name: data.company_name || data.ticker,
        exchange: data.exchange || 'US',
        cik: data.cik || 'SEC-EDGAR',
        assetType: data.asset_type || 'CS',
        commodityMeta: data.commodity_meta || null,
        sector: data.sector || 'Public Equity',
        industry: data.industry || data.sic_description || 'Public Corporation',
        description: data.description || '',
        price: data.price ?? 0.0,
        previousClose: data.previous_close,
        open: data.open,
        dayLow: data.day_low,
        dayHigh: data.day_high,
        w52Low: data.fifty_two_week_low,
        w52High: data.fifty_two_week_high,
        volume: data.volume,
        change: data.day_change ?? 0.0,
        changePct: data.change_1d_pct ?? 0.0,
        marketCapPit: mcPit,
        marketCap36m: mc36,
        historicalBars: Array.isArray(data.bars) ? data.bars : null,
        fromCache: Boolean(data.from_cache),
        quoteCached: Boolean(data.quote_cached),
        quarter: data.quarter || 'CURRENT',
        filingUrl: data.cik ? `https://www.sec.gov/edgar/browse/?CIK=${data.cik}` : 'https://www.sec.gov/edgar/searchedgar/companysearch',
        prohibitedServices,
    tier1: {
          status: prohibited ? 'FAIL' : (mediaBorderlineReason || impurePct === null) ? 'DOUBTFUL' : t1Pass ? 'PASS' : 'FAIL',
          score: t1Score, corePermissible: !prohibited, prohibitedSectorFlag: prohibited,
          prohibitedReason: prohibitedReason, mediaBorderlineReason: mediaBorderlineReason, preferredShareFlag: data.asset_type === 'PFD',
          impureRevenueRatioPct: impurePct, interestIncomeUsd: intInc, totalRevenueUsd: rev,
          xbrlCitation: prohibited ? prohibitedReason : mediaBorderlineReason ? mediaBorderlineReason : rev ? `Revenue $${(rev / 1e9).toFixed(2)}B` : 'Missing XBRL revenue'
        },
        tier2: {
          status: debtPct36 === null || cashPct36 === null ? 'DOUBTFUL' : t2Pass ? 'PASS' : 'FAIL',
          score: t2Score, debtRatio36mPct: debtPct36, debtToAssetsPct, cashRatio36mPct: cashPct36,
          pitVolatilityWarning,
          totalDebtUsd: data.total_debt, totalAssetsUsd: data.total_assets, cashAndMarketableUsd: data.cash_and_marketable,
          xbrlCitation: (debtPct36 !== null || cashPct36 !== null) ? `Debt ${debtPct36 !== null ? `${debtPct36.toFixed(2)}%` : 'N/A'} (36M)${debtToAssetsPct !== null ? ` • ${debtToAssetsPct.toFixed(1)}% Assets` : ''} | Cash ${cashPct36 !== null ? `${cashPct36.toFixed(2)}%` : 'N/A'}` : 'Missing XBRL balance sheet'
        },
        tier3: {
          strictStatus: !t3PassStrict ? 'FAIL' : (ethicsBorderlineReason ? 'DOUBTFUL' : 'PASS'),
          standardStatus: !t3PassStandard ? 'FAIL' : (ethicsBorderlineReason ? 'DOUBTFUL' : 'PASS'),
          strictScore: t3StrictScore,
          standardScore: t3StandardScore,
          ethicsBorderlineReason,
          dodRatioPct: dodRatio, dodAwardsUsd: dodUsd, sipriMatch, kineticDodUsd,
          pacDisbursements4yrUsd: pacUsd, pacMatchedEntity: data.pac_matched_entity,
          pacApiChecked: Boolean(data.pac_api_checked), ldaFlag, ldaApiChecked: Boolean(data.lda_api_checked),
          geopoliticalFlag: geoFlag,
          subsidiaries: etfHoldings || [{ name: `${data.company_name || data.ticker} Operating Entity`, jurisdiction: 'SEC / USAspending / Geopolitical', status: t3Pass ? 'CLEAN' : (ethicsBorderlineReason ? 'REVIEW' : 'FLAGGED'), note: geoFlag ? geoFlag.summary : (ethicsBorderlineReason || 'Screened via backend Tier 3 pipeline.') }]
        },
        etfHoldings,
        sharesOutstanding: data.shares_outstanding || 1000000000
      };
    }

    /* 4.2% Opacity Inline SVG Girih Lattice Canvas Background */
    function GirihBackground() {
      return (
        <svg className="fixed inset-0 w-full h-full pointer-events-none z-0" aria-hidden="true">
          <defs>
            <pattern id="girih-lattice" width="120" height="120" patternUnits="userSpaceOnUse">
              <g stroke="#D4AF37" strokeWidth="0.7" fill="none" opacity="0.042">
                <polygon points="60,8 75,23 97,23 97,45 112,60 97,75 97,97 75,97 60,112 45,97 23,97 23,75 8,60 23,45 23,23 45,23" />
                <polygon points="60,24 71,35 85,35 85,49 96,60 85,71 85,85 71,85 60,96 49,85 35,85 35,71 24,60 35,49 35,35 49,35" />
                <rect x="44" y="44" width="32" height="32" />
                <rect x="44" y="44" width="32" height="32" transform="rotate(45 60 60)" />
                <line x1="0" y1="60" x2="8" y2="60" />
                <line x1="112" y1="60" x2="120" y2="60" />
                <line x1="60" y1="0" x2="60" y2="8" />
                <line x1="60" y1="112" x2="60" y2="120" />
                <line x1="0" y1="0" x2="23" y2="23" />
                <line x1="120" y1="0" x2="97" y2="23" />
                <line x1="0" y1="120" x2="23" y2="97" />
                <line x1="120" y1="120" x2="97" y2="97" />
                <circle cx="60" cy="60" r="4" />
              </g>
            </pattern>
          </defs>
          <rect width="100%" height="100%" fill="url(#girih-lattice)" />
        </svg>
      );
    }

    /* Synchronized Brushed-Gold 8-Point Rub el Hizb Brand Mark (matches favicon.svg 1:1) */
    function RubElHizbBrandMark({ size = 34 }) {
      return (
        <svg width={size} height={size} viewBox="0 0 64 64" className="shrink-0" aria-hidden="true">
          <rect x="2" y="2" width="60" height="60" rx="4" fill="#06120C" stroke="#C8A24A" strokeWidth="2.2" />
          <rect x="6" y="6" width="52" height="52" rx="2" fill="none" stroke="#183D2A" strokeWidth="1" />
          <rect x="15.5" y="15.5" width="33" height="33" fill="#0D291B" stroke="#C8A24A" strokeWidth="2.8" />
          <rect x="15.5" y="15.5" width="33" height="33" transform="rotate(45 32 32)" fill="#0D291B" stroke="#C8A24A" strokeWidth="2.8" />
          <rect x="15.5" y="15.5" width="33" height="33" fill="none" stroke="#C8A24A" strokeWidth="2.8" />
          <circle cx="32" cy="32" r="10.5" fill="#06120C" stroke="#C8A24A" strokeWidth="1.4" />
          <circle cx="32" cy="32" r="4" fill="#E6CA7A" />
        </svg>
      );
    }

    /* Ornamental Geometric Section Divider */
    function IslamicRuleDivider({ label }) {
      return (
        <div className="flex items-center gap-3 my-6" aria-hidden={!label}>
          <div className="h-px flex-1 bg-[#1D3B2C]" />
          <svg width="14" height="14" viewBox="0 0 16 16" className="shrink-0 text-[#D4AF37]/80" aria-hidden="true">
            <rect x="3.5" y="3.5" width="9" height="9" fill="none" stroke="currentColor" strokeWidth="1.1" />
            <rect x="3.5" y="3.5" width="9" height="9" transform="rotate(45 8 8)" fill="none" stroke="currentColor" strokeWidth="1.1" />
            <circle cx="8" cy="8" r="1.4" fill="currentColor" />
          </svg>
          {label && <span className="font-tabular text-[10px] uppercase tracking-[0.18em] text-[#D4AF37]">{label}</span>}
          {label && (
            <svg width="14" height="14" viewBox="0 0 16 16" className="shrink-0 text-[#D4AF37]/80" aria-hidden="true">
              <rect x="3.5" y="3.5" width="9" height="9" fill="none" stroke="currentColor" strokeWidth="1.1" />
              <rect x="3.5" y="3.5" width="9" height="9" transform="rotate(45 8 8)" fill="none" stroke="currentColor" strokeWidth="1.1" />
              <circle cx="8" cy="8" r="1.4" fill="currentColor" />
            </svg>
          )}
          <div className="h-px flex-1 bg-[#1D3B2C]" />
        </div>
      );
    }

    /* ISC-Licensed Lucide Vector UI Icons (100% Free Commercial Use, Zero External CDN Dependency) */
    function UiIcon({ name, className = 'w-4 h-4' }) {
      const common = {
        viewBox: '0 0 24 24',
        fill: 'none',
        stroke: 'currentColor',
        strokeWidth: '1.85',
        strokeLinecap: 'round',
        strokeLinejoin: 'round',
        className: `shrink-0 ${className}`,
        'aria-hidden': 'true'
      };
      switch (name) {
        case 'shield-check':
          return <svg {...common}><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z" /><path d="m9 12 2 2 4-4" /></svg>;
        case 'shield-alert':
          return <svg {...common}><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z" /><path d="M12 8v4" /><path d="M12 16h.01" /></svg>;
        case 'scale':
          return <svg {...common}><path d="m16 16 3-8 3 8c-.87.65-1.92 1-3 1s-2.13-.35-3-1Z" /><path d="m2 16 3-8 3 8c-.87.65-1.92 1-3 1s-2.13-.35-3-1Z" /><path d="M7 21h10" /><path d="M12 3v18" /><path d="M3 7h2c2 0 5-1 7-2 2 1 5 2 7 2h2" /></svg>;
        case 'globe':
          return <svg {...common}><circle cx="12" cy="12" r="10" /><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20" /><path d="M2 12h20" /></svg>;
        case 'coins':
          return <svg {...common}><circle cx="8" cy="8" r="6" /><path d="M18.09 10.37A6 6 0 1 1 10.34 18" /><path d="M7 6h1v4" /><path d="m16.71 13.88.7.71-2.82 2.82" /></svg>;
        case 'sparkles':
          return <svg {...common}><path d="M9.937 15.5A2 2 0 0 0 8.5 14.063l-6.135-1.582a.5.5 0 0 1 0-.962L8.5 9.936A2 2 0 0 0 9.937 8.5l1.582-6.135a.5.5 0 0 1 .963 0L14.063 8.5A2 2 0 0 0 15.5 9.937l6.135 1.581a.5.5 0 0 1 0 .964L15.5 14.063a2 2 0 0 0-1.437 1.437l-1.582 6.135a.5.5 0 0 1-.963 0z" /><path d="M20 3v4" /><path d="M22 5h-4" /></svg>;
        case 'radar':
          return <svg {...common}><path d="M19.07 4.93A10 10 0 0 0 6.99 3.34" /><path d="M4 6h.01" /><path d="M2.29 9.62A10 10 0 1 0 21.31 8.35" /><path d="M16.24 7.76A6 6 0 1 0 8.23 16.67" /><path d="M12 18h.01" /><path d="M17.99 11.66A6 6 0 0 1 15.77 16.67" /><circle cx="12" cy="12" r="2" /><path d="m13.41 10.59 5.66-5.66" /></svg>;
        case 'arrow-left':
          return <svg {...common}><path d="m12 19-7-7 7-7" /><path d="M19 12H5" /></svg>;
        case 'refresh':
          return <svg {...common}><path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8" /><path d="M21 3v5h-5" /><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16" /><path d="M8 16H3v5" /></svg>;
        case 'external-link':
          return <svg {...common}><path d="M15 3h6v6" /><path d="M10 14 21 3" /><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6" /></svg>;
        case 'download':
          return <svg {...common}><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" /><polyline points="7 10 12 15 17 10" /><line x1="12" x2="12" y1="15" y2="3" /></svg>;
        case 'file-text':
          return <svg {...common}><path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z" /><path d="M14 2v4a2 2 0 0 0 2 2h4" /><path d="M10 9H8" /><path d="M16 13H8" /><path d="M16 17H8" /></svg>;
        case 'newspaper':
          return <svg {...common}><path d="M4 22h16a2 2 0 0 0 2-2V4a2 2 0 0 0-2-2H8a2 2 0 0 0-2 2v16a2 2 0 0 1-2 2Zm0 0a2 2 0 0 1-2-2v-9c0-1.1.9-2 2-2h2" /><path d="M18 14h-8" /><path d="M15 18h-5" /><path d="M10 6h8v4h-8V6Z" /></svg>;
        case 'arrow-up-right':
          return <svg {...common}><path d="M7 7h10v10" /><path d="M7 17 17 7" /></svg>;
        case 'building':
          return <svg {...common}><rect width="16" height="20" x="4" y="2" rx="2" ry="2" /><path d="M9 22v-4h6v4" /><path d="M8 6h.01" /><path d="M16 6h.01" /><path d="M12 6h.01" /><path d="M12 10h.01" /><path d="M12 14h.01" /><path d="M16 10h.01" /><path d="M16 14h.01" /><path d="M8 10h.01" /><path d="M8 14h.01" /></svg>;
        case 'layers':
          return <svg {...common}><path d="m12.83 2.18a2 2 0 0 0-1.66 0L2.6 6.08a1 1 0 0 0 0 1.83l8.58 3.91a2 2 0 0 0 1.66 0l8.58-3.9a1 1 0 0 0 0-1.83Z" /><path d="m22 17.65-9.17 4.16a2 2 0 0 1-1.66 0L2 17.65" /><path d="m22 12.65-9.17 4.16a2 2 0 0 1-1.66 0L2 12.65" /></svg>;
        case 'cpu':
          return <svg {...common}><rect width="16" height="16" x="4" y="4" rx="2" /><rect width="6" height="6" x="9" y="9" rx="1" /><path d="M15 2v2" /><path d="M15 20v2" /><path d="M2 15h2" /><path d="M2 9h2" /><path d="M20 15h2" /><path d="M20 9h2" /><path d="M9 2v2" /><path d="M9 20v2" /></svg>;
        case 'heart-pulse':
          return <svg {...common}><path d="M19 14c1.49-1.46 3-3.21 3-5.5A5.5 5.5 0 0 0 16.5 3c-1.76 0-3 .5-4.5 2-1.5-1.5-2.74-2-4.5-2A5.5 5.5 0 0 0 2 8.5c0 2.3 1.5 4.05 3 5.5l7 7Z" /><path d="M3.22 12H9.5l.5-1 2 4.5 2-7 1.5 3.5h5.27" /></svg>;
        case 'landmark':
          return <svg {...common}><line x1="3" x2="21" y1="22" y2="22" /><line x1="6" x2="6" y1="18" y2="11" /><line x1="10" x2="10" y1="18" y2="11" /><line x1="14" x2="14" y1="18" y2="11" /><line x1="18" x2="18" y1="18" y2="11" /><polygon points="12 2 20 7 4 7" /></svg>;
        case 'zap':
          return <svg {...common}><path d="M4 14a1 1 0 0 1-.78-1.63l9.9-10.2a.5.5 0 0 1 .86.46l-1.92 6.02A1 1 0 0 0 13 10h7a1 1 0 0 1 .78 1.63l-9.9 10.2a.5.5 0 0 1-.86-.46l1.92-6.02A1 1 0 0 0 11 14z" /></svg>;
        case 'shopping-bag':
          return <svg {...common}><path d="M6 2 3 6v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V6l-3-4Z" /><path d="M3 6h18" /><path d="M16 10a4 4 0 0 1-8 0" /></svg>;
        case 'factory':
          return <svg {...common}><path d="M2 20a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2V8l-7 5V8l-7 5V4a2 2 0 0 0-2-2H4a2 2 0 0 0-2 2Z" /><path d="M17 18h1" /><path d="M12 18h1" /><path d="M7 18h1" /></svg>;
        case 'wine':
          return <svg {...common}><path d="M8 22h8" /><path d="M7 10h10" /><path d="M12 15v7" /><path d="M12 15a5 5 0 0 0 5-5c0-2-.5-4-2-8H9c-1.5 4-2 6-2 8a5 5 0 0 0 5 5Z" /></svg>;
        case 'cigarette':
          return <svg {...common}><path d="M17 12H3a1 1 0 0 0-1 1v2a1 1 0 0 0 1 1h14" /><path d="M18 8c0-2.5-2-2.5-2-5" /><path d="M21 16a1 1 0 0 0 1-1v-2a1 1 0 0 0-1-1" /><path d="M22 8c0-2.5-2-2.5-2-5" /><path d="M7 12v4" /></svg>;
        case 'dice':
          return <svg {...common}><rect width="18" height="18" x="3" y="3" rx="2" ry="2" /><path d="M16 8h.01" /><path d="M8 8h.01" /><path d="M8 16h.01" /><path d="M16 16h.01" /><path d="M12 12h.01" /></svg>;
        case 'crosshair':
          return <svg {...common}><circle cx="12" cy="12" r="10" /><line x1="22" x2="18" y1="12" y2="12" /><line x1="6" x2="2" y1="12" y2="12" /><line x1="12" x2="12" y1="6" y2="2" /><line x1="12" x2="12" y1="22" y2="18" /></svg>;
        case 'ban':
          return <svg {...common}><circle cx="12" cy="12" r="10" /><path d="m4.9 4.9 14.2 14.2" /></svg>;
        case 'alert-triangle':
          return <svg {...common}><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3" /><path d="M12 9v4" /><path d="M12 17h.01" /></svg>;
        default:
          return <svg {...common}><path d="M16 20V4a2 2 0 0 0-2-2h-4a2 2 0 0 0-2 2v16" /><rect width="20" height="14" x="2" y="6" rx="2" /></svg>;
      }
    }

    function sectorIconName(sector, assetType) {
      if (assetType === 'ETF') return 'layers';
      const s = (sector || '').toLowerCase();
      if (s.includes('tech') || s.includes('semiconductor') || s.includes('communication')) return 'cpu';
      if (s.includes('health') || s.includes('pharma') || s.includes('bio')) return 'heart-pulse';
      if (s.includes('financ') || s.includes('bank') || s.includes('insur')) return 'landmark';
      if (s.includes('energy') || s.includes('utilit')) return 'zap';
      if (s.includes('consumer') || s.includes('retail')) return 'shopping-bag';
      if (s.includes('industr') || s.includes('manuf')) return 'factory';
      if (s.includes('real estate')) return 'building';
      if (s.includes('material')) return 'layers';
      return 'briefcase';
    }

    function prohibitedIconName(category) {
      const c = (category || '').toLowerCase();
      if (c.includes('alcohol') || c.includes('khamr')) return 'wine';
      if (c.includes('tobacco') || c.includes('nicotine') || c.includes('cannabis') || c.includes('vaping')) return 'cigarette';
      if (c.includes('gambl') || c.includes('casino') || c.includes('betting') || c.includes('loot')) return 'dice';
      if (c.includes('weapon') || c.includes('defense') || c.includes('dod') || c.includes('sipri') || c.includes('surveillance') || c.includes('occupation')) return 'crosshair';
      if (c.includes('bank') || c.includes('riba') || c.includes('debt') || c.includes('cash') || c.includes('interest') || c.includes('credit') || c.includes('insurance')) return 'landmark';
      if (c.includes('pac') || c.includes('lobby') || c.includes('sovereign')) return 'globe';
      if (c.includes('pork') || c.includes('swine') || c.includes('adult') || c.includes('preferred')) return 'ban';
      return 'alert-triangle';
    }

    /* Original Public-Domain Octagonal Geometric Ticker Monogram Emblem (100% Trademark-Free) */
    function TickerEmblem({ ticker, size = 32 }) {
      const sym = (ticker || '?').toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 4) || '?';
      let hash = 0;
      for (let i = 0; i < sym.length; i++) hash = ((hash << 5) - hash) + sym.charCodeAt(i);
      const palettes = [
        { bg: '#064E3B', stroke: '#D4AF37', text: '#F3DC8B' },
        { bg: '#0D3B2E', stroke: '#10B981', text: '#A7F3D0' },
        { bg: '#1B2E24', stroke: '#E9CE73', text: '#F3DC8B' },
        { bg: '#0E2A22', stroke: '#34D399', text: '#D1FAE5' }
      ];
      const pal = palettes[Math.abs(hash) % palettes.length];
      const fontSize = sym.length <= 2 ? 17 : sym.length === 3 ? 13.5 : 10.5;
      return (
        <svg width={size} height={size} viewBox="0 0 48 48" className="shrink-0" aria-hidden="true">
          <polygon points="15,3 33,3 45,15 45,33 33,45 15,45 3,33 3,15" fill={pal.bg} stroke={pal.stroke} strokeWidth="1.8" />
          <polygon points="17,7 31,7 41,17 41,31 31,41 17,41 7,31 7,17" fill="none" stroke={pal.stroke} strokeWidth="0.65" strokeOpacity="0.4" />
          <text x="24" y="25" textAnchor="middle" dominantBaseline="central" fill={pal.text} fontSize={fontSize} fontWeight="700" fontFamily="'JetBrains Mono', 'SF Mono', monospace" letterSpacing="-0.02em">{sym}</text>
        </svg>
      );
    }

    /* 0-100 Radial Compliance Gauge Framed by Thin Brushed-Gold 8-Point Rub el Hizb Octagram */
    function RadialComplianceGauge({ score, status }) {
      const r = 64, c = 2 * Math.PI * r;
      const val = score == null ? 0 : Math.max(0, Math.min(100, score));
      const strokeColor = status === 'DOUBTFUL_AUDIT_REQUIRED'
        ? '#D4AF37'
        : status === 'NON_COMPLIANT'
          ? '#EF4444'
          : '#10B981';

      return (
        <div className="relative flex items-center justify-center w-48 h-48 mx-auto select-none">
          <svg className="absolute inset-0 w-full h-full pointer-events-none" viewBox="0 0 220 220" aria-hidden="true">
            <rect x="34" y="34" width="152" height="152" rx="4" fill="none" stroke="#D4AF37" strokeWidth="1.05" strokeOpacity="0.68" />
            <rect x="34" y="34" width="152" height="152" rx="4" fill="none" stroke="#D4AF37" strokeWidth="1.05" strokeOpacity="0.68" transform="rotate(45 110 110)" />
            <circle cx="110" cy="110" r="82" fill="none" stroke="#D4AF37" strokeWidth="0.65" strokeDasharray="2 4" strokeOpacity="0.42" />
            {[0, 45, 90, 135, 180, 225, 270, 315].map((deg) => {
              const rad = (deg * Math.PI) / 180;
              const x = 110 + 107.5 * Math.cos(rad);
              const y = 110 + 107.5 * Math.sin(rad);
              return <circle key={deg} cx={x.toFixed(1)} cy={y.toFixed(1)} r="1.6" fill="#F3DC8B" opacity="0.72" />;
            })}
          </svg>

          <svg className="w-36 h-36 transform -rotate-90 relative z-10" viewBox="0 0 160 160">
            <circle cx="80" cy="80" r={r} stroke="rgba(29,59,44,0.9)" strokeWidth="9" fill="#070D0A" />
            <circle
              className="gauge-ring"
              cx="80"
              cy="80"
              r={r}
              stroke={strokeColor}
              strokeWidth="9"
              strokeDasharray={c}
              strokeDashoffset={c - (val / 100) * c}
              strokeLinecap="butt"
              fill="transparent"
            />
          </svg>

          <div className="absolute inset-0 z-20 flex flex-col items-center justify-center text-center">
            <span className="font-tabular text-3xl font-bold tracking-tight text-[#F7F2E2]">
              {status === 'DOUBTFUL_AUDIT_REQUIRED' ? 'N/A' : val.toFixed(1)}
            </span>
            <span className="text-[10px] font-semibold uppercase tracking-[0.22em] text-[#D4AF37] mt-0.5">
              {status === 'DOUBTFUL_AUDIT_REQUIRED' ? 'Audit Req' : '/ 100 Index'}
            </span>
          </div>
        </div>
      );
    }

    /* Marked Threshold Bar for Tier 1 (<5%), Tier 2 (<30%), Tier 3 (<1%) */
    function ThresholdBar({ label, valuePct, thresholdPct, maxScalePct, unit = '%', breached = false, nullLabel = 'N/A' }) {
      const hasVal = valuePct !== null && valuePct !== undefined && !Number.isNaN(valuePct);
      const fillPct = hasVal ? Math.min(100, Math.max(0, (valuePct / maxScalePct) * 100)) : 0;
      const markerPct = Math.min(96, Math.max(4, (thresholdPct / maxScalePct) * 100));
      const isFail = breached || (hasVal && valuePct >= thresholdPct);
      const isNear = !isFail && hasVal && valuePct >= thresholdPct * 0.78;
      const barColor = isFail
        ? 'bg-[#EF4444]'
        : isNear
          ? 'bg-[#D4AF37]'
          : 'bg-[#10B981]';

      return (
        <div className="space-y-1.5">
          <div className="flex items-baseline justify-between gap-2 text-[11px]">
            <span className="text-[#CBD7D0] font-medium min-w-0 leading-snug">{label}</span>
            <div className="flex items-baseline gap-2 font-tabular shrink-0 whitespace-nowrap">
              <span className={`font-semibold ${isFail ? 'text-[#FCA5A5]' : hasVal ? 'text-[#6EE7B7]' : 'text-[#F3DC8B]'}`}>
                {hasVal ? `${valuePct.toFixed(2)}${unit}` : nullLabel}
              </span>
              <span className="text-[10px] text-[#D4AF37]/80 whitespace-nowrap">
                &lt;{thresholdPct}{unit}
              </span>
            </div>
          </div>
          <div className="relative h-2 rounded-[4px] bg-[#070D0A] border border-[#1D3B2C] overflow-visible">
            <div className={`tier-bar h-full rounded-[3px] ${barColor}`} style={{ width: `${fillPct}%` }} />
            <div
              className="absolute -top-0.5 -bottom-0.5 w-[2px] bg-[#F3DC8B]"
              style={{ left: `${markerPct}%` }}
              title={`Whitepaper threshold: <${thresholdPct}${unit}`}
            />
          </div>
        </div>
      );
    }

    /* TradingView Lightweight Charts Dark Emerald-and-Gold OHLCV Component (with Interactive SVG OHLCV Fallback) */
    function TradingViewOHLCVChart({ bars, timeframe, ticker }) {
      const containerRef = useRef(null);
      const chartRef = useRef(null);
      const [chartMode, setChartMode] = useState('candle');
      const [hoveredBar, setHoveredBar] = useState(null);
      const [svgHoverIdx, setSvgHoverIdx] = useState(null);
      const [libAvailable, setLibAvailable] = useState(() => Boolean(window.LightweightCharts));

      useEffect(() => {
        setHoveredBar(null);
        setSvgHoverIdx(null);
      }, [ticker, timeframe]);

      const normalizedBars = useMemo(() => {
        if (!Array.isArray(bars) || bars.length === 0) return [];
        const isIntraday = timeframe === '1D' || timeframe === '5D';
        const map = new Map();
        for (const b of bars) {
          if (b == null) continue;
          const closeVal = b.c ?? b.close;
          const rawTime = b.t ?? b.time;
          if (closeVal == null || rawTime == null) continue;
          let timeVal;
          let rawLabel = String(rawTime);
          if (typeof rawTime === 'number' && Number.isFinite(rawTime)) {
            timeVal = rawTime;
            rawLabel = new Date(rawTime * 1000).toISOString().slice(0, 16).replace('T', ' ');
          } else if (isIntraday || rawLabel.includes(':')) {
            const cleaned = rawLabel.replace(' ', 'T');
            const iso = cleaned.endsWith('Z') ? cleaned : (cleaned.length === 16 ? `${cleaned}:00Z` : `${cleaned}Z`);
            const ts = Math.floor(Date.parse(iso) / 1000);
            if (!Number.isFinite(ts)) continue;
            timeVal = ts;
          } else {
            timeVal = rawLabel.slice(0, 10);
          }
          const oVal = Number(b.o ?? b.open ?? closeVal);
          const hVal = Number(b.h ?? b.high ?? closeVal);
          const lVal = Number(b.l ?? b.low ?? closeVal);
          const cVal = Number(closeVal);
          const vVal = Number(b.v ?? b.volume ?? 0);
          if (!Number.isFinite(oVal) || !Number.isFinite(hVal) || !Number.isFinite(lVal) || !Number.isFinite(cVal)) continue;
          map.set(timeVal, {
            time: timeVal,
            rawT: rawLabel,
            open: oVal,
            high: hVal,
            low: lVal,
            close: cVal,
            volume: Number.isFinite(vVal) ? vVal : 0
          });
        }
        return Array.from(map.values()).sort((a, b) => (a.time < b.time ? -1 : a.time > b.time ? 1 : 0));
      }, [bars, timeframe]);

      useEffect(() => {
        if (!window.LightweightCharts) {
          setLibAvailable(false);
          return;
        }
        setLibAvailable(true);
        const el = containerRef.current;
        if (!el) return;

        let ro = null;
        try {
          if (chartRef.current) {
            chartRef.current.remove();
            chartRef.current = null;
          }

          const chart = window.LightweightCharts.createChart(el, {
          width: el.clientWidth || 640,
          height: el.clientHeight || 380,
          layout: {
            background: { type: 'solid', color: '#060B09' },
            textColor: '#9EB3A7',
            fontFamily: "'JetBrains Mono', 'SF Mono', monospace",
            fontSize: 11
          },
          grid: {
            vertLines: { color: 'rgba(16, 185, 129, 0.06)' },
            horzLines: { color: 'rgba(212, 175, 55, 0.07)' }
          },
          crosshair: {
            mode: window.LightweightCharts.CrosshairMode.Normal,
            vertLine: { color: 'rgba(212, 175, 55, 0.55)', width: 1, style: 2, labelBackgroundColor: '#064E3B' },
            horzLine: { color: 'rgba(212, 175, 55, 0.55)', width: 1, style: 2, labelBackgroundColor: '#064E3B' }
          },
          rightPriceScale: {
            borderColor: 'rgba(16, 185, 129, 0.16)',
            scaleMargins: { top: 0.08, bottom: 0.22 },
            autoScale: true
          },
          timeScale: {
            borderColor: 'rgba(16, 185, 129, 0.16)',
            timeVisible: timeframe === '1D' || timeframe === '5D',
            secondsVisible: false,
            fixLeftEdge: true,
            fixRightEdge: true,
            lockVisibleTimeRangeOnResize: true,
            rightOffset: 0,
            minBarSpacing: 1.5
          },
          handleScale: {
            mouseWheel: true,
            pinch: true,
            axisPressedMouseMove: { time: true, price: false },
            axisDoubleClickReset: { time: true, price: true }
          },
          handleScroll: {
            mouseWheel: true,
            pressedMouseMove: true,
            horzTouchDrag: true,
            vertTouchDrag: false
          }
        });
        chartRef.current = chart;

        let mainSeries;
        if (chartMode === 'candle') {
          mainSeries = chart.addCandlestickSeries({
            upColor: '#10B981',
            downColor: '#D4AF37',
            borderUpColor: '#34D399',
            borderDownColor: '#E9CE73',
            wickUpColor: '#10B981',
            wickDownColor: '#D4AF37'
          });
          mainSeries.setData(normalizedBars.map((b) => ({
            time: b.time, open: b.open, high: b.high, low: b.low, close: b.close
          })));
        } else {
          mainSeries = chart.addAreaSeries({
            lineColor: '#10B981',
            topColor: 'rgba(16, 185, 129, 0.34)',
            bottomColor: 'rgba(6, 78, 59, 0.02)',
            lineWidth: 2,
            crosshairMarkerBackgroundColor: '#D4AF37',
            crosshairMarkerBorderColor: '#080B09'
          });
          mainSeries.setData(normalizedBars.map((b) => ({ time: b.time, value: b.close })));
        }

        const volSeries = chart.addHistogramSeries({
          priceFormat: { type: 'volume' },
          priceScaleId: 'volume'
        });
        chart.priceScale('volume').applyOptions({
          scaleMargins: { top: 0.80, bottom: 0 }
        });
        volSeries.setData(normalizedBars.map((b) => ({
          time: b.time,
          value: b.volume,
          color: b.close >= b.open ? 'rgba(16, 185, 129, 0.28)' : 'rgba(212, 175, 55, 0.24)'
        })));

        if (normalizedBars.length > 0) {
          chart.timeScale().fitContent();
        }

        const lookupByTime = new Map(normalizedBars.map((b) => [String(b.time), b]));
        chart.subscribeCrosshairMove((param) => {
          if (!param || !param.time) {
            setHoveredBar(null);
            return;
          }
          const key = typeof param.time === 'object'
            ? `${param.time.year}-${String(param.time.month).padStart(2, '0')}-${String(param.time.day).padStart(2, '0')}`
            : String(param.time);
          setHoveredBar(lookupByTime.get(key) || null);
        });

          ro = typeof ResizeObserver !== 'undefined'
            ? new ResizeObserver((entries) => {
                for (const entry of entries) {
                  const w = Math.floor(entry.contentRect.width);
                  const h = Math.floor(entry.contentRect.height);
                  if (w > 0 && chartRef.current) {
                    chartRef.current.applyOptions(h > 0 ? { width: w, height: h } : { width: w });
                  }
                }
              })
            : null;
          if (ro) ro.observe(el);
        } catch (chartErr) {
          console.error('Chart render fallback:', chartErr);
          setLibAvailable(false);
        }

        return () => {
          try { if (ro) ro.disconnect(); } catch (_) {}
          if (chartRef.current) {
            try { chartRef.current.remove(); } catch (_) {}
            chartRef.current = null;
          }
        };
      }, [normalizedBars, chartMode, timeframe, ticker]);

      const svgMetrics = useMemo(() => {
        if (!normalizedBars.length) return null;
        const sample = normalizedBars.length > 140
          ? normalizedBars.filter((_, idx) => idx % Math.ceil(normalizedBars.length / 140) === 0 || idx === normalizedBars.length - 1)
          : normalizedBars;
        const lows = sample.map((b) => b.low);
        const highs = sample.map((b) => b.high);
        const vols = sample.map((b) => b.volume || 0);
        const minP = Math.min(...lows);
        const maxP = Math.max(...highs);
        const range = Math.max(0.01, maxP - minP);
        const maxV = Math.max(1, ...vols);
        const W = 720, H = 300, priceTop = 18, priceH = 212, volTop = 242, volH = 44;
        const step = W / Math.max(1, sample.length);
        const barW = Math.max(2, Math.min(7, step * 0.65));
        const yOf = (p) => priceTop + (1 - (p - minP) / range) * priceH;
        const points = sample.map((b, i) => ({
          b,
          x: i * step + step / 2,
          yO: yOf(b.open),
          yH: yOf(b.high),
          yL: yOf(b.low),
          yC: yOf(b.close),
          vH: ((b.volume || 0) / maxV) * volH,
          up: b.close >= b.open
        }));
        const linePath = points.map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x.toFixed(1)},${p.yC.toFixed(1)}`).join(' ');
        const areaPath = `${linePath} L ${points[points.length - 1].x.toFixed(1)},${priceTop + priceH} L ${points[0].x.toFixed(1)},${priceTop + priceH} Z`;
        return { points, barW, W, H, priceTop, priceH, volTop, volH, minP, maxP, linePath, areaPath };
      }, [normalizedBars]);

      const activeSvgPoint = (svgHoverIdx !== null && svgMetrics?.points[svgHoverIdx]) ? svgMetrics.points[svgHoverIdx] : null;
      const latestBar = hoveredBar || activeSvgPoint?.b || normalizedBars[normalizedBars.length - 1] || null;

      return (
        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-tabular px-1">
            {latestBar ? (
              <div className="flex flex-wrap items-center gap-3 text-emerald-100/80">
                <span className="text-[#D4AF37] font-semibold">{latestBar.rawT}</span>
                <span>O <strong className="text-white">${latestBar.open.toFixed(2)}</strong></span>
                <span>H <strong className="text-emerald-300">${latestBar.high.toFixed(2)}</strong></span>
                <span>L <strong className="text-[#E9CE73]">${latestBar.low.toFixed(2)}</strong></span>
                <span>C <strong className="text-white">${latestBar.close.toFixed(2)}</strong></span>
                {latestBar.volume > 0 && (
                  <span className="text-emerald-100/60">Vol {(latestBar.volume / 1e6).toFixed(2)}M</span>
                )}
              </div>
            ) : (
              <span className="text-emerald-100/50">Loading OHLCV market feed...</span>
            )}
            <div className="flex items-center gap-3 text-[11px] font-tabular shrink-0">
              {libAvailable && (
                <button
                  type="button"
                  onClick={() => chartRef.current?.timeScale().fitContent()}
                  className="text-emerald-200/55 hover:text-[#F3DC8B] transition-colors"
                  title="Reset chart zoom"
                >
                  Reset
                </button>
              )}
              <span className="text-emerald-900/80">|</span>
              <button
                type="button"
                onClick={() => setChartMode('candle')}
                className={`pb-0.5 border-b transition-colors ${chartMode === 'candle' ? 'border-[#D4AF37] text-[#F3DC8B] font-semibold' : 'border-transparent text-emerald-100/55 hover:text-white'}`}
              >
                OHLCV
              </button>
              <button
                type="button"
                onClick={() => setChartMode('area')}
                className={`pb-0.5 border-b transition-colors ${chartMode === 'area' ? 'border-[#D4AF37] text-[#F3DC8B] font-semibold' : 'border-transparent text-emerald-100/55 hover:text-white'}`}
              >
                Area
              </button>
            </div>
          </div>

          <div className="relative rounded-lg overflow-hidden border border-[#1D3B2C] bg-[#060B09]">
            {libAvailable ? (
              <div ref={containerRef} className="w-full h-[300px] sm:h-[380px] lg:h-[430px] 2xl:h-[500px]" />
            ) : svgMetrics ? (
              <svg
                viewBox={`0 0 ${svgMetrics.W} ${svgMetrics.H}`}
                className="w-full h-[300px] sm:h-[380px] lg:h-[430px] 2xl:h-[500px] cursor-crosshair block"
                onMouseMove={(e) => {
                  const rect = e.currentTarget.getBoundingClientRect();
                  const rel = Math.max(0, Math.min(1, (e.clientX - rect.left) / Math.max(1, rect.width)));
                  setSvgHoverIdx(Math.round(rel * (svgMetrics.points.length - 1)));
                }}
                onMouseLeave={() => setSvgHoverIdx(null)}
              >
                <defs>
                  <linearGradient id="emAreaGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#10B981" stopOpacity="0.34" />
                    <stop offset="100%" stopColor="#064E3B" stopOpacity="0.02" />
                  </linearGradient>
                </defs>
                {[0.2, 0.4, 0.6, 0.8].map((f) => (
                  <line key={f} x1="0" x2={svgMetrics.W} y1={svgMetrics.priceTop + svgMetrics.priceH * f} y2={svgMetrics.priceTop + svgMetrics.priceH * f} stroke="rgba(212,175,55,0.08)" strokeWidth="1" />
                ))}
                {chartMode === 'area' ? (
                  <g>
                    <path d={svgMetrics.areaPath} fill="url(#emAreaGrad)" />
                    <path d={svgMetrics.linePath} fill="none" stroke="#10B981" strokeWidth="2.2" />
                  </g>
                ) : (
                  <g>
                    {svgMetrics.points.map((p, i) => {
                      const col = p.up ? '#10B981' : '#D4AF37';
                      const topY = Math.min(p.yO, p.yC);
                      const bodyH = Math.max(1.5, Math.abs(p.yC - p.yO));
                      return (
                        <g key={i}>
                          <line x1={p.x} x2={p.x} y1={p.yH} y2={p.yL} stroke={col} strokeWidth="1.1" />
                          <rect x={p.x - svgMetrics.barW / 2} y={topY} width={svgMetrics.barW} height={bodyH} fill={col} rx="0.6" />
                        </g>
                      );
                    })}
                  </g>
                )}
                <g>
                  {svgMetrics.points.map((p, i) => (
                    <rect
                      key={i}
                      x={p.x - svgMetrics.barW / 2}
                      y={svgMetrics.volTop + svgMetrics.volH - p.vH}
                      width={svgMetrics.barW}
                      height={Math.max(1, p.vH)}
                      fill={p.up ? 'rgba(16,185,129,0.28)' : 'rgba(212,175,55,0.24)'}
                    />
                  ))}
                </g>
                {activeSvgPoint && (
                  <g>
                    <line x1={activeSvgPoint.x} x2={activeSvgPoint.x} y1="6" y2={svgMetrics.H - 6} stroke="#D4AF37" strokeWidth="1" strokeDasharray="3 3" opacity="0.75" />
                    <line x1="0" x2={svgMetrics.W} y1={activeSvgPoint.yC} y2={activeSvgPoint.yC} stroke="#D4AF37" strokeWidth="1" strokeDasharray="3 3" opacity="0.55" />
                    <circle cx={activeSvgPoint.x} cy={activeSvgPoint.yC} r="4" fill="#D4AF37" stroke="#080B09" strokeWidth="1.5" />
                  </g>
                )}
              </svg>
            ) : null}
            {normalizedBars.length === 0 && (
              <div className="absolute inset-0 flex items-center justify-center bg-[#0A100D]/80 text-xs text-emerald-100/60">
                Awaiting live OHLCV bars for {ticker}...
              </div>
            )}
          </div>
        </div>
      );
    }

    function computeTreemapRects(items, x, y, w, h) {
      const valid = items.filter((it) => (it.weight || 0) > 0).sort((a, b) => b.weight - a.weight);
      if (!valid.length || w <= 0 || h <= 0) return [];
      const total = valid.reduce((s, it) => s + it.weight, 0);
      if (total <= 0) return [];
      const out = [];
      let cx = x, cy = y, cw = w, ch = h;
      let rem = valid.slice();
      let remSum = total;
      while (rem.length > 0) {
        const horizontal = cw >= ch;
        const side = horizontal ? ch : cw;
        let row = [rem[0]];
        let rowSum = rem[0].weight;
        const worst = (r, rSum) => {
          const areaFrac = rSum / remSum;
          const strip = (horizontal ? cw : ch) * areaFrac;
          if (strip <= 0) return Infinity;
          let maxRatio = 0;
          for (const item of r) {
            const len = side * (item.weight / rSum);
            if (len <= 0) continue;
            const ratio = Math.max(strip / len, len / strip);
            if (ratio > maxRatio) maxRatio = ratio;
          }
          return maxRatio;
        };
        let idx = 1;
        while (idx < rem.length) {
          const nextRow = [...row, rem[idx]];
          const nextSum = rowSum + rem[idx].weight;
          if (worst(nextRow, nextSum) <= worst(row, rowSum)) {
            row = nextRow;
            rowSum = nextSum;
            idx++;
          } else {
            break;
          }
        }
        const frac = rowSum / remSum;
        if (horizontal) {
          const stripW = cw * frac;
          let iy = cy;
          for (const item of row) {
            const ih = ch * (item.weight / rowSum);
            out.push({ ...item, rx: cx, ry: iy, rw: stripW, rh: ih });
            iy += ih;
          }
          cx += stripW;
          cw -= stripW;
        } else {
          const stripH = ch * frac;
          let ix = cx;
          for (const item of row) {
            const iw = cw * (item.weight / rowSum);
            out.push({ ...item, rx: ix, ry: cy, rw: iw, rh: stripH });
            ix += iw;
          }
          cy += stripH;
          ch -= stripH;
        }
        rem = rem.slice(row.length);
        remSum -= rowSum;
      }
      return out;
    }

    function heatTileStyle(changePct, isCompliantMode) {
      const pct = Number(changePct || 0);
      if (isCompliantMode) {
        if (pct >= 2.5) return { bg: '#146C43', border: 'rgba(212, 175, 55, 0.55)' };
        if (pct >= 0.75) return { bg: '#0F5132', border: 'rgba(52, 211, 153, 0.45)' };
        if (pct > -0.75) return { bg: '#132B20', border: 'rgba(212, 175, 55, 0.34)' };
        if (pct > -2.5) return { bg: '#5C2418', border: 'rgba(212, 175, 55, 0.42)' };
        return { bg: '#842029', border: 'rgba(248, 113, 113, 0.52)' };
      }
      if (pct >= 3.0) return { bg: '#15803D', border: 'rgba(52, 211, 153, 0.50)' };
      if (pct >= 1.0) return { bg: '#166534', border: 'rgba(52, 211, 153, 0.40)' };
      if (pct > 0.15) return { bg: '#114228', border: 'rgba(16, 185, 129, 0.34)' };
      if (pct >= -0.15) return { bg: '#1D2C25', border: 'rgba(134, 157, 144, 0.28)' };
      if (pct > -1.0) return { bg: '#7F1D1D', border: 'rgba(248, 113, 113, 0.42)' };
      return { bg: '#991B1B', border: 'rgba(252, 165, 165, 0.52)' };
    }

    function MarketHeatmap({ data, loading, mode, onModeChange, policyMode, onSelectTicker }) {
      const [hoveredStock, setHoveredStock] = useState(null);
      const sectors = data?.sectors || [];
      const sectorRects = useMemo(() => {
        const items = sectors.map((sec) => ({
          ...sec,
          weight: Math.max(1, (sec.stocks || []).reduce((s, st) => s + Math.max(1, st.market_cap_b || 10), 0)),
        }));
        return computeTreemapRects(items, 0, 0, 100, 100);
      }, [sectors]);

      return (
        <section className="obsidian-card p-4 sm:p-6 space-y-4">
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 sm:gap-4 pb-4 border-b border-[#1D3B2C]">
            <div className="flex flex-wrap items-center gap-2.5 sm:gap-3 min-w-0">
              <h3 className="font-luxury text-xl sm:text-2xl font-bold text-[#F7F2E2] flex items-center gap-2.5">
                <UiIcon name="layers" className="w-5 h-5 text-[#D4AF37]" />
                <span key={`hm-title-${mode}`} className={mode === 'compliant' ? 'swap-in-right' : 'swap-in-left'}>
                  {mode === 'compliant' ? 'Compliant Stock Market Map' : 'Standard Market Block Map'}
                </span>
              </h3>
              <span key={`hm-badge-${mode}-${policyMode}`} className={`font-tabular text-[11px] font-semibold px-2.5 py-0.5 rounded-[5px] bg-[#070D0A] border border-[#D4AF37]/45 text-[#F3DC8B] uppercase tracking-wider ${mode === 'compliant' ? 'swap-in-right' : 'swap-in-left'}`}>
                {mode === 'compliant' ? `${policyMode} COMPLIANT` : 'S&P / NASDAQ LEADERS'}
              </span>
            </div>
            <div className="flex flex-wrap items-center justify-between md:justify-end gap-4 sm:gap-5">
              <div className="hidden sm:flex items-center gap-1 text-[11px] font-tabular text-[#869D90]">
                <span>-3%</span>
                <span className="w-4 h-3 rounded-[2px] bg-[#991B1B]"></span>
                <span className="w-4 h-3 rounded-[2px] bg-[#7F1D1D]"></span>
                <span className="w-4 h-3 rounded-[2px] bg-[#1D2C25]"></span>
                <span className="w-4 h-3 rounded-[2px] bg-[#166534]"></span>
                <span className="w-4 h-3 rounded-[2px] bg-[#15803D]"></span>
                <span>+3%</span>
              </div>
              <div className="flex items-center gap-5 border-b border-[#1D3B2C] text-xs font-semibold">
                <button
                  onClick={() => onModeChange('standard')}
                  data-active={mode === 'standard'}
                  className={`tab-underline-item pb-2 -mb-px border-b-2 min-h-[36px] ${mode === 'standard' ? 'border-transparent text-[#F3DC8B]' : 'border-transparent text-[#869D90] hover:text-[#F7F2E2]'}`}
                >Standard Block Map</button>
                <button
                  onClick={() => onModeChange('compliant')}
                  data-active={mode === 'compliant'}
                  className={`tab-underline-item pb-2 -mb-px border-b-2 min-h-[36px] ${mode === 'compliant' ? 'border-transparent text-[#F3DC8B]' : 'border-transparent text-[#869D90] hover:text-[#F7F2E2]'}`}
                >Compliant Stock Map</button>
              </div>
            </div>
          </div>

          <div key={`hm-body-${mode}`} className={`relative w-full h-[340px] sm:h-[440px] lg:h-[520px] 2xl:h-[580px] rounded-lg overflow-hidden bg-[#070D0A] border border-[#1D3B2C] ${mode === 'compliant' ? 'swap-in-right' : 'swap-in-left'}`}>
            {loading ? (
              <div className="absolute inset-0 p-3 grid grid-cols-12 grid-rows-6 gap-2">
                <div className="col-span-5 row-span-4 rounded-[6px] shimmer-organic" />
                <div className="col-span-4 row-span-3 rounded-[6px] shimmer-organic shimmer-delay-1" />
                <div className="col-span-3 row-span-3 rounded-[6px] shimmer-organic shimmer-delay-2" />
                <div className="col-span-7 row-span-3 rounded-[6px] shimmer-organic shimmer-delay-2" />
                <div className="col-span-5 row-span-2 rounded-[6px] shimmer-organic shimmer-delay-3" />
                <div className="absolute inset-0 flex items-center justify-center bg-[#040706]/45">
                  <span className="shimmer-text-loading text-xs sm:text-sm font-tabular font-semibold uppercase tracking-widest px-4 py-2 rounded-lg bg-[#0C1813]/90 border border-[#D4AF37]/40">
                    Building live {mode === 'compliant' ? 'Shariah-compliant' : 'market'} block map...
                  </span>
                </div>
              </div>
            ) : sectorRects.length === 0 ? (
              <div className="absolute inset-0 flex items-center justify-center text-sm text-[#869D90]">
                No securities available for this map view.
              </div>
            ) : (
              sectorRects.map((sec) => {
                const stockRects = computeTreemapRects(
                  (sec.stocks || []).map((st) => ({ ...st, weight: Math.max(1, st.market_cap_b || 10) })),
                  0, 0, 100, 100
                );
                return (
                  <div
                    key={sec.sector}
                    style={{ left: `${sec.rx}%`, top: `${sec.ry}%`, width: `${sec.rw}%`, height: `${sec.rh}%` }}
                    className="absolute p-[2px]"
                  >
                    <div className="w-full h-full flex flex-col bg-[#0C1813] border border-[#1D3B2C] rounded-[6px] overflow-hidden">
                      <div className="px-2 py-0.5 bg-[#070D0A] border-b border-[#1D3B2C] flex items-center justify-between gap-1 shrink-0">
                        <span className="text-[11px] font-tabular font-bold uppercase tracking-wider text-[#F3DC8B] truncate">{sec.sector}</span>
                        <span className="text-[10px] font-tabular text-[#869D90] shrink-0">{(sec.stocks || []).length}</span>
                      </div>
                      <div className="relative flex-1 w-full">
                        {stockRects.map((st) => {
                          const sty = heatTileStyle(st.change_pct, mode === 'compliant');
                          const area = (sec.rw * sec.rh * st.rw * st.rh) / 10000;
                          const showDetails = area >= 22;
                          const showScore = mode === 'compliant' && st.score != null && area >= 14;
                          return (
                            <button
                              key={st.ticker}
                              onClick={() => onSelectTicker(st.ticker)}
                              onMouseEnter={() => setHoveredStock({ ...st, sector: sec.sector })}
                              onMouseLeave={() => setHoveredStock(null)}
                              style={{
                                left: `${st.rx}%`,
                                top: `${st.ry}%`,
                                width: `${st.rw}%`,
                                height: `${st.rh}%`,
                                background: sty.bg,
                                borderColor: sty.border,
                              }}
                              className="absolute border p-1 flex flex-col items-center justify-center text-center overflow-hidden transition-colors duration-150 hover:z-20 hover:border-[#F3DC8B] hover:brightness-110 focus:outline-none"
                            >
                              <span className={`font-tabular font-bold text-[#F7F2E2] leading-none ${area >= 45 ? 'text-lg' : area >= 16 ? 'text-sm' : 'text-[11px]'}`}>{st.ticker}</span>
                              <span className={`font-tabular font-semibold leading-tight mt-0.5 ${st.change_pct >= 0 ? 'text-[#CBD7D0]' : 'text-[#FECACA]'} ${area >= 45 ? 'text-sm' : 'text-[11px]'}`}>
                                {st.change_pct != null ? `${st.change_pct >= 0 ? '+' : ''}${Number(st.change_pct).toFixed(2)}%` : '—'}
                              </span>
                              {showDetails && <span className="text-[11px] text-[#F7F2E2]/80 truncate max-w-[92%] mt-0.5">{st.name}</span>}
                              {showScore && <span className="mt-1 text-[10px] font-tabular font-bold px-1.5 py-0.5 rounded-[5px] bg-[#070D0A]/80 text-[#F3DC8B] border border-[#D4AF37]/50">{st.score}/100</span>}
                            </button>
                          );
                        })}
                      </div>
                    </div>
                  </div>
                );
              })
            )}

            {hoveredStock && (
              <div className="pointer-events-none absolute bottom-3 right-3 z-30 bg-[#11231B]/95 border border-[#D4AF37]/60 rounded-lg px-4 py-3 min-w-[230px] shadow-2xl">
                <div className="flex items-center justify-between gap-3">
                  <span className="font-tabular text-base font-bold text-[#F3DC8B]">{hoveredStock.ticker}</span>
                  <span className={`font-tabular text-sm font-bold ${hoveredStock.change_pct >= 0 ? 'text-[#6EE7B7]' : 'text-[#FCA5A5]'}`}>
                    {hoveredStock.change_pct != null ? `${hoveredStock.change_pct >= 0 ? '+' : ''}${Number(hoveredStock.change_pct).toFixed(2)}%` : 'N/A'}
                  </span>
                </div>
                <div className="text-sm font-semibold text-[#F7F2E2] truncate mt-0.5">{hoveredStock.name}</div>
                <div className="text-xs text-[#869D90] mt-0.5">{hoveredStock.sector}</div>
                <div className="flex items-center justify-between gap-3 mt-2 pt-2 border-t border-[#1D3B2C] font-tabular text-xs text-[#CBD7D0]">
                  <span>Price: {hoveredStock.price ? `$${Number(hoveredStock.price).toFixed(2)}` : 'Live'}</span>
                  <span>Cap: ${Math.round(hoveredStock.market_cap_b || 0)}B</span>
                </div>
                {hoveredStock.score != null && (
                  <div className="mt-1.5 text-xs font-tabular text-[#6EE7B7] font-bold">Shariah Score: {hoveredStock.score}/100</div>
                )}
              </div>
            )}
          </div>
        </section>
      );
    }

    function SecurityInfoIcon({ align = 'right' }) {
      const [open, setOpen] = useState(false);
      const wrapRef = useRef(null);
      useEffect(() => {
        if (!open) return;
        const onDown = (e) => { if (wrapRef.current && !wrapRef.current.contains(e.target)) setOpen(false); };
        document.addEventListener('mousedown', onDown);
        return () => document.removeEventListener('mousedown', onDown);
      }, [open]);
      const posCls = align === 'center' ? 'left-1/2 -translate-x-1/2' : align === 'left' ? 'left-0' : 'right-0';
      return (
        <span ref={wrapRef} className="relative inline-flex items-center shrink-0">
          <button
            type="button"
            onClick={(e) => { e.stopPropagation(); setOpen((v) => !v); }}
            onMouseEnter={() => setOpen(true)}
            onMouseLeave={() => setOpen(false)}
            aria-label="Account security and privacy details"
            className="w-7 h-7 rounded-lg border border-[#D4AF37]/45 bg-[#11231B] hover:bg-[#162E23] text-[#F3DC8B] hover:text-[#F7F2E2] inline-flex items-center justify-center text-xs font-serif font-bold italic transition-colors"
          >
            i
          </button>
          {open && (
            <div
              role="tooltip"
              onClick={(e) => e.stopPropagation()}
              className={`anim-fade absolute bottom-full mb-2.5 ${posCls} w-64 p-3 rounded-lg bg-[#11231B] border border-[#D4AF37]/50 text-left text-[11px] text-[#CBD7D0] leading-relaxed z-50 pointer-events-none shadow-2xl`}
            >
              <div className="font-tabular text-[10px] uppercase tracking-wider text-[#F3DC8B] mb-1">Vault Security &amp; Privacy</div>
              Protected with Argon2id + pepper, HttpOnly cookies, CSRF tokens, 5-attempt lockout, and strict per-user vault isolation. Zero ad networks.
            </div>
          )}
        </span>
      );
    }

    function LandingShowcase({ currentUser, startOnboarding, enterDashboard, openWhitepaper, openAuthModal, onOpenVault, onSelectTicker }) {
      const rootRef = useRef(null);
      const scrollStageRef = useRef(null);
      const [stageProgress, setStageProgress] = useState(0.18);
      const [demoStock, setDemoStock] = useState('AMD');

      useEffect(() => {
        const container = rootRef.current;
        if (!container || typeof IntersectionObserver === 'undefined') return;
        const nodes = container.querySelectorAll('.reveal-up');
        const io = new IntersectionObserver(
          (entries) => {
            entries.forEach((entry) => {
              if (entry.isIntersecting) {
                entry.target.classList.add('reveal-visible');
              }
            });
          },
          { threshold: 0.14, rootMargin: '0px 0px -40px 0px' }
        );
        nodes.forEach((n) => io.observe(n));
        return () => io.disconnect();
      }, []);

      useEffect(() => {
        let rafId = null;
        const update = () => {
          rafId = null;
          const el = scrollStageRef.current;
          if (!el) return;
          const rect = el.getBoundingClientRect();
          const vh = window.innerHeight || 800;
          const total = Math.max(1, rect.height - vh * 0.55);
          const passed = vh * 0.55 - rect.top;
          const pct = Math.max(0, Math.min(1, passed / total));
          setStageProgress(pct);
        };
        const onScroll = () => {
          if (!rafId) rafId = window.requestAnimationFrame(update);
        };
        update();
        window.addEventListener('scroll', onScroll, { passive: true });
        window.addEventListener('resize', onScroll, { passive: true });
        return () => {
          if (rafId) window.cancelAnimationFrame(rafId);
          window.removeEventListener('scroll', onScroll);
          window.removeEventListener('resize', onScroll);
        };
      }, []);

      const isMsft = demoStock === 'MSFT';
      const p1 = Math.min(1, stageProgress / 0.34);
      const p2 = Math.max(0, Math.min(1, (stageProgress - 0.30) / 0.34));
      const p3 = Math.max(0, Math.min(1, (stageProgress - 0.64) / 0.32));

      const tier1Score = (isMsft ? 34.0 : 34.4) * p1;
      const tier2Score = (isMsft ? 34.2 : 34.0) * p2;
      const tier3Raw = 27.0 * p3;
      const hardGateTriggered = isMsft && p3 > 0.35;
      const displayScore = hardGateTriggered ? 0.0 : (tier1Score + tier2Score + (isMsft ? 0 : tier3Raw));
      const ringRadius = 112;
      const ringCirc = 2 * Math.PI * ringRadius;
      const ringDashOffset = ringCirc * (1 - Math.max(0, Math.min(100, displayScore)) / 100);
      const activeTierIndex = stageProgress < 0.34 ? 1 : stageProgress < 0.66 ? 2 : 3;

      const ringStroke = hardGateTriggered ? '#EF4444' : (p3 > 0.5 ? '#10B981' : '#D4AF37');
      const statusLabel = hardGateTriggered
        ? 'NON-COMPLIANT • TIER 3 HARD GATE'
        : p3 > 0.65
          ? 'COMPLIANT • ALL 3 TIERS CLEARED'
          : activeTierIndex === 2
            ? 'AUDITING TIER 2 • BALANCE SHEET RIBA'
            : 'AUDITING TIER 1 • REVENUE PURITY';

      const contrastRows = [
        { sym: 'MSFT', name: 'Microsoft Corporation', other: 'Halal (Ratios Pass)', auditmal: 'Tier 3 Fail', reason: '1.42% DoD military cloud & $195k PAC disbursements', tone: 'red' },
        { sym: 'NVDA', name: 'NVIDIA Corporation', other: 'Halal (Ratios Pass)', auditmal: 'Strict Flag • Std Pass', reason: 'Rule 3.1c sovereign R&D workforce threshold (12.2%)', tone: 'gold' },
        { sym: 'AAPL', name: 'Apple Inc.', other: 'Halal (Ratios Pass)', auditmal: 'Strict Flag • Std Pass', reason: 'Rule 3.1c sovereign R&D capex threshold (>$100M)', tone: 'gold' },
        { sym: 'AMD', name: 'Advanced Micro Devices', other: 'Halal', auditmal: '95.4 / 100 Strict Pass', reason: '0.94% impure rev • 1.02% debt • 0.08% DoD', tone: 'emerald' },
        { sym: 'HIMS', name: 'Hims & Hers Health', other: 'Halal', auditmal: '96.1 / 100 Strict Pass', reason: '0.68% impure rev • 0.0% debt • 0.0% DoD', tone: 'emerald' },
      ];

      return (
        <div ref={rootRef} className="relative overflow-x-clip">
          {/* 1. FULL-VIEWPORT ARCHITECTURAL EDITORIAL HERO */}
          <section className="relative min-h-[72vh] flex flex-col items-center justify-center text-center px-3 sm:px-4 py-8 sm:py-16 max-w-5xl mx-auto">
            <div data-tilt="2.2" className="manuscript-frame tilt-3d w-full p-5 sm:p-12 lg:p-16 relative overflow-hidden">
              <div className="pointer-events-none absolute inset-0 flex items-center justify-center opacity-[0.045]">
                <RubElHizbBrandMark size={380} />
              </div>
              <div className="relative z-10 space-y-6 sm:space-y-7">
                <div className="inline-flex items-center gap-2.5 sm:gap-3 text-[10px] sm:text-[11px] font-tabular uppercase tracking-[0.2em] text-[#D4AF37]">
                  <span className="hidden sm:inline-block w-8 h-px bg-[#D4AF37]/50" />
                  <span>AAOIFI 21 / 59 • SEC EDGAR XBRL • TIER 3 ETHICS</span>
                  <span className="hidden sm:inline-block w-8 h-px bg-[#D4AF37]/50" />
                </div>
                <h1 className="font-luxury text-3xl sm:text-5xl lg:text-[4.5rem] font-bold text-[#F7F2E2] tracking-tight leading-[1.08]">
                  Beyond the Green Checkmark.
                  <span className="shimmer-text-gold block mt-2">Know What You Actually Own.</span>
                </h1>
                <p className="text-sm sm:text-lg text-[#CBD7D0] max-w-2xl mx-auto leading-relaxed">
                  Mainstream halal screeners stop at debt and interest ratios. AuditMAL audits every stock across financial purity, balance-sheet Riba, and real-world military, PAC, and geopolitical receipts.
                </p>
                <div className="flex flex-col sm:flex-row items-center justify-center gap-3 pt-2">
                  <button
                    type="button"
                    onClick={startOnboarding}
                    className="w-full sm:w-auto px-7 py-3.5 min-h-[44px] rounded-lg bg-[#D4AF37] hover:bg-[#E5C255] text-[#040706] font-semibold text-sm tracking-wide border border-[#F3DC8B]/60 transition-colors"
                  >
                    Start 30-Second Setup →
                  </button>
                  <button
                    type="button"
                    onClick={enterDashboard}
                    className="w-full sm:w-auto px-7 py-3.5 min-h-[44px] rounded-lg bg-[#10291E] hover:bg-[#163829] border border-[#2A5E44] hover:border-[#D4AF37]/60 text-[#F7F2E2] font-semibold text-sm transition-colors"
                  >
                    Open Screener Dashboard
                  </button>
                </div>
                <div className="pt-3 flex flex-wrap items-center justify-center gap-x-5 gap-y-2 text-xs">
                  <span className="text-[#869D90] font-tabular uppercase tracking-[0.18em] text-[10px]">Jump to live audit:</span>
                  {['MSFT', 'AMD', 'NVDA', 'HIMS', 'COST'].map((sym) => (
                    <button
                      key={sym}
                      type="button"
                      onClick={() => onSelectTicker(sym)}
                      className="font-tabular font-semibold text-[#F3DC8B] hover:text-[#F7F2E2] underline decoration-[#D4AF37]/45 hover:decoration-[#F3DC8B] underline-offset-4 transition-colors"
                    >
                      {sym}
                    </button>
                  ))}
                </div>
              </div>
            </div>
            <div className="mt-8 sm:mt-14 flex flex-col items-center gap-2 text-[10px] font-tabular uppercase tracking-[0.22em] text-[#869D90] float-slow">
              <span>Scroll to watch a 3-tier audit unfold</span>
              <span className="text-[#D4AF37] text-sm">↓</span>
            </div>
          </section>

          <div className="max-w-6xl mx-auto px-4">
            <IslamicRuleDivider label="Three-Tier Institutional Screening" />
          </div>

          {/* 2. STICKY SCROLL-DRIVEN COMPLIANCE AUDIT */}
          <section ref={scrollStageRef} className="relative max-w-6xl mx-auto px-4 py-10 sm:py-16">
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 lg:gap-16 items-start">
              {/* Sticky Gauge */}
              <div className="lg:col-span-5 lg:sticky lg:top-28 flex flex-col items-center text-center py-4 space-y-6">
                <div className="inline-flex items-center gap-6 border-b border-[#1D3B2C] text-xs">
                  <button
                    type="button"
                    onClick={() => setDemoStock('AMD')}
                    data-active={!isMsft}
                    className={`tab-underline-item pb-2.5 -mb-px border-b-2 font-tabular font-semibold ${!isMsft ? 'border-transparent text-[#F3DC8B]' : 'border-transparent text-[#869D90] hover:text-[#F7F2E2]'}`}
                  >
                    AMD • Strict Pass
                  </button>
                  <button
                    type="button"
                    onClick={() => setDemoStock('MSFT')}
                    data-active={isMsft}
                    className={`tab-underline-item pb-2.5 -mb-px border-b-2 font-tabular font-semibold ${isMsft ? 'border-transparent text-[#FCA5A5]' : 'border-transparent text-[#869D90] hover:text-[#F7F2E2]'}`}
                  >
                    MSFT • Tier 3 Flag
                  </button>
                </div>

                <div className="relative w-60 h-60 sm:w-72 sm:h-72 flex items-center justify-center">
                  <svg className="w-full h-full -rotate-90" viewBox="0 0 260 260">
                    <circle cx="130" cy="130" r={ringRadius} fill="none" stroke="#1D3B2C" strokeWidth="9" />
                    <circle
                      cx="130"
                      cy="130"
                      r={ringRadius}
                      fill="none"
                      stroke={ringStroke}
                      strokeWidth="9"
                      strokeLinecap="butt"
                      strokeDasharray={ringCirc}
                      strokeDashoffset={ringDashOffset}
                      style={{ transition: 'stroke-dashoffset 0.14s linear, stroke 0.4s ease' }}
                    />
                  </svg>
                  <div key={`demo-gauge-${demoStock}`} className={`absolute inset-0 flex flex-col items-center justify-center ${isMsft ? 'swap-in-right' : 'swap-in-left'}`}>
                    <span className="font-tabular text-[11px] uppercase tracking-[0.22em] text-[#869D90]">{demoStock}</span>
                    <span className={`font-tabular text-5xl sm:text-6xl font-bold tracking-tight transition-colors duration-300 ${hardGateTriggered ? 'text-[#FCA5A5]' : 'text-[#F7F2E2]'}`}>
                      {displayScore.toFixed(1)}
                    </span>
                    <span className="font-tabular text-xs text-[#869D90] mt-0.5">OUT OF 100</span>
                  </div>
                </div>

                <div key={`demo-status-${demoStock}-${statusLabel}`} className={`font-tabular text-[11px] uppercase tracking-[0.18em] font-semibold swap-in-up ${hardGateTriggered ? 'text-[#FCA5A5]' : p3 > 0.65 ? 'text-[#6EE7B7]' : 'text-[#F3DC8B]'}`}>
                  {statusLabel}
                </div>

                {/* Live Animated Sub-Tier Bars */}
                <div className="w-full max-w-xs space-y-3 text-left font-tabular text-[11px]">
                  <div>
                    <div className="flex justify-between text-[#CBD7D0] mb-1">
                      <span>Tier 1 • Revenue Purity</span>
                      <span>{tier1Score.toFixed(1)} / 35</span>
                    </div>
                    <div className="h-2 w-full bg-[#070D0A] border border-[#1D3B2C] rounded-[4px] overflow-hidden">
                      <div className="h-full bg-[#10B981] transition-all duration-150" style={{ width: `${(tier1Score / 35) * 100}%` }} />
                    </div>
                  </div>
                  <div>
                    <div className="flex justify-between text-[#CBD7D0] mb-1">
                      <span>Tier 2 • Balance Sheet Riba</span>
                      <span>{tier2Score.toFixed(1)} / 35</span>
                    </div>
                    <div className="h-2 w-full bg-[#070D0A] border border-[#1D3B2C] rounded-[4px] overflow-hidden">
                      <div className="h-full bg-[#D4AF37] transition-all duration-150" style={{ width: `${(tier2Score / 35) * 100}%` }} />
                    </div>
                  </div>
                  <div>
                    <div className="flex justify-between text-[#CBD7D0] mb-1">
                      <span>Tier 3 • Defense, PAC &amp; Geo</span>
                      <span className={hardGateTriggered ? 'text-[#FCA5A5] font-bold' : ''}>
                        {hardGateTriggered ? 'HARD GATE' : `${(isMsft ? 0 : tier3Raw).toFixed(1)} / 30`}
                      </span>
                    </div>
                    <div className="h-2 w-full bg-[#070D0A] border border-[#1D3B2C] rounded-[4px] overflow-hidden">
                      <div className={`h-full transition-all duration-150 ${hardGateTriggered ? 'bg-[#EF4444]' : 'bg-[#F3DC8B]'}`} style={{ width: `${hardGateTriggered ? 100 : ((isMsft ? 0 : tier3Raw) / 30) * 100}%` }} />
                    </div>
                  </div>
                </div>
              </div>

              {/* Right Open Narrative Beats (Scrolls Past Sticky Gauge) */}
              <div className="lg:col-span-7 space-y-20 sm:space-y-32 py-4 sm:py-10 min-w-0">
                <div className={`transition-opacity duration-500 space-y-4 ${activeTierIndex === 1 ? 'opacity-100' : 'opacity-45'}`}>
                  <div className="font-tabular text-xs uppercase tracking-[0.22em] text-[#34D399]">01 / Tier One — 35 Points</div>
                  <h2 className="font-luxury text-3xl sm:text-5xl font-bold text-[#F7F2E2] leading-tight">
                    Revenue Purity &amp; Hidden Interest.
                  </h2>
                  <p className="text-sm sm:text-base text-[#CBD7D0] leading-relaxed max-w-xl">
                    Zero core tolerance for Riba banking, commercial insurance, alcohol, gambling, tobacco, pork, or adult media. Incidental impure and interest income must stay strictly below <strong className="text-[#F7F2E2]">5.00%</strong>—verified against SEC EDGAR XBRL filings and an AI product-catalog audit.
                  </p>
                  <div className="pt-2 font-tabular text-xs text-[#F3DC8B]">
                    {isMsft ? 'MSFT: 0.72% impure revenue — passes Tier 1.' : 'AMD: 0.94% impure revenue — passes Tier 1.'}
                  </div>
                </div>

                <div className={`transition-opacity duration-500 space-y-4 pt-10 border-t border-[#1D3B2C] ${activeTierIndex === 2 ? 'opacity-100' : 'opacity-45'}`}>
                  <div className="font-tabular text-xs uppercase tracking-[0.22em] text-[#D4AF37]">02 / Tier Two — 35 Points</div>
                  <h2 className="font-luxury text-3xl sm:text-5xl font-bold text-[#F7F2E2] leading-tight">
                    Balance Sheet Riba, Measured Properly.
                  </h2>
                  <p className="text-sm sm:text-base text-[#CBD7D0] leading-relaxed max-w-xl">
                    Interest-bearing debt and cash + marketable securities must each remain under <strong className="text-[#F7F2E2]">30.00%</strong> of the trailing 36-Month Average Market Cap, excluding ASC 842 operating lease liabilities as Ijarah.
                  </p>
                  <div className="pt-2 font-tabular text-xs text-[#F3DC8B]">
                    {isMsft ? 'MSFT: 2.4% debt ratio — passes Tier 2. Most apps stop here.' : 'AMD: 1.02% debt • 2.1% cash — passes Tier 2 cleanly.'}
                  </div>
                </div>

                <div className={`transition-opacity duration-500 space-y-4 pt-10 border-t border-[#1D3B2C] ${activeTierIndex === 3 ? 'opacity-100' : 'opacity-45'}`}>
                  <div className={`font-tabular text-xs uppercase tracking-[0.22em] ${isMsft ? 'text-[#FCA5A5]' : 'text-[#F3DC8B]'}`}>03 / Tier Three — 30 Points &amp; Hard Gates</div>
                  <h2 className="font-luxury text-3xl sm:text-5xl font-bold text-[#F7F2E2] leading-tight">
                    {isMsft ? 'Where Mainstream Screeners Look Away.' : 'Defense, PAC & Geopolitical Receipts.'}
                  </h2>
                  <p className="text-sm sm:text-base text-[#CBD7D0] leading-relaxed max-w-xl">
                    AuditMAL enforces a 0% gate on SIPRI arms makers, kinetic weapons, occupation surveillance, and anti-Islamic PAC/lobbying (4-year OpenFEC &amp; Senate LDA), plus a &lt;1.00% dual-use DoD contract cap.
                  </p>
                  <div className={`pt-2 font-tabular text-xs ${isMsft ? 'text-[#FCA5A5]' : 'text-[#6EE7B7]'}`}>
                    {isMsft
                      ? 'MSFT: 1.42% DoD military cloud + $195k PAC disbursements → Instant 0.0 / 100 Hard Gate.'
                      : 'AMD: 0.08% DoD • SIPRI Clear • PAC Clear → 95.4 / 100 Strict Compliant.'}
                  </div>
                </div>
              </div>
            </div>
          </section>

          <div className="max-w-5xl mx-auto px-4">
            <IslamicRuleDivider label="Side-by-Side Reality" />
          </div>

          {/* 3. OPEN TYPOGRAPHIC LEDGER */}
          <section className="reveal-up max-w-5xl mx-auto px-4 py-12 sm:py-16 space-y-8">
            <div className="max-w-2xl space-y-3">
              <h2 className="font-luxury text-3xl sm:text-5xl font-bold text-[#F7F2E2] leading-tight">
                See where standard screeners stop—and where AuditMAL goes deeper.
              </h2>
            </div>

            <div className="obsidian-card overflow-hidden divide-y divide-[#1D3B2C]">
              {contrastRows.map((row) => (
                <button
                  key={row.sym}
                  type="button"
                  onClick={() => onSelectTicker(row.sym)}
                  className="w-full py-5 sm:py-6 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-left group hover:bg-[#162E23]/75 px-4 sm:px-6 transition-colors"
                >
                  <div className="flex items-baseline gap-4 min-w-0">
                    <span className="font-tabular text-xl sm:text-2xl font-bold text-[#F3DC8B] w-16 shrink-0 group-hover:text-[#F7F2E2] transition-colors">{row.sym}</span>
                    <div className="min-w-0">
                      <div className="text-sm sm:text-base font-semibold text-[#F7F2E2]">{row.name}</div>
                      <div className="text-xs text-[#869D90] mt-0.5">{row.reason}</div>
                    </div>
                  </div>
                  <div className="flex items-center gap-4 sm:gap-6 shrink-0 font-tabular text-xs pl-20 sm:pl-0">
                    <span className="text-[#869D90] hidden md:inline">{row.other}</span>
                    <span className={`font-semibold ${row.tone === 'red' ? 'text-[#FCA5A5]' : row.tone === 'gold' ? 'text-[#F3DC8B]' : 'text-[#6EE7B7]'}`}>
                      {row.auditmal} →
                    </span>
                  </div>
                </button>
              ))}
            </div>
          </section>

          <div className="max-w-5xl mx-auto px-4">
            <IslamicRuleDivider />
          </div>

          {/* 4. OPEN FINALE — VAULT, TATHIR & CTA */}
          <section className="reveal-up max-w-5xl mx-auto px-4 py-12 sm:py-16 text-center space-y-12">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 sm:gap-6 font-tabular">
              <div className="obsidian-card p-5">
                <div className="text-2xl sm:text-4xl font-bold text-[#F3DC8B]">$0</div>
                <div className="text-xs font-sans text-[#869D90] mt-1">Core Stock Screening</div>
              </div>
              <div className="obsidian-card p-5">
                <div className="text-2xl sm:text-4xl font-bold text-[#6EE7B7]">SEC + FEC</div>
                <div className="text-xs font-sans text-[#869D90] mt-1">Primary Filing Receipts</div>
              </div>
              <div className="obsidian-card p-5">
                <div className="text-2xl sm:text-4xl font-bold text-[#F7F2E2]">Tathir</div>
                <div className="text-xs font-sans text-[#869D90] mt-1">Auto Dividend Purification</div>
              </div>
              <div className="obsidian-card p-5">
                <div className="text-2xl sm:text-4xl font-bold text-[#CBD7D0]">Private</div>
                <div className="text-xs font-sans text-[#869D90] mt-1">Isolated Portfolio Vault</div>
              </div>
            </div>

            <div className="max-w-2xl mx-auto space-y-5">
              <h2 className="font-luxury text-3xl sm:text-5xl font-bold text-[#F7F2E2] leading-tight">
                Ready to audit your portfolio?
              </h2>
              <p className="text-sm sm:text-base text-[#CBD7D0] leading-relaxed">
                Start screening free right now, or open a private vault to track holdings and combined Tathir purification.
              </p>
              <div className="flex flex-col sm:flex-row flex-wrap items-center justify-center gap-3 pt-2">
                <button
                  type="button"
                  onClick={enterDashboard}
                  className="w-full sm:w-auto px-7 py-3.5 min-h-[44px] rounded-lg bg-[#D4AF37] hover:bg-[#E5C255] text-[#040706] font-semibold text-sm border border-[#F3DC8B]/60 transition-colors"
                >
                  Enter Screener Dashboard →
                </button>
                <div className="w-full sm:w-auto inline-flex items-center justify-center gap-2">
                  <button
                    type="button"
                    onClick={() => currentUser ? onOpenVault() : openAuthModal('signup')}
                    className="flex-1 sm:flex-initial px-7 py-3.5 min-h-[44px] rounded-lg bg-[#10291E] hover:bg-[#163829] border border-[#2A5E44] hover:border-[#D4AF37]/60 text-[#F7F2E2] font-semibold text-sm transition-colors"
                  >
                    {currentUser ? 'Open My Portfolio Vault' : 'Create Free Vault Account'}
                  </button>
                  {!currentUser && <SecurityInfoIcon align="center" />}
                </div>
                <button
                  type="button"
                  onClick={openWhitepaper}
                  className="px-4 py-3 text-sm font-semibold text-[#F3DC8B] hover:text-[#F7F2E2] underline-offset-4 hover:underline decoration-[#D4AF37] transition-colors"
                >
                  Read Whitepaper v2.0 ↗
                </button>
              </div>
            </div>
          </section>
        </div>
      );
    }

    function parseAuditmalUrl() {
      const pathname = (window.location.pathname || '').replace(/\/+$/, '') || '/';
      const pathMatch = (window.location.pathname || '').match(/^\/stock\/([A-Za-z0-9.\-^=%]{1,24})\/?$/);
      const params = new URLSearchParams(window.location.search || '');
      const rawTicker = (pathMatch ? decodeURIComponent(pathMatch[1]) : (params.get('ticker') || '')).trim().toUpperCase();
      const rawMode = (params.get('mode') || '').trim().toUpperCase();
      const legalPage = pathname === '/privacy' ? 'privacy' : (pathname === '/terms' ? 'terms' : null);
      return {
        ticker: rawTicker || null,
        legalPage,
        mode: rawMode === 'STANDARD' ? 'STANDARD' : rawMode === 'STRICT' ? 'STRICT' : null,
      };
    }

    function App() {
      const initialUrl = useMemo(() => parseAuditmalUrl(), []);
      const [policyMode, setPolicyMode] = useState(initialUrl.mode || 'STRICT');
      const [selectedTicker, setSelectedTicker] = useState(initialUrl.ticker || 'AAPL');
      const [copiedLink, setCopiedLink] = useState(false);
      const [searchQuery, setSearchQuery] = useState('');
      const [debouncedQuery, setDebouncedQuery] = useState('');
      const [isSearchOpen, setIsSearchOpen] = useState(false);
      const [timeframe, setTimeframe] = useState('1Y');
      const [chartBars, setChartBars] = useState([]);
      const [prohibitedOpen, setProhibitedOpen] = useState(false);
      const [activeCapTab, setActiveCapTab] = useState('large');
      const [disclaimerDismissed, setDisclaimerDismissed] = useState(() => { try { return sessionStorage.getItem('disclaimerDismissed') === 'true'; } catch (_) { return false; } });
      const [dividendInput, setDividendInput] = useState('1000');
      const [auditedStocksMap, setAuditedStocksMap] = useState({});
      const [discoveryRows, setDiscoveryRows] = useState([]);
      const [searchResults, setSearchResults] = useState([]);
      const [isLoading, setIsLoading] = useState(false);
      const [chartLoading, setChartLoading] = useState(false);
      const [isReauditing, setIsReauditing] = useState(false);
      const [backendStatus, setBackendStatus] = useState(null);
      const [apiError, setApiError] = useState(null);
      const [analystReviewsCache, setAnalystReviewsCache] = useState({});
      const [expandedTier, setExpandedTier] = useState(null);
      const [expandedTile, setExpandedTile] = useState(null);
      const [newsItems, setNewsItems] = useState([]);
      const [newsLoading, setNewsLoading] = useState(false);
      const [newsFilter, setNewsFilter] = useState('all');
      const [newsAutoScroll, setNewsAutoScroll] = useState(true);
      const [newsHoverPaused, setNewsHoverPaused] = useState(false);
      const [approvedAutoScroll, setApprovedAutoScroll] = useState(true);
      const [approvedHoverPaused, setApprovedHoverPaused] = useState(false);
      const [heatmapMode, setHeatmapMode] = useState('standard');
      const [heatmapData, setHeatmapData] = useState({ sectors: [], total_count: 0 });
      const [heatmapLoading, setHeatmapLoading] = useState(true);
      const [portfolioData, setPortfolioData] = useState({ holdings: [], summary: { count: 0, total_value: 0, total_cost: 0, total_pnl: 0, total_pnl_pct: 0, compliant_weight_pct: 0, total_dividends_received: 0, total_tathir_due: 0 } });
      const [pfTicker, setPfTicker] = useState('');
      const [pfShares, setPfShares] = useState('');

      useEffect(() => {
        if (typeof window === 'undefined' || !window.matchMedia) return;
        if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
        if (!window.matchMedia('(hover: hover) and (pointer: fine)').matches) return;
        let activeEl = null;
        const resetEl = (el) => {
          if (!el) return;
          el.classList.remove('tilt-active');
          el.style.setProperty('--rx', '0deg');
          el.style.setProperty('--ry', '0deg');
        };
        const onMove = (e) => {
          const el = e.target && e.target.closest ? e.target.closest('[data-tilt]') : null;
          if (activeEl && activeEl !== el) resetEl(activeEl);
          activeEl = el;
          if (!el) return;
          const rect = el.getBoundingClientRect();
          if (!rect.width || !rect.height) return;
          const maxDeg = parseFloat(el.getAttribute('data-tilt')) || 4;
          const px = (e.clientX - rect.left) / rect.width - 0.5;
          const py = (e.clientY - rect.top) / rect.height - 0.5;
          el.classList.add('tilt-active');
          el.style.setProperty('--rx', `${(-py * maxDeg * 2).toFixed(2)}deg`);
          el.style.setProperty('--ry', `${(px * maxDeg * 2).toFixed(2)}deg`);
        };
        const onLeave = () => { resetEl(activeEl); activeEl = null; };
        document.addEventListener('mousemove', onMove, { passive: true });
        document.addEventListener('mouseleave', onLeave, { passive: true });
        return () => {
          document.removeEventListener('mousemove', onMove);
          document.removeEventListener('mouseleave', onLeave);
          resetEl(activeEl);
        };
      }, []);
      const [pfAvgCost, setPfAvgCost] = useState('');
      const [pfDividends, setPfDividends] = useState('0');
      const [pfBusy, setPfBusy] = useState(false);
      const [pfError, setPfError] = useState(null);
      const [activeView, setActiveView] = useState(() => {
        if (initialUrl.legalPage) return initialUrl.legalPage;
        if (initialUrl.ticker) return 'detail';
        try {
          return localStorage.getItem('auditmal_onboarded_v1') === 'true' ? 'home' : 'landing';
        } catch (_) {
          return 'landing';
        }
      });
      const [onboardingOpen, setOnboardingOpen] = useState(false);
      const [onboardingStep, setOnboardingStep] = useState(1);
      const [onboardingPicks, setOnboardingPicks] = useState(['AMD', 'HIMS', 'TSM']);
      const ONBOARDING_STARTERS = useMemo(() => ([
        { ticker: 'AMD', name: 'Advanced Micro Devices', tag: 'Strict Compliant' },
        { ticker: 'HIMS', name: 'Hims & Hers Health', tag: 'Strict Compliant' },
        { ticker: 'TSM', name: 'Taiwan Semiconductor', tag: 'Strict Compliant' },
        { ticker: 'SMCI', name: 'Super Micro Computer', tag: 'Strict Compliant' },
        { ticker: 'COST', name: 'Costco Wholesale', tag: 'Tathir Purification' },
        { ticker: 'NVDA', name: 'NVIDIA Corporation', tag: 'Standard Only (Rule 3.1c)' },
        { ticker: 'AAPL', name: 'Apple Inc.', tag: 'Standard Only (Rule 3.1c)' },
        { ticker: 'MSFT', name: 'Microsoft Corporation', tag: 'Tier 3 Flagged (DoD/PAC)' },
      ]), []);
      const [approvedStocks, setApprovedStocks] = useState([]);
      const [approvedLoading, setApprovedLoading] = useState(true);
      const [menuOpen, setMenuOpen] = useState(false);
      const [watchlistOpen, setWatchlistOpen] = useState(false);
      const [watchlist, setWatchlist] = useState(() => {
        try {
          const saved = JSON.parse(localStorage.getItem('auditmal_watchlist_v1') || '[]');
          return Array.isArray(saved) ? saved : [];
        } catch (_) { return []; }
      });
      const [whitepaperOpen, setWhitepaperOpen] = useState(false);
      const [cmdPaletteOpen, setCmdPaletteOpen] = useState(false);
      const [portfolioOpen, setPortfolioOpen] = useState(false);
      const [currentUser, setCurrentUser] = useState(null);
      const [authLoading, setAuthLoading] = useState(true);
      const [authModalOpen, setAuthModalOpen] = useState(false);
      const [authMode, setAuthMode] = useState('login');
      const [authUsername, setAuthUsername] = useState('');
      const [authEmail, setAuthEmail] = useState('');
      const [authPassword, setAuthPassword] = useState('');
      const [authShowPw, setAuthShowPw] = useState(false);
      const [authError, setAuthError] = useState(null);
      const [authBusy, setAuthBusy] = useState(false);
      const [accountMenuOpen, setAccountMenuOpen] = useState(false);
      const [editingUsername, setEditingUsername] = useState(false);
      const [usernameDraft, setUsernameDraft] = useState('');
      const [usernameBusy, setUsernameBusy] = useState(false);
      const [usernameFeedback, setUsernameFeedback] = useState(null);
      const [reportModalOpen, setReportModalOpen] = useState(false);
      const [reportCategory, setReportCategory] = useState('Tier 3 Ethics / PAC / DoD');
      const [reportNote, setReportNote] = useState('');
      const [reportBusy, setReportBusy] = useState(false);
      const [reportFeedback, setReportFeedback] = useState(null);
      const openReportModal = useCallback(() => {
        setReportFeedback(null);
        setReportNote('');
        setReportModalOpen(true);
      }, []);
      const [askMessages, setAskMessages] = useState([]);
      const [askInput, setAskInput] = useState('');
      const [askBusy, setAskBusy] = useState(false);
      const [askError, setAskError] = useState(null);
      const [askQuota, setAskQuota] = useState({ limit: 3, used: 0, remaining: 3, plan: 'FREE', unlimited: false });
      const [billingModalOpen, setBillingModalOpen] = useState(false);
      const [billingInterval, setBillingInterval] = useState('year');
      const [billingStatus, setBillingStatus] = useState(null);
      const [billingBusy, setBillingBusy] = useState(false);
      const [billingError, setBillingError] = useState(null);
      const [billingBanner, setBillingBanner] = useState(null);
      const askEndRef = useRef(null);
      const refreshAskQuota = useCallback(async () => {
        try {
          const r = await fetchWithTimeout(`${API_BASE_URL}/api/ask/quota`, {}, 8000);
          if (r.ok) {
            const q = await r.json();
            if (q && typeof q.limit === 'number') setAskQuota(q);
          }
        } catch (_) {}
      }, []);
      const refreshBillingStatus = useCallback(async (checkoutSessionId = null) => {
        if (!currentUser) {
          setBillingStatus(null);
          return null;
        }
        try {
          const qs = checkoutSessionId ? `?session_id=${encodeURIComponent(checkoutSessionId)}` : '';
          const r = await fetchWithTimeout(`${API_BASE_URL}/api/billing/status${qs}`, {}, 12000);
          if (r.ok) {
            const data = await r.json();
            setBillingStatus(data);
            if (data && data.is_pro !== currentUser.is_pro) {
              try {
                const meRes = await fetchWithTimeout(`${API_BASE_URL}/api/auth/me`, {}, 8000);
                if (meRes.ok) {
                  const meData = await meRes.json();
                  if (meData && meData.user) setCurrentUser(meData.user);
                }
              } catch (_) {}
              refreshAskQuota();
            }
            return data;
          }
        } catch (_) {}
        return null;
      }, [currentUser, refreshAskQuota]);
      const startProCheckout = useCallback(async (interval = 'month') => {
        setBillingError(null);
        if (!currentUser) {
          setBillingModalOpen(false);
          openAuthModal('signup');
          return;
        }
        setBillingBusy(true);
        try {
          const reqKey = `web-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
          const r = await fetchWithTimeout(`${API_BASE_URL}/api/billing/checkout`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ interval, client_request_key: reqKey }),
          }, 15000);
          const data = await r.json().catch(() => ({}));
          if (!r.ok || !data.url) {
            setBillingError(data.detail || 'Could not start Stripe Checkout. Please try again.');
            return;
          }
          window.location.assign(data.url);
        } catch (_) {
          setBillingError('Network error starting Stripe Checkout. Please try again.');
        } finally {
          setBillingBusy(false);
        }
      }, [currentUser]);
      const openBillingPortal = useCallback(async () => {
        setBillingError(null);
        if (!currentUser) {
          openAuthModal('login');
          return;
        }
        setBillingBusy(true);
        try {
          const r = await fetchWithTimeout(`${API_BASE_URL}/api/billing/portal`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
          }, 15000);
          const data = await r.json().catch(() => ({}));
          if (!r.ok || !data.url) {
            setBillingError(data.detail || 'Could not open Stripe Customer Portal.');
            return;
          }
          window.location.assign(data.url);
        } catch (_) {
          setBillingError('Network error opening Billing Portal. Please try again.');
        } finally {
          setBillingBusy(false);
        }
      }, [currentUser]);
      useEffect(() => {
        if (!currentUser) {
          setBillingStatus(null);
          return;
        }
        const params = new URLSearchParams(window.location.search || '');
        const bState = params.get('billing');
        const sessId = params.get('session_id');
        if (bState) {
          (async () => {
            const st = await refreshBillingStatus(bState === 'success' ? sessId : null);
            if (bState === 'success') {
              if (st && st.is_pro) {
                setBillingBanner({ type: 'ok', text: 'AuditMAL Pro is now active on your account.' });
              } else {
                setBillingBanner({ type: 'info', text: 'Checkout received — confirming your Pro subscription with Stripe.' });
              }
            } else if (bState === 'canceled') {
              setBillingBanner({ type: 'info', text: 'Checkout canceled. No charge was made.' });
            } else if (bState === 'portal_return') {
              setBillingBanner({ type: 'info', text: 'Billing settings synced from Stripe Customer Portal.' });
            }
            params.delete('billing');
            params.delete('session_id');
            const cleanQs = params.toString();
            const cleanUrl = `${window.location.pathname}${cleanQs ? `?${cleanQs}` : ''}${window.location.hash || ''}`;
            window.history.replaceState({}, '', cleanUrl);
          })();
        } else {
          refreshBillingStatus();
        }
      }, [currentUser, refreshBillingStatus]);
      useEffect(() => {
        refreshAskQuota();
      }, [currentUser, refreshAskQuota]);
      useEffect(() => {
        if (activeView !== 'detail') return;
        setAskMessages([]);
        setAskError(null);
        setAskInput('');
        refreshAskQuota();
      }, [activeView, selectedTicker, refreshAskQuota]);
      useEffect(() => {
        if (askMessages.length > 0 && askEndRef.current) {
          askEndRef.current.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        }
      }, [askMessages, askBusy]);
      const sendAskQuestion = async (overrideText) => {
        const qText = (typeof overrideText === 'string' ? overrideText : askInput).trim();
        if (!qText || askBusy) return;
        setAskError(null);
        const nextHistory = [...askMessages, { role: 'user', text: qText }];
        setAskMessages(nextHistory);
        if (typeof overrideText !== 'string') setAskInput('');
        setAskBusy(true);
        try {
          const r = await fetchWithTimeout(`${API_BASE_URL}/api/ask`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              ticker: selectedTicker,
              policy_mode: policyMode,
              question: qText,
              history: askMessages.slice(-6).map((m) => ({ role: m.role, text: m.text })),
            }),
          }, 25000);
          const j = await r.json().catch(() => ({}));
          if (!r.ok) {
            if (r.status === 429) {
              setAskQuota((prev) => ({ ...prev, used: prev.limit, remaining: 0 }));
            }
            setAskError(j.detail || 'Could not reach Ask AuditMAL right now.');
          } else {
            setAskMessages((prev) => [...prev, { role: 'assistant', text: j.answer || '', provider: j.provider || 'AUDITMAL' }]);
            if (j.quota) setAskQuota(j.quota);
          }
        } catch (_) {
          setAskError('Network timeout. Please try again.');
        } finally {
          setAskBusy(false);
        }
      };
      const handleSubmitReport = async (e) => {
        e.preventDefault();
        setReportFeedback(null);
        const trimmed = reportNote.trim();
        if (trimmed.length < 5) {
          setReportFeedback({ type: 'err', msg: 'Please add a short note (at least 5 characters).' });
          return;
        }
        setReportBusy(true);
        try {
          const r = await fetchWithTimeout(`${API_BASE_URL}/api/report`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ticker: selectedTicker, policy_mode: policyMode, category: reportCategory, note: trimmed })
          }, 15000);
          const j = await r.json().catch(() => ({}));
          if (!r.ok) {
            setReportFeedback({ type: 'err', msg: j.detail || 'Could not submit report.' });
          } else {
            setReportFeedback({ type: 'ok', msg: `Thank you — your report for ${selectedTicker} has been logged for review.` });
            setReportNote('');
          }
        } catch (err) {
          setReportFeedback({ type: 'err', msg: err?.message || 'Unable to submit report.' });
        } finally {
          setReportBusy(false);
        }
      };
      const startOnboarding = useCallback(() => {
        setOnboardingStep(1);
        setOnboardingOpen(true);
        setMenuOpen(false);
      }, []);
      const toggleOnboardingPick = useCallback((sym) => {
        setOnboardingPicks((prev) => prev.includes(sym) ? prev.filter((t) => t !== sym) : [...prev, sym]);
      }, []);
      const enterDashboard = useCallback(() => {
        try { localStorage.setItem('auditmal_onboarded_v1', 'true'); } catch (_) {}
        setOnboardingOpen(false);
        setActiveView('home');
        window.scrollTo({ top: 0, behavior: 'smooth' });
      }, []);
      const completeOnboarding = useCallback((openSignup = false) => {
        try { localStorage.setItem('auditmal_onboarded_v1', 'true'); } catch (_) {}
        if (onboardingPicks.length > 0) {
          setWatchlist((prev) => {
            const existing = new Set(prev.map((w) => w.ticker));
            const additions = onboardingPicks
              .filter((sym) => !existing.has(sym))
              .map((sym) => {
                const meta = ONBOARDING_STARTERS.find((s) => s.ticker === sym);
                return { ticker: sym, name: meta?.name || sym, price: null, status: null, score: null, addedAt: Date.now() };
              });
            return [...additions, ...prev];
          });
        }
        setOnboardingOpen(false);
        setActiveView('home');
        if (openSignup && !currentUser) {
          setAuthMode('signup');
          setAuthError(null);
          setAuthPassword('');
          setAuthModalOpen(true);
        }
        window.scrollTo({ top: 0, behavior: 'smooth' });
      }, [onboardingPicks, ONBOARDING_STARTERS, currentUser]);
      const [twText, setTwText] = useState('');
      const searchRef = useRef(null);
      const heroSearchRef = useRef(null);
      const cmdInputRef = useRef(null);
      const menuRef = useRef(null);
      const watchlistRef = useRef(null);
      const accountRef = useRef(null);
      const newsReelRef = useRef(null);
      const approvedReelRef = useRef(null);

      useEffect(() => {
        let cancelled = false;
        setHeatmapLoading(true);
        fetch(`/api/market/heatmap?mode=${encodeURIComponent(heatmapMode)}&policy=${encodeURIComponent(policyMode)}`)
          .then((r) => (r.ok ? r.json() : { sectors: [], total_count: 0 }))
          .then((d) => { if (!cancelled) setHeatmapData(d); })
          .catch(() => { if (!cancelled) setHeatmapData({ sectors: [], total_count: 0 }); })
          .finally(() => { if (!cancelled) setHeatmapLoading(false); });
        return () => { cancelled = true; };
      }, [heatmapMode, policyMode]);

      useEffect(() => {
        if (activeView !== 'home' || !approvedAutoScroll || approvedHoverPaused || approvedLoading || approvedStocks.length < 2) return;
        let rafId = null;
        let lastTs = 0;
        let accum = 0;
        const tick = (ts) => {
          const el = approvedReelRef.current;
          if (el && el.scrollWidth > el.clientWidth + 10) {
            const half = el.scrollWidth / 2;
            if (lastTs) {
              accum += ((ts - lastTs) / 1000) * 110;
              if (accum >= 1) {
                const step = Math.floor(accum);
                accum -= step;
                if (el.scrollLeft + step >= half) {
                  el.scrollLeft = el.scrollLeft + step - half;
                } else {
                  el.scrollLeft += step;
                }
              }
            }
            lastTs = ts;
          }
          rafId = requestAnimationFrame(tick);
        };
        rafId = requestAnimationFrame(tick);
        return () => { if (rafId) cancelAnimationFrame(rafId); };
      }, [activeView, approvedAutoScroll, approvedHoverPaused, approvedLoading, approvedStocks.length]);

      useEffect(() => {
        const onKeyDown = (e) => {
          if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
            e.preventDefault();
            setCmdPaletteOpen((prev) => !prev);
          } else if (e.key === 'Escape') {
            setCmdPaletteOpen(false);
            setWhitepaperOpen(false);
            setPortfolioOpen(false);
            setMenuOpen(false);
            setWatchlistOpen(false);
            setExpandedTile(null);
          }
        };
        window.addEventListener('keydown', onKeyDown);
        return () => window.removeEventListener('keydown', onKeyDown);
      }, []);

      useEffect(() => {
        if (activeView !== 'detail' || !newsAutoScroll || newsHoverPaused || newsLoading || newsItems.length < 2) return;
        let rafId = null;
        let lastTs = 0;
        let accum = 0;
        let bottomHoldMs = 0;
        const tick = (ts) => {
          const el = newsReelRef.current;
          if (el) {
            const maxScroll = el.scrollHeight - el.clientHeight;
            if (maxScroll > 8) {
              if (lastTs) {
                const dtMs = Math.min(ts - lastTs, 100);
                if (el.scrollTop >= maxScroll - 1) {
                  bottomHoldMs += dtMs;
                  if (bottomHoldMs >= 1200) {
                    el.scrollTop = 0;
                    accum = 0;
                    bottomHoldMs = 0;
                  }
                } else {
                  bottomHoldMs = 0;
                  accum += (dtMs / 1000) * 24;
                  if (accum >= 1) {
                    const step = Math.floor(accum);
                    accum -= step;
                    el.scrollTop = Math.min(maxScroll, el.scrollTop + step);
                  }
                }
              }
              lastTs = ts;
            }
          }
          rafId = requestAnimationFrame(tick);
        };
        rafId = requestAnimationFrame(tick);
        return () => { if (rafId) cancelAnimationFrame(rafId); };
      }, [activeView, newsAutoScroll, newsHoverPaused, newsLoading, newsItems.length, newsFilter]);

      useEffect(() => {
        const sym = (selectedTicker || activeStock?.ticker || '').trim().toUpperCase();
        if (activeView !== 'detail' || !sym) return;
        let cancelled = false;
        const ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
        setNewsItems([]);
        setNewsLoading(true);
        setNewsFilter('all');
        if (newsReelRef.current) newsReelRef.current.scrollTop = 0;
        const matchedStock = auditedStocksMap[sym] || (activeStock?.ticker === sym ? activeStock : null);
        const q = new URLSearchParams({
          name: matchedStock?.name || '',
          cik: matchedStock?.cik || '',
        });
        fetch(`/api/stock/${encodeURIComponent(sym)}/news?${q.toString()}`, ctrl ? { signal: ctrl.signal } : undefined)
          .then((r) => (r.ok ? r.json() : { items: [] }))
          .then((d) => {
            if (!cancelled && (!d.ticker || d.ticker.toUpperCase() === sym)) {
              setNewsItems(Array.isArray(d.items) ? d.items : []);
            }
          })
          .catch(() => {
            if (!cancelled) setNewsItems([]);
          })
          .finally(() => {
            if (!cancelled) setNewsLoading(false);
          });
        return () => {
          cancelled = true;
          if (ctrl) ctrl.abort();
        };
      }, [activeView, selectedTicker, auditedStocksMap[selectedTicker]?.name, auditedStocksMap[selectedTicker]?.cik]);

      useEffect(() => {
        if (cmdPaletteOpen) {
          setTimeout(() => cmdInputRef.current && cmdInputRef.current.focus(), 40);
        }
      }, [cmdPaletteOpen]);

      useEffect(() => {
        const phrases = ['Can I buy AAPL?', 'Is NVDA permissible?', 'Is COST halal?', 'Check TM debt ratio...', 'Audit MSFT ethics...'];
        let pIdx = 0, cIdx = 0, deleting = false, timer = null;
        const tick = () => {
          const cur = phrases[pIdx];
          if (!deleting) {
            cIdx++;
            setTwText(cur.slice(0, cIdx));
            if (cIdx === cur.length) { deleting = true; timer = setTimeout(tick, 1400); return; }
          } else {
            cIdx--;
            setTwText(cur.slice(0, cIdx));
            if (cIdx === 0) { deleting = false; pIdx = (pIdx + 1) % phrases.length; }
          }
          timer = setTimeout(tick, deleting ? 32 : 62);
        };
        timer = setTimeout(tick, 250);
        return () => clearTimeout(timer);
      }, []);

      const dismissDisclaimer = () => { setDisclaimerDismissed(true); try { sessionStorage.setItem('disclaimerDismissed', 'true'); } catch (_) {} };
      const reopenDisclaimer = () => { setDisclaimerDismissed(false); try { sessionStorage.removeItem('disclaimerDismissed'); } catch (_) {} };

      const syncUrl = useCallback((view, ticker, mode, replace = false) => {
        try {
          const modeQuery = mode === 'STANDARD' ? '?mode=STANDARD' : '';
          const nextUrl = view === 'privacy'
            ? '/privacy'
            : view === 'terms'
              ? '/terms'
              : (view === 'detail' && ticker)
                ? `/stock/${encodeURIComponent(ticker)}${modeQuery}`
                : `/${modeQuery}`;
          const curUrl = `${window.location.pathname}${window.location.search}`;
          if (curUrl !== nextUrl) {
            if (replace) window.history.replaceState({ view, ticker, mode }, '', nextUrl);
            else window.history.pushState({ view, ticker, mode }, '', nextUrl);
          }
          document.title = view === 'privacy'
            ? 'Privacy Policy — AuditMAL'
            : view === 'terms'
              ? 'Terms of Service — AuditMAL'
              : (view === 'detail' && ticker)
                ? `${ticker} — AuditMAL Shariah & Ethical Screener`
                : 'AuditMAL — Private-Wealth Shariah & Ethical Equity Screener';
        } catch (_) {}
      }, []);

      const goHome = useCallback(() => {
        setActiveView('home');
        syncUrl('home', null, policyMode, false);
      }, [policyMode, syncUrl]);

      const openLegalPage = useCallback((page, e) => {
        if (e && e.preventDefault) e.preventDefault();
        const target = page === 'terms' ? 'terms' : 'privacy';
        setActiveView(target);
        syncUrl(target, null, policyMode, false);
        try { window.scrollTo({ top: 0, behavior: 'smooth' }); } catch (_) {}
      }, [policyMode, syncUrl]);

      const handleCopyShareLink = useCallback(() => {
        const url = window.location.href;
        const done = () => {
          setCopiedLink(true);
          setTimeout(() => setCopiedLink(false), 2000);
        };
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(url).then(done).catch(() => {});
        } else {
          const ta = document.createElement('textarea');
          ta.value = url;
          document.body.appendChild(ta);
          ta.select();
          try { document.execCommand('copy'); done(); } catch (_) {}
          document.body.removeChild(ta);
        }
      }, []);

      const selectReqIdRef = useRef(0);
      const selectAbortRef = useRef(null);

      const handleSelectTicker = useCallback(async (sym, forceRefresh = false, skipPush = false) => {
        const clean = String(sym || '').trim().toUpperCase();
        if (!clean) return;
        const reqId = ++selectReqIdRef.current;
        if (selectAbortRef.current) {
          try { selectAbortRef.current.abort(); } catch (_) {}
        }
        const abortCtrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
        selectAbortRef.current = abortCtrl;

        setIsSearchOpen(false);
        setCmdPaletteOpen(false);
        setPortfolioOpen(false);
        setSearchQuery('');
        setApiError(null);
        setSelectedTicker(clean);
        setActiveView('detail');
        if (!forceRefresh) setTimeframe('1Y');
        if (!skipPush) syncUrl('detail', clean, policyMode, false);
        setProhibitedOpen(false);
        setIsLoading(true);
        setIsReauditing(Boolean(forceRefresh));
        if (forceRefresh) {
          setAnalystReviewsCache((prev) => {
            const next = { ...prev };
            Object.keys(next).forEach((k) => { if (k.startsWith(clean + '_')) delete next[k]; });
            return next;
          });
        }
        try {
          const url = `${API_BASE_URL}/api/stock/${encodeURIComponent(clean)}${forceRefresh ? '?refresh=true&skip_chart=true' : ''}`;
          const resp = await fetchWithTimeout(url, abortCtrl ? { signal: abortCtrl.signal } : {});
          if (reqId !== selectReqIdRef.current) return;
          if (!resp.ok) {
            const err = await resp.json().catch(() => ({}));
            if (reqId === selectReqIdRef.current) {
              setApiError(err.detail || `HTTP ${resp.status} for ${clean}`);
            }
            return;
          }
          const data = await resp.json();
          if (reqId !== selectReqIdRef.current) return;
          const rec = buildStockRecordFromBackend(data);
          rec._forceReviewRefresh = forceRefresh;
          setAuditedStocksMap((prev) => ({
            ...prev,
            [clean]: forceRefresh && prev[clean]?.historicalBars?.length && !(rec.historicalBars && rec.historicalBars.length)
              ? { ...rec, historicalBars: prev[clean].historicalBars }
              : rec,
          }));
          if (!forceRefresh) {
            setChartBars(rec.historicalBars || []);
          }
        } catch (err) {
          if (reqId !== selectReqIdRef.current || err?.name === 'AbortError') return;
          setApiError(err?.message || 'Backend error');
        } finally {
          if (reqId === selectReqIdRef.current) {
            setIsLoading(false);
            setIsReauditing(false);
          }
        }
      }, [policyMode, syncUrl]);

      useEffect(() => {
        const parsed = parseAuditmalUrl();
        if (parsed.ticker) {
          syncUrl('detail', parsed.ticker, parsed.mode || policyMode, true);
          handleSelectTicker(parsed.ticker, false, true);
        }
        const onPopState = () => {
          const next = parseAuditmalUrl();
          if (next.mode) setPolicyMode(next.mode);
          if (next.legalPage) {
            setActiveView(next.legalPage);
            document.title = next.legalPage === 'terms' ? 'Terms of Service — AuditMAL' : 'Privacy Policy — AuditMAL';
          } else if (next.ticker) {
            handleSelectTicker(next.ticker, false, true);
          } else {
            setActiveView('home');
            document.title = 'AuditMAL — Private-Wealth Shariah & Ethical Equity Screener';
          }
        };
        window.addEventListener('popstate', onPopState);
        return () => window.removeEventListener('popstate', onPopState);
      }, []);

      useEffect(() => {
        syncUrl(activeView, activeView === 'detail' ? selectedTicker : null, policyMode, true);
      }, [policyMode, activeView, selectedTicker, syncUrl]);

      const handleTimeframeChange = async (tf) => {
        setTimeframe(tf);
        setChartLoading(true);
        try {
          const r = await fetchWithTimeout(`${API_BASE_URL}/api/stock/${encodeURIComponent(selectedTicker)}/chart?tf=${tf}`);
          if (r.ok) {
            const j = await r.json();
            if (Array.isArray(j.bars)) setChartBars(j.bars);
          }
        } catch (_) {}
        finally {
          setChartLoading(false);
        }
      };

      useEffect(() => {
    fetchWithTimeout(`${API_BASE_URL}/api/health`)
      .then((r) => r.json().then((j) => r.ok ? setBackendStatus(`Live: ${(j.data_sources && j.data_sources.length ? j.data_sources : ['SEC EDGAR']).join(' + ')} (${j.quarter})`) : setApiError(j.detail)))
      .catch(() => setApiError('Backend health check failed'));
  }, []);

  useEffect(() => {
    setApprovedLoading(true);
    fetchWithTimeout(`${API_BASE_URL}/api/approved?mode=${policyMode}`, {}, 25000)
      .then((r) => r.ok ? r.json() : null)
      .then((j) => { if (j?.results) setApprovedStocks(j.results); })
      .catch(() => {})
      .finally(() => setApprovedLoading(false));
  }, [policyMode]);

      const EMPTY_PORTFOLIO = useMemo(() => ({
        holdings: [],
        summary: { count: 0, total_value: 0, total_cost: 0, total_pnl: 0, total_pnl_pct: 0, compliant_weight_pct: 0, total_dividends_received: 0, total_tathir_due: 0 }
      }), []);

      const refreshAuth = useCallback(async () => {
        try {
          const r = await fetchWithTimeout(`${API_BASE_URL}/api/auth/me`, {}, 15000);
          if (r.ok) {
            const j = await r.json();
            setCurrentUser(j?.authenticated ? j.user : null);
          } else {
            setCurrentUser(null);
          }
        } catch (_) {
          setCurrentUser(null);
        } finally {
          setAuthLoading(false);
        }
      }, []);

      useEffect(() => {
        refreshAuth();
      }, [refreshAuth]);

      const openAuthModal = useCallback((mode = 'login') => {
        setAuthMode(mode);
        setAuthError(null);
        setAuthUsername('');
        setAuthPassword('');
        setAuthShowPw(false);
        setAuthModalOpen(true);
        setAccountMenuOpen(false);
      }, []);

      const refreshPortfolio = useCallback(async () => {
        if (!currentUser) {
          setPortfolioData(EMPTY_PORTFOLIO);
          return;
        }
        try {
          const r = await fetchWithTimeout(`${API_BASE_URL}/api/portfolio`);
          if (r.status === 401) {
            setCurrentUser(null);
            setPortfolioData(EMPTY_PORTFOLIO);
            return;
          }
          if (r.ok) {
            const j = await r.json();
            setPortfolioData(j);
          }
        } catch (_) {}
      }, [currentUser, EMPTY_PORTFOLIO]);

      useEffect(() => {
        refreshPortfolio();
      }, [refreshPortfolio]);

      const validateUsernameClient = (val) => {
        const raw = String(val || '');
        if (/\s/.test(raw)) return 'Username cannot contain spaces.';
        if (raw.length < 3 || raw.length >= 15) return 'Username must be 3–14 characters (under 15).';
        if (!/^[A-Za-z0-9_.-]+$/.test(raw)) return 'Use only letters, numbers, _, ., or -.';
        return null;
      };

      const handleAuthSubmit = async (e) => {
        e.preventDefault();
        setAuthError(null);
        const email = authEmail.trim();
        if (!email || !authPassword) {
          setAuthError('Please enter both your email and password.');
          return;
        }
        if (authMode === 'signup') {
          const uErr = validateUsernameClient(authUsername);
          if (uErr) {
            setAuthError(uErr);
            return;
          }
          if (authPassword.length < 12 || authPassword.length > 128) {
            setAuthError('Password must be between 12 and 128 characters.');
            return;
          }
        }
        setAuthBusy(true);
        try {
          const endpoint = authMode === 'signup' ? '/api/auth/signup' : '/api/auth/login';
          const payload = authMode === 'signup'
            ? { email, password: authPassword, username: authUsername }
            : { email, password: authPassword };
          const r = await fetchWithTimeout(`${API_BASE_URL}${endpoint}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
          }, 20000);
          const data = await r.json().catch(() => ({}));
          if (!r.ok) {
            setAuthError(data.detail || 'Authentication failed. Please try again.');
            return;
          }
          setCurrentUser(data.user || null);
          setAuthUsername('');
          setAuthPassword('');
          setAuthModalOpen(false);
        } catch (err) {
          setAuthError(err?.message || 'Unable to reach authentication service.');
        } finally {
          setAuthBusy(false);
        }
      };

      const handleUsernameSave = async (e) => {
        e.preventDefault();
        setUsernameFeedback(null);
        const errMsg = validateUsernameClient(usernameDraft);
        if (errMsg) {
          setUsernameFeedback({ type: 'error', text: errMsg });
          return;
        }
        setUsernameBusy(true);
        try {
          const r = await fetchWithTimeout(`${API_BASE_URL}/api/auth/username`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: usernameDraft })
          }, 15000);
          const data = await r.json().catch(() => ({}));
          if (!r.ok) {
            setUsernameFeedback({ type: 'error', text: data.detail || 'Unable to update username.' });
            return;
          }
          if (data.user) setCurrentUser(data.user);
          setEditingUsername(false);
          setUsernameFeedback({ type: 'ok', text: `Username updated to @${data.user?.username || usernameDraft}` });
        } catch (err) {
          setUsernameFeedback({ type: 'error', text: err?.message || 'Network error updating username.' });
        } finally {
          setUsernameBusy(false);
        }
      };

      const handleLogout = async () => {
        setAccountMenuOpen(false);
        try {
          await fetchWithTimeout(`${API_BASE_URL}/api/auth/logout`, { method: 'POST' }, 15000);
        } catch (_) {}
        setCurrentUser(null);
        setPortfolioData(EMPTY_PORTFOLIO);
      };

      const handleLogoutAll = async () => {
        setAccountMenuOpen(false);
        try {
          await fetchWithTimeout(`${API_BASE_URL}/api/auth/logout-all`, { method: 'POST' }, 15000);
        } catch (_) {}
        setCurrentUser(null);
        setPortfolioData(EMPTY_PORTFOLIO);
      };

      const handleSaveHolding = async (e) => {
        e.preventDefault();
        setPfError(null);
        if (!currentUser) {
          openAuthModal('login');
          return;
        }
        const sym = (pfTicker || selectedTicker).trim().toUpperCase();
        const sh = parseFloat(pfShares);
        const cost = parseFloat(pfAvgCost);
        const div = parseFloat(pfDividends || '0');
        if (!sym || !(sh > 0) || !(cost >= 0) || !(div >= 0)) {
          setPfError('Enter a ticker, shares > 0, and non-negative cost/dividends.');
          return;
        }
        setPfBusy(true);
        try {
          const r = await fetchWithTimeout(`${API_BASE_URL}/api/portfolio/holdings`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ticker: sym, shares: sh, avg_cost: cost, dividends_received: div })
          }, 20000);
          if (r.status === 401) {
            setCurrentUser(null);
            setPortfolioData(EMPTY_PORTFOLIO);
            openAuthModal('login');
            return;
          }
          if (!r.ok) {
            const err = await r.json().catch(() => ({}));
            setPfError(err.detail || 'Could not save holding.');
          } else {
            setPortfolioData(await r.json());
            setPfTicker('');
            setPfShares('');
            setPfAvgCost('');
            setPfDividends('0');
          }
        } catch (err) {
          setPfError(err?.message || 'Failed to save holding.');
        } finally {
          setPfBusy(false);
        }
      };

      const handleDeleteHolding = async (sym) => {
        if (!currentUser) {
          openAuthModal('login');
          return;
        }
        setPfBusy(true);
        try {
          const r = await fetchWithTimeout(`${API_BASE_URL}/api/portfolio/holdings/${encodeURIComponent(sym)}`, { method: 'DELETE' });
          if (r.status === 401) {
            setCurrentUser(null);
            setPortfolioData(EMPTY_PORTFOLIO);
            openAuthModal('login');
            return;
          }
          if (r.ok) setPortfolioData(await r.json());
        } finally {
          setPfBusy(false);
        }
      };

      useEffect(() => {
        fetchWithTimeout(`${API_BASE_URL}/api/discovery?cap=${activeCapTab}`)
          .then((r) => r.ok ? r.json() : null)
          .then((j) => j?.results && setDiscoveryRows(j.results))
          .catch(() => {});
      }, [activeCapTab]);

      useEffect(() => {
        const t = setTimeout(() => setDebouncedQuery(searchQuery.trim()), 280);
        return () => clearTimeout(t);
      }, [searchQuery]);

      useEffect(() => {
        if (!debouncedQuery) { setSearchResults([]); return; }
        fetchWithTimeout(`${API_BASE_URL}/api/search?q=${encodeURIComponent(debouncedQuery)}`)
          .then((r) => r.ok ? r.json() : null)
          .then((j) => setSearchResults(j?.results || []))
          .catch(() => setSearchResults([]));
      }, [debouncedQuery]);

      useEffect(() => {
        const onDown = (e) => {
          const inHeaderSearch = searchRef.current && searchRef.current.contains(e.target);
          const inHeroSearch = heroSearchRef.current && heroSearchRef.current.contains(e.target);
          if (!inHeaderSearch && !inHeroSearch) setIsSearchOpen(false);
          if (menuRef.current && !menuRef.current.contains(e.target)) setMenuOpen(false);
          if (watchlistRef.current && !watchlistRef.current.contains(e.target)) setWatchlistOpen(false);
          if (accountRef.current && !accountRef.current.contains(e.target)) setAccountMenuOpen(false);
        };
        document.addEventListener('mousedown', onDown);
        return () => document.removeEventListener('mousedown', onDown);
      }, []);

      useEffect(() => {
        try { localStorage.setItem('auditmal_watchlist_v1', JSON.stringify(watchlist)); } catch (_) {}
      }, [watchlist]);

      const isWatched = useCallback((sym) => watchlist.some((w) => w.ticker === String(sym || '').toUpperCase()), [watchlist]);

      const toggleWatchlist = useCallback((stockObj, evalObj) => {
        const sym = String(stockObj?.ticker || '').trim().toUpperCase();
        if (!sym) return;
        setWatchlist((prev) => {
          if (prev.some((w) => w.ticker === sym)) {
            return prev.filter((w) => w.ticker !== sym);
          }
          return [{
            ticker: sym,
            name: stockObj?.name || sym,
            price: stockObj?.price ?? null,
            changePct: stockObj?.changePct ?? null,
            score: evalObj?.totalScore ?? null,
            status: evalObj?.overallStatus || null,
            addedAt: Date.now(),
          }, ...prev];
        });
      }, []);

      const removeFromWatchlist = useCallback((sym) => {
        const clean = String(sym || '').trim().toUpperCase();
        setWatchlist((prev) => prev.filter((w) => w.ticker !== clean));
      }, []);

      const loadedStock = auditedStocksMap[selectedTicker] || null;
      const isStockLoaded = Boolean(loadedStock);
      const activeStock = useMemo(
        () => loadedStock || buildStockRecordFromBackend({ ticker: selectedTicker, company_name: selectedTicker }),
        [loadedStock, selectedTicker]
      );
      const baseEval = useMemo(() => evaluateDeterministicAudit(activeStock, policyMode, null), [activeStock, policyMode]);
      const cacheKey = `${activeStock.ticker}_${policyMode}_${baseEval.overallStatus}`;

      useEffect(() => {
        if (!isStockLoaded || analystReviewsCache[cacheKey]) return;
        let cancelled = false;
        const refreshQs = activeStock._forceReviewRefresh ? '?refresh=true' : '';
        fetchWithTimeout(`${API_BASE_URL}/api/review${refreshQs}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            ticker: activeStock.ticker,
            company_name: activeStock.name,
            sector: activeStock.sector,
            industry: activeStock.industry,
            description: activeStock.description,
            policy_mode: policyMode,
            overall_status: baseEval.overallStatus,
            total_score: baseEval.totalScore,
            impure_revenue_pct: activeStock.tier1.impureRevenueRatioPct,
            debt_ratio_pct: activeStock.tier2.debtRatio36mPct,
            cash_ratio_pct: activeStock.tier2.cashRatio36mPct,
            dod_ratio_pct: activeStock.tier3.dodRatioPct,
            sipri_match: activeStock.tier3.sipriMatch,
            kinetic_dod_usd: activeStock.tier3.kineticDodUsd,
            pac_disbursements_4yr_usd: activeStock.tier3.pacDisbursements4yrUsd,
            pac_api_checked: activeStock.tier3.pacApiChecked,
            lda_flag: activeStock.tier3.ldaFlag,
            lda_api_checked: activeStock.tier3.ldaApiChecked,
            geopolitical_reason: activeStock.tier3.geopoliticalFlag?.summary || null,
            ethics_borderline_reason: activeStock.tier3.ethicsBorderlineReason || null,
            hard_gate_reasons: baseEval.hardGateReasons
          })
        }, 25000)
          .then((r) => r.ok ? r.json() : null)
          .then((rev) => { if (!cancelled && rev) setAnalystReviewsCache((prev) => ({ ...prev, [cacheKey]: rev })); })
          .catch(() => {});
        return () => { cancelled = true; };
      }, [isStockLoaded, selectedTicker, cacheKey, policyMode]);

      const currentReview = analystReviewsCache[cacheKey] || {
        summaryText: isLoading ? 'Running Three-Tier whitepaper audit...' : 'Generating grounded compliance summary...',
        provider: 'AUDITMAL_ENGINE',
        aiGeopoliticalFlag: null,
        cached: activeStock.fromCache
      };

      const activeEval = useMemo(
        () => evaluateDeterministicAudit(activeStock, policyMode, currentReview),
        [activeStock, policyMode, currentReview]
      );

      useEffect(() => {
        if (activeView !== 'detail' || !activeStock?.ticker || !auditedStocksMap[activeStock.ticker]) return;
        setWatchlist((prev) => {
          const idx = prev.findIndex((w) => w.ticker === activeStock.ticker);
          if (idx === -1) return prev;
          const cur = prev[idx];
          const nextItem = {
            ...cur,
            name: activeStock.name || cur.name,
            price: activeStock.price ?? cur.price,
            changePct: activeStock.changePct ?? cur.changePct,
            score: activeEval.totalScore ?? cur.score,
            status: activeEval.overallStatus || cur.status,
          };
          if (cur.name === nextItem.name && cur.price === nextItem.price && cur.changePct === nextItem.changePct && cur.score === nextItem.score && cur.status === nextItem.status) {
            return prev;
          }
          const copy = [...prev];
          copy[idx] = nextItem;
          return copy;
        });
      }, [activeView, activeStock, activeEval, auditedStocksMap]);

      const fmtUsd = (v) => v == null ? 'N/A' : v >= 1e12 ? `$${(v/1e12).toFixed(2)}T` : v >= 1e9 ? `$${(v/1e9).toFixed(2)}B` : v >= 1e6 ? `$${(v/1e6).toFixed(1)}M` : `$${Number(v).toLocaleString()}`;
      const divNum = Math.max(0, parseFloat(dividendInput) || 0);
      const impureRatio = activeStock.tier1.impureRevenueRatioPct || 0;
      const tathirAmtNum = divNum * (impureRatio / 100);
      const tathirAmt = tathirAmtNum.toFixed(2);
      const netPurifiedDiv = Math.max(0, divNum - tathirAmtNum);
      const statusBadgeClasses = (st) => {
        if (st === 'NON_COMPLIANT') return 'bg-[#DC2626]/15 text-[#FCA5A5] border border-[#F87171]/48';
        if (st === 'DOUBTFUL_AUDIT_REQUIRED') return 'bg-[#D4AF37]/14 text-[#F3DC8B] border border-[#F3DC8B]/48';
        return 'bg-[#10B981]/16 text-[#6EE7B7] border border-[#34D399]/46';
      };

      return (
        <div className="min-h-screen bg-[#040706] text-[#F7F2E2] flex flex-col relative">
          <GirihBackground />
          {!disclaimerDismissed && (
            <div className="relative z-50 bg-[#070D0A] border-b border-[#1D3B2C] px-3 sm:px-5 lg:px-8 2xl:px-10 py-1.5 text-[11px] flex justify-between items-center gap-3 text-[#869D90]">
              <span className="truncate sm:whitespace-normal"><span className="text-[#D4AF37] font-tabular font-semibold uppercase tracking-[0.14em] mr-2">Research Only</span>All compliance scores, financial ratios, and market data are for educational and Shariah screening research — not financial, legal, or tax advice.</span>
              <button onClick={dismissDisclaimer} className="text-[#869D90] hover:text-[#F3DC8B] text-xs font-medium transition-colors shrink-0" aria-label="Dismiss disclaimer">✕</button>
            </div>
          )}
          {(isLoading || chartLoading || approvedLoading) && (
            <div className="top-progress-track" role="progressbar" aria-label="Loading live market and compliance data">
              <div className="top-progress-bar" />
            </div>
          )}
          <header className="sticky top-0 z-40 backdrop-blur-sm bg-[#040706]/95 border-b border-[#1D3B2C]">
            <div className="w-full max-w-[1600px] 2xl:max-w-[1880px] mx-auto px-3 sm:px-5 lg:px-8 2xl:px-10 h-14 sm:h-16 flex items-center justify-between gap-2 sm:gap-4 lg:gap-6">
              <button onClick={goHome} className="flex items-center gap-2 sm:gap-3 text-left group shrink-0">
                <RubElHizbBrandMark size={32} />
                <div className="min-w-0">
                  <div className="flex items-baseline gap-2">
                    <span className="font-luxury text-lg sm:text-[22px] font-bold tracking-wide gold-text-grad leading-none">AuditMAL</span>
                    <span className="hidden sm:inline text-[10px] font-tabular uppercase tracking-[0.18em] text-[#D4AF37]/85">v2.0</span>
                  </div>
                  <div className="hidden sm:flex items-center gap-1.5 text-[10px] text-[#869D90] mt-0.5">
                    <span className="w-1.5 h-1.5 rotate-45 bg-[#34D399] inline-block shrink-0" />
                    <span className="truncate max-w-[190px] lg:max-w-[260px]">{backendStatus || 'AAOIFI 21/59 • Private-Wealth Screener'}</span>
                  </div>
                </div>
              </button>

              <button
                onClick={() => setCmdPaletteOpen(true)}
                className="flex-1 min-w-0 max-w-md h-9 flex items-center justify-between gap-2 sm:gap-3 px-2.5 sm:px-3.5 rounded-lg bg-[#070D0A] hover:bg-[#11231B] border border-[#1D3B2C] hover:border-[#D4AF37]/50 text-xs text-[#869D90] hover:text-[#CBD7D0] transition-colors"
              >
                <span className="flex items-center gap-2 sm:gap-2.5 min-w-0 truncate">
                  <svg className="w-3.5 h-3.5 text-[#D4AF37] shrink-0" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth="2"><path strokeLinecap="round" strokeLinejoin="round" d="M21 21l-4.35-4.35M17 11a6 6 0 11-12 0 6 6 0 0112 0z" /></svg>
                  <span className="sm:hidden truncate">Search...</span>
                  <span className="hidden sm:inline truncate">Search stocks, ETFs, or commodities...</span>
                </span>
                <kbd className="hidden sm:inline-flex items-center px-1.5 py-0.5 rounded-[5px] bg-[#0C1813] border border-[#2A543E] text-[10px] font-tabular text-[#D4AF37] shrink-0">⌘K</kbd>
              </button>

              <nav className="flex items-center gap-2.5 sm:gap-4 lg:gap-5 shrink-0" aria-label="Primary navigation">
                <div className="hidden md:flex items-center gap-4 h-16 text-xs font-medium">
                  <button
                    onClick={() => setPolicyMode('STRICT')}
                    data-active={policyMode === 'STRICT'}
                    className={`tab-underline-item h-full inline-flex items-center border-b-2 ${policyMode === 'STRICT' ? 'border-transparent text-[#F3DC8B] font-semibold' : 'border-transparent text-[#869D90] hover:text-[#F7F2E2]'}`}
                  >
                    Strict
                  </button>
                  <button
                    onClick={() => setPolicyMode('STANDARD')}
                    data-active={policyMode === 'STANDARD'}
                    className={`tab-underline-item h-full inline-flex items-center border-b-2 ${policyMode === 'STANDARD' ? 'border-transparent text-[#F3DC8B] font-semibold' : 'border-transparent text-[#869D90] hover:text-[#F7F2E2]'}`}
                  >
                    Standard
                  </button>
                </div>

                <span className="hidden md:block h-4 w-px bg-[#1D3B2C]" aria-hidden="true" />

                <button
                  onClick={() => setWhitepaperOpen(true)}
                  className="hidden lg:inline-flex items-center gap-1.5 text-xs font-medium text-[#CBD7D0] hover:text-[#F3DC8B] underline-offset-4 hover:underline decoration-[#D4AF37] transition-colors"
                  title="Read &amp; Download Screening Whitepaper (PDF)"
                >
                  <span>Whitepaper</span>
                </button>

                <div ref={watchlistRef} className="relative">
                  <button
                    onClick={() => setWatchlistOpen((o) => !o)}
                    className={`inline-flex items-center gap-1 sm:gap-1.5 min-h-[36px] text-xs font-medium transition-colors ${watchlistOpen ? 'text-[#F3DC8B]' : 'text-[#CBD7D0] hover:text-[#F3DC8B]'}`}
                    title="Starred Watchlist"
                    aria-label="Open Watchlist"
                  >
                    <svg className="w-3.5 h-3.5 text-[#D4AF37]" fill={watchlist.length > 0 ? 'currentColor' : 'none'} viewBox="0 0 24 24" stroke="currentColor" strokeWidth="1.9"><path strokeLinecap="round" strokeLinejoin="round" d="M11.48 3.499a.562.562 0 011.04 0l2.125 5.111a.563.563 0 00.475.345l5.518.442c.499.04.701.663.321.988l-4.204 3.602a.563.563 0 00-.182.557l1.285 5.385a.562.562 0 01-.84.61l-4.725-2.885a.563.563 0 00-.586 0L6.982 20.54a.562.562 0 01-.84-.61l1.285-5.386a.562.562 0 00-.182-.557l-4.204-3.602a.563.563 0 01.321-.988l5.518-.442a.563.563 0 00.475-.345L11.48 3.5z" /></svg>
                    <span className="hidden sm:inline">Watchlist</span>
                    <span className="font-tabular text-[11px] text-[#D4AF37]">{watchlist.length}</span>
                  </button>
                  {watchlistOpen && (
                    <div className="anim-fade fixed inset-x-3 top-16 sm:absolute sm:inset-x-auto sm:right-0 sm:top-auto sm:mt-2 sm:w-96 bg-[#11231B] text-[#F7F2E2] rounded-xl border border-[#D4AF37]/45 overflow-hidden z-50 shadow-2xl">
                      <div className="px-4 py-3 border-b border-[#1D3B2C] flex items-center justify-between gap-2 bg-[#0C1813]">
                        <div className="flex items-center gap-2">
                          <span className="text-[#D4AF37] text-sm">★</span>
                          <span className="font-luxury text-base font-bold text-[#F3DC8B]">Watchlist</span>
                          <span className="font-tabular text-[10px] px-2 py-0.5 rounded-[5px] bg-[#070D0A] text-[#CBD7D0] border border-[#2A543E]">{watchlist.length}</span>
                        </div>
                        <span className="text-[10px] font-tabular uppercase tracking-wider text-[#869D90]">Monitored</span>
                      </div>
                      {watchlist.length === 0 ? (
                        <div className="px-5 py-7 text-center space-y-1.5">
                          <div className="text-xs font-semibold text-[#F7F2E2]">No starred stocks yet</div>
                          <div className="text-[11px] text-[#869D90] leading-relaxed">Open any stock and click <span className="text-[#F3DC8B] font-semibold">★ Watch</span> to monitor it here without adding it to your Portfolio.</div>
                        </div>
                      ) : (
                        <div className="max-h-96 overflow-y-auto divide-y divide-[#1D3B2C]">
                          {watchlist.map((item) => (
                            <div key={item.ticker} className="flex items-center justify-between gap-2 px-3.5 py-2.5 hover:bg-[#162E23] transition-colors">
                              <button
                                onClick={() => { setWatchlistOpen(false); handleSelectTicker(item.ticker); }}
                                className="flex-1 min-w-0 flex items-center justify-between gap-2.5 text-left"
                              >
                                <div className="flex items-center gap-2.5 min-w-0">
                                  <TickerEmblem ticker={item.ticker} size={32} />
                                  <div className="min-w-0">
                                    <div className="flex items-center gap-1.5">
                                      <span className="font-tabular font-bold text-sm text-[#F3DC8B]">{item.ticker}</span>
                                      {item.score != null && (
                                        <span className={`font-tabular text-[10px] font-bold px-1.5 py-0.5 rounded-[5px] ${statusBadgeClasses(item.status)}`}>{item.score}</span>
                                      )}
                                    </div>
                                    <div className="text-[11px] text-[#869D90] truncate">{item.name}</div>
                                  </div>
                                </div>
                                <div className="text-right font-tabular shrink-0">
                                  <div className="text-xs font-bold text-[#F7F2E2]">{item.price != null ? `$${Number(item.price).toFixed(2)}` : '—'}</div>
                                  {item.changePct != null && (
                                    <div className={`text-[10px] font-semibold ${item.changePct >= 0 ? 'text-[#6EE7B7]' : 'text-[#FCA5A5]'}`}>{item.changePct >= 0 ? '+' : ''}{Number(item.changePct).toFixed(2)}%</div>
                                  )}
                                </div>
                              </button>
                              <button
                                onClick={(e) => { e.stopPropagation(); removeFromWatchlist(item.ticker); }}
                                className="p-1.5 rounded-[5px] text-[#869D90] hover:text-[#FCA5A5] hover:bg-[#DC2626]/15 transition-colors shrink-0"
                                title={`Remove ${item.ticker} from Watchlist`}
                                aria-label={`Remove ${item.ticker} from Watchlist`}
                              >
                                ✕
                              </button>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                </div>
                <button
                  onClick={() => { refreshPortfolio(); setPortfolioOpen(true); }}
                  className="inline-flex items-center gap-1 sm:gap-1.5 min-h-[36px] text-xs font-medium text-[#CBD7D0] hover:text-[#F3DC8B] transition-colors"
                >
                  <svg className="w-3.5 h-3.5 text-[#D4AF37]" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth="1.8"><path strokeLinecap="round" strokeLinejoin="round" d="M3 10h18M7 15h1m4 0h1m-7 4h12a3 3 0 003-3V8a3 3 0 00-3-3H6a3 3 0 00-3 3v8a3 3 0 003 3z" /></svg>
                  <span className="hidden sm:inline">Portfolio</span>
                  <span className="font-tabular text-[11px] text-[#D4AF37]">{currentUser ? (portfolioData.summary?.count || 0) : '🔒'}</span>
                </button>

                <button
                  onClick={() => { setBillingError(null); setBillingModalOpen(true); }}
                  className="hidden sm:inline-flex items-center gap-1.5 text-xs font-semibold text-[#F3DC8B] hover:text-[#F7F2E2] border-b border-transparent hover:border-[#D4AF37] pb-0.5 transition-colors whitespace-nowrap"
                >
                  <span>{currentUser && currentUser.is_pro ? 'Pro' : 'Upgrade'}</span>
                </button>

                <span className="hidden sm:block h-4 w-px bg-[#1D3B2C]" aria-hidden="true" />

                <div ref={accountRef} className="relative">
                  {currentUser ? (
                    <>
                      <button
                        onClick={() => {
                          setAccountMenuOpen((o) => {
                            const next = !o;
                            if (next) {
                              setEditingUsername(false);
                              setUsernameDraft(currentUser.username || '');
                              setUsernameFeedback(null);
                            }
                            return next;
                          });
                        }}
                        className="inline-flex items-center gap-1.5 min-h-[36px] text-xs font-semibold text-[#F3DC8B] hover:text-[#F7F2E2] transition-colors max-w-[170px]"
                        title={currentUser.username ? `@${currentUser.username} (${currentUser.email})` : currentUser.email}
                      >
                        <span className="w-1.5 h-1.5 rotate-45 bg-[#34D399] shrink-0" />
                        <span className="truncate hidden sm:inline">{currentUser.username ? `@${currentUser.username}` : currentUser.email}</span>
                        <span className="sm:hidden">Vault</span>
                      </button>
                      {accountMenuOpen && (
                        <div className="anim-fade fixed inset-x-3 top-16 sm:absolute sm:inset-x-auto sm:right-0 sm:top-auto sm:mt-2 sm:w-72 bg-[#11231B] text-[#F7F2E2] rounded-xl border border-[#D4AF37]/45 py-2 z-50 text-xs shadow-2xl">
                          <div className="px-4 py-2.5 border-b border-[#1D3B2C]">
                            <div className="flex items-center justify-between gap-2">
                              <div className="text-[10px] font-tabular uppercase tracking-wider text-[#869D90]">Signed In Vault</div>
                              {(currentUser.is_admin || currentUser.is_pro) && (
                                <span className="text-[9px] font-tabular uppercase tracking-wider px-2 py-0.5 rounded-[5px] bg-[#D4AF37]/15 text-[#F3DC8B] border border-[#D4AF37]/50">
                                  {currentUser.is_admin ? 'ADMIN • PRO' : (currentUser.plan_tier === 'PRO_LIFETIME' || currentUser.plan_tier === 'LIFETIME' ? 'PRO LIFETIME' : 'PRO')}
                                </span>
                              )}
                            </div>
                            <div className="font-semibold text-[#F3DC8B] truncate mt-1">
                              {currentUser.username ? `@${currentUser.username}` : 'No username set'}
                            </div>
                            <div className="text-[11px] text-[#869D90] truncate">{currentUser.email}</div>
                          </div>
                          <div className="px-4 py-2.5 border-b border-[#1D3B2C]">
                            {!editingUsername ? (
                              <button
                                type="button"
                                onClick={() => {
                                  setUsernameDraft(currentUser.username || '');
                                  setUsernameFeedback(null);
                                  setEditingUsername(true);
                                }}
                                className="w-full py-1.5 px-2.5 rounded-lg bg-[#070D0A] hover:bg-[#162E23] border border-[#2A543E] hover:border-[#D4AF37]/50 text-[#CBD7D0] text-left flex items-center justify-between transition-colors"
                              >
                                <span>{currentUser.username ? 'Change Username' : 'Set Username'}</span>
                                <span className="font-tabular text-[10px] text-[#F3DC8B]">Edit</span>
                              </button>
                            ) : (
                              <form onSubmit={handleUsernameSave} className="space-y-2">
                                <div className="flex items-center justify-between text-[10px] font-tabular text-[#869D90]">
                                  <span>New Username</span>
                                  <span className={usernameDraft.length >= 3 && usernameDraft.length < 15 && !/\s/.test(usernameDraft) ? 'text-[#6EE7B7]' : 'text-[#F3DC8B]'}>
                                    {usernameDraft.length}/14 • no spaces
                                  </span>
                                </div>
                                <input
                                  type="text"
                                  maxLength={14}
                                  value={usernameDraft}
                                  onChange={(e) => setUsernameDraft(e.target.value.replace(/\s+/g, ''))}
                                  placeholder="e.g. halal_investor"
                                  className="w-full px-2.5 py-1.5 rounded-lg border border-[#2A543E] bg-[#070D0A] text-[#F7F2E2] placeholder-[#5A7064] focus:outline-none focus:border-[#D4AF37] text-xs"
                                />
                                <div className="flex items-center gap-1.5">
                                  <button
                                    type="submit"
                                    disabled={usernameBusy}
                                    className="flex-1 py-1.5 rounded-lg bg-[#10291E] hover:bg-[#163829] border border-[#34D399]/50 text-[#F7F2E2] font-semibold text-[11px] disabled:opacity-50 transition-colors"
                                  >
                                    {usernameBusy ? 'Saving...' : 'Save'}
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => { setEditingUsername(false); setUsernameFeedback(null); }}
                                    className="px-2.5 py-1.5 rounded-lg bg-[#070D0A] border border-[#2A543E] text-[#869D90] text-[11px]"
                                  >
                                    Cancel
                                  </button>
                                </div>
                              </form>
                            )}
                            {usernameFeedback && (
                              <div className={`mt-2 text-[11px] px-2.5 py-1.5 rounded-lg border ${usernameFeedback.type === 'ok' ? 'bg-[#10B981]/16 border-[#34D399]/46 text-[#6EE7B7]' : 'bg-[#DC2626]/15 border-[#F87171]/48 text-[#FCA5A5]'}`}>
                                {usernameFeedback.text}
                              </div>
                            )}
                          </div>
                          <button onClick={() => { setAccountMenuOpen(false); setPortfolioOpen(true); }} className="w-full px-4 py-2.5 text-left hover:bg-[#162E23] text-[#CBD7D0] flex items-center justify-between">
                            <span>Open Portfolio Vault</span>
                            <span className="font-tabular text-[10px] text-[#F3DC8B]">{portfolioData.summary?.count || 0}</span>
                          </button>
                          <button
                            onClick={() => {
                              setAccountMenuOpen(false);
                              setBillingError(null);
                              if (billingStatus && billingStatus.has_stripe_customer && !billingStatus.is_lifetime) {
                                openBillingPortal();
                              } else {
                                setBillingModalOpen(true);
                              }
                            }}
                            className="w-full px-4 py-2.5 text-left hover:bg-[#162E23] text-[#F3DC8B] flex items-center justify-between"
                          >
                            <span>{billingStatus && billingStatus.has_stripe_customer && !billingStatus.is_lifetime ? 'Manage Billing' : (currentUser.is_pro ? 'Pro Plan Status' : 'Upgrade to Pro')}</span>
                            <span className="font-tabular text-[10px] text-[#6EE7B7]">{currentUser.is_pro ? 'ACTIVE' : 'CA$8.99+'}</span>
                          </button>
                          <button onClick={handleLogout} className="w-full px-4 py-2.5 text-left hover:bg-[#162E23] text-[#CBD7D0]">
                            Sign Out
                          </button>
                          <button onClick={handleLogoutAll} className="w-full px-4 py-2.5 text-left hover:bg-[#DC2626]/15 text-[#FCA5A5] border-t border-[#1D3B2C] mt-1 pt-2.5">
                            Sign Out All Devices
                          </button>
                        </div>
                      )}
                    </>
                  ) : (
                    <button
                      onClick={() => openAuthModal('login')}
                      disabled={authLoading}
                      className="min-h-[36px] text-xs font-semibold text-[#F3DC8B] hover:text-[#F7F2E2] transition-colors whitespace-nowrap disabled:opacity-60"
                    >
                      Sign In
                    </button>
                  )}
                </div>
                <div ref={menuRef} className="relative">
                  <button onClick={() => setMenuOpen((o) => !o)} className="p-1.5 min-h-[36px] min-w-[36px] inline-flex items-center justify-center rounded-lg text-[#869D90] hover:text-[#D4AF37] hover:bg-[#11231B] transition-colors" title="Navigation &amp; Legal" aria-label="Open menu">
                    <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth="1.9"><path strokeLinecap="round" strokeLinejoin="round" d="M4 7h16M4 12h16M4 17h16" /></svg>
                  </button>
                  {menuOpen && (
                    <div className="anim-fade fixed inset-x-3 top-16 sm:absolute sm:inset-x-auto sm:right-0 sm:top-auto sm:mt-2 sm:w-64 bg-[#11231B] text-[#F7F2E2] rounded-xl border border-[#D4AF37]/45 py-1.5 z-50 text-xs shadow-2xl">
                      <div className="md:hidden px-4 py-2.5 border-b border-[#1D3B2C] flex items-center justify-between gap-4">
                        <span className="text-[10px] font-tabular uppercase tracking-wider text-[#869D90]">Standard</span>
                        <div className="flex gap-4">
                          <button onClick={() => setPolicyMode('STRICT')} className={`pb-1 border-b-2 font-semibold ${policyMode === 'STRICT' ? 'border-[#D4AF37] text-[#F3DC8B]' : 'border-transparent text-[#869D90]'}`}>Strict</button>
                          <button onClick={() => setPolicyMode('STANDARD')} className={`pb-1 border-b-2 font-semibold ${policyMode === 'STANDARD' ? 'border-[#D4AF37] text-[#F3DC8B]' : 'border-transparent text-[#869D90]'}`}>Standard</button>
                        </div>
                      </div>
                      <button onClick={() => { setMenuOpen(false); setActiveView('landing'); window.scrollTo({ top: 0, behavior: 'smooth' }); }} className="w-full px-4 py-2.5 text-left hover:bg-[#162E23] text-[#CBD7D0] flex items-center gap-2.5"><span>✦</span> Welcome &amp; Overview Page</button>
                      <button onClick={() => { setMenuOpen(false); enterDashboard(); }} className="w-full px-4 py-2.5 text-left hover:bg-[#162E23] text-[#CBD7D0] flex items-center gap-2.5"><span>⊞</span> Screener Dashboard</button>
                      <button onClick={startOnboarding} className="w-full px-4 py-2.5 text-left hover:bg-[#162E23] text-[#6EE7B7] flex items-center gap-2.5 border-b border-[#1D3B2C] pb-2.5 mb-1"><span>🧭</span> 30-Second Setup Guide</button>
                      <button onClick={() => { setMenuOpen(false); setBillingError(null); setBillingModalOpen(true); }} className="sm:hidden w-full px-4 py-2.5 text-left hover:bg-[#162E23] font-semibold text-[#F3DC8B] flex items-center gap-2.5"><span>★</span> {currentUser && currentUser.is_pro ? 'AuditMAL Pro Status' : 'Upgrade to Pro'}</button>
                      <button onClick={() => { setMenuOpen(false); setWhitepaperOpen(true); }} className="w-full px-4 py-2.5 text-left hover:bg-[#162E23] font-medium text-[#F3DC8B] flex items-center gap-2.5"><span>◆</span> Full Screening Whitepaper (v2.0)</button>
                      <button onClick={() => { setMenuOpen(false); openLegalPage('privacy'); }} className="w-full px-4 py-2.5 text-left hover:bg-[#162E23] text-[#869D90] hover:text-[#F7F2E2] flex items-center gap-2.5"><span>§</span> Privacy Policy</button>
                      <button onClick={() => { setMenuOpen(false); openLegalPage('terms'); }} className="w-full px-4 py-2.5 text-left hover:bg-[#162E23] text-[#869D90] hover:text-[#F7F2E2] flex items-center gap-2.5"><span>§</span> Terms of Service</button>
                      <button onClick={() => { setMenuOpen(false); reopenDisclaimer(); }} className="w-full px-4 py-2.5 text-left hover:bg-[#162E23] text-[#869D90] hover:text-[#F7F2E2] flex items-center gap-2.5"><span>⚖</span> Legal &amp; Shariah Disclaimer</button>
                    </div>
                  )}
                </div>
              </nav>
            </div>
          </header>

          {cmdPaletteOpen && (
            <div className="fixed inset-0 z-50 bg-black/75 flex items-start justify-center pt-[10vh] sm:pt-[12vh] px-3 sm:px-4" onClick={() => setCmdPaletteOpen(false)}>
              <div className="anim-fade w-full max-w-xl rounded-xl bg-[#11231B] border border-[#D4AF37]/50 overflow-hidden shadow-2xl" onClick={(e) => e.stopPropagation()}>
                <div className="flex items-center gap-3 px-4 py-3.5 border-b border-[#1D3B2C] bg-[#0C1813]">
                  <svg className="w-4 h-4 text-[#D4AF37]" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth="2"><path strokeLinecap="round" strokeLinejoin="round" d="M21 21l-4.35-4.35M17 11a6 6 0 11-12 0 6 6 0 0112 0z" /></svg>
                  <input
                    ref={cmdInputRef}
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); handleSelectTicker(searchResults[0]?.ticker || searchQuery); } }}
                    placeholder="Type ticker or company name (AAPL, COST, TSM, SPY, JPM)..."
                    className="flex-1 min-w-0 bg-transparent text-sm text-[#F7F2E2] placeholder-[#5A7064] focus:outline-none"
                  />
                  <kbd className="text-[10px] font-tabular px-1.5 py-0.5 rounded-[5px] bg-[#070D0A] border border-[#2A543E] text-[#869D90]">ESC</kbd>
                </div>
                <div className="max-h-80 overflow-y-auto divide-y divide-[#1D3B2C]">
                  {!debouncedQuery ? (
                    <div className="p-4 space-y-3">
                      <div className="text-[10px] uppercase tracking-[0.2em] text-[#D4AF37] font-tabular font-semibold">Quick Audit Benchmarks</div>
                      <div className="flex flex-wrap gap-2">
                        {['AAPL', 'COST', 'TSM', 'AMD', 'NVDA', 'JPM', 'SPY', 'LMT'].map((t) => (
                          <button key={t} onClick={() => handleSelectTicker(t)} className="px-3 py-1.5 rounded-[5px] bg-[#070D0A] hover:bg-[#162E23] border border-[#2A543E] hover:border-[#D4AF37]/60 font-tabular text-xs font-semibold text-[#F7F2E2] hover:text-[#F3DC8B] transition-colors">{t}</button>
                        ))}
                      </div>
                    </div>
                  ) : searchResults.length === 0 ? (
                    <div className="p-6 text-center text-xs text-[#869D90]">No cached match — press <strong className="text-[#F3DC8B]">Enter</strong> to run a live lookup.</div>
                  ) : searchResults.map((item) => (
                    <button key={item.ticker} onClick={() => handleSelectTicker(item.ticker)} className="w-full px-4 py-3 text-left hover:bg-[#162E23] flex items-center justify-between gap-3 transition-colors">
                      <div className="min-w-0 flex items-center gap-2.5"><TickerEmblem ticker={item.ticker} size={26} /><span className="font-tabular font-bold text-sm text-[#F3DC8B] shrink-0">{item.ticker}</span><span className="text-xs text-[#CBD7D0] truncate">{item.name}</span></div>
                      <span className="text-[10px] font-tabular px-2 py-0.5 rounded-[5px] bg-[#0B3323] border border-[#34D399]/40 text-[#6EE7B7] shrink-0">{item.exchange || item.asset_type || 'CS'}</span>
                    </button>
                  ))}
                </div>
              </div>
            </div>
          )}

          {whitepaperOpen && (
            <div className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-3 sm:p-4" onClick={() => setWhitepaperOpen(false)}>
              <div className="anim-fade bg-[#0C1813] rounded-xl max-w-2xl w-full max-h-[85vh] overflow-y-auto p-5 sm:p-6 border border-[#D4AF37]/50 space-y-4 text-xs text-[#CBD7D0] leading-relaxed shadow-2xl" onClick={(e) => e.stopPropagation()}>
                <div className="flex justify-between items-center pb-3 border-b border-[#1D3B2C] gap-3">
                  <div className="min-w-0">
                    <h2 className="font-luxury text-xl sm:text-2xl font-bold gold-text-grad">Shariah &amp; Ethical Screening Methodology (v2.0)</h2>
                    <p className="text-[11px] text-[#869D90]">AAOIFI Standard No. 21/59 + Strict/Standard Three-Tier Audit</p>
                  </div>
                  <button onClick={() => setWhitepaperOpen(false)} className="px-3 py-1.5 rounded-lg bg-[#070D0A] hover:bg-[#162E23] border border-[#2A543E] font-bold text-[#D4AF37] shrink-0">✕</button>
                </div>
                <div className="p-4 rounded-lg bg-[#121D16] border border-[#D4AF37]/40 flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center gap-3 min-w-0">
                    <div className="p-2.5 rounded-lg bg-[#D4AF37]/12 border border-[#D4AF37]/40 shrink-0"><UiIcon name="file-text" className="w-5 h-5 text-[#F3DC8B]" /></div>
                    <div className="min-w-0">
                      <div className="font-semibold text-sm text-[#F7F2E2] truncate">Official Methodology Whitepaper v2.0 (PDF)</div>
                      <div className="text-[11px] text-[#869D90]">Readable formulas, Strict vs. Standard Mode, worked examples &amp; 6 Istifta briefs</div>
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-2.5 shrink-0">
                    <a
                      href="/api/whitepaper/pdf"
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#10291E] hover:bg-[#163829] border border-[#2A5E44] hover:border-[#D4AF37]/60 text-xs font-semibold text-[#F7F2E2] transition-colors"
                    >
                      <UiIcon name="external-link" className="w-4 h-4 text-[#D4AF37]" />
                      <span>View PDF</span>
                    </a>
                    <a
                      href="/api/whitepaper/pdf?download=1"
                      download="AuditMAL_Whitepaper_v2.0.pdf"
                      className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#D4AF37] hover:bg-[#E5C255] text-xs font-semibold text-[#040706] border border-[#F3DC8B]/60 transition-colors"
                    >
                      <UiIcon name="download" className="w-4 h-4" />
                      <span>Download PDF</span>
                    </a>
                  </div>
                </div>
                <div className="p-3.5 rounded-lg bg-[#11231B] border border-[#1D3B2C] border-l-[3px] border-l-[#10B981]">
                  <h4 className="font-semibold text-sm text-[#6EE7B7] mb-1">Tier 1 — Core Business &amp; Revenue Purity (35 pts)</h4>
                  <p>0% tolerance for conventional banking/insurance, alcohol, gambling, tobacco/cannabis, pork, adult entertainment, preferred shares, and kinetic weapons. Incidental non-permissible and interest income must remain strictly below <strong className="text-[#F7F2E2]">5.00%</strong> of total revenue (hidden interest checked via SEC EDGAR XBRL when cash &gt; $50M).</p>
                </div>
                <div className="p-3.5 rounded-lg bg-[#11231B] border border-[#1D3B2C] border-l-[3px] border-l-[#10B981]">
                  <h4 className="font-semibold text-sm text-[#6EE7B7] mb-1">Tier 2 — Balance Sheet Riba &amp; Liquidity (35 pts)</h4>
                  <p>Interest-bearing debt and cash + short-term marketable securities must each remain below <strong className="text-[#F7F2E2]">30.00%</strong> of the trailing <strong className="text-[#F7F2E2]">36-Month Average Market Capitalization</strong>. Per Istifta #4, ASC 842 operating lease liabilities are excluded as Ijarah.</p>
                </div>
                <div className="p-3.5 rounded-lg bg-[#11231B] border border-[#1D3B2C] border-l-[3px] border-l-[#D4AF37]">
                  <h4 className="font-semibold text-sm text-[#F3DC8B] mb-1">Tier 3 — Defense, PAC &amp; Geopolitical Ethics (30 pts)</h4>
                  <p>0% tolerance for SIPRI Top 100 arms makers, FPDS kinetic weapons (PSC 10–14), conflict-zone surveillance/occupation complicity, and anti-Islamic PAC/lobbying disbursements (4-year OpenFEC &amp; Senate LDA lookback). Dual-use military cloud/IT contracts are capped at <strong className="text-[#F7F2E2]">&lt;1.00%</strong> of revenue.</p>
                </div>
                <div className="p-3.5 rounded-lg bg-[#121D16] border border-[#D4AF37]/38">
                  <h4 className="font-semibold text-sm text-[#F3DC8B] mb-1">Tathir (Dividend Purification)</h4>
                  <p>Shareholders purify dividends received by multiplying them by the company's impure revenue ratio (<code className="font-tabular text-[#6EE7B7]">Dividends × Impure Revenue %</code>) and donating that amount to charity.</p>
                </div>
              </div>
            </div>
          )}

          {portfolioOpen && (
            <div className="fixed inset-0 z-50 bg-black/75 flex items-center justify-end" onClick={() => setPortfolioOpen(false)}>
              <div className="anim-fade w-full max-w-3xl h-full bg-[#0C1813] border-l border-[#D4AF37]/45 overflow-y-auto p-4 sm:p-6 space-y-6" onClick={(e) => e.stopPropagation()}>
                <div className="flex items-center justify-between pb-4 border-b border-[#1D3B2C] gap-3">
                  <div className="min-w-0">
                    <h2 className="font-luxury text-xl sm:text-2xl font-bold gold-text-grad">Private Portfolio Vault &amp; Combined Tathir</h2>
                    <p className="text-xs text-[#869D90]">{currentUser ? `Isolated vault for ${currentUser.email} • Live P&L, compliant weight & Shariah purification` : 'Encrypted session-protected vault • Sign in to save holdings & calculate Tathir'}</p>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    {currentUser && <button onClick={refreshPortfolio} className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-[#10291E] hover:bg-[#163829] text-[#6EE7B7] border border-[#34D399]/40 transition-colors">↻ Refresh</button>}
                    <button onClick={() => setPortfolioOpen(false)} className="px-2.5 py-1.5 rounded-lg bg-[#070D0A] border border-[#2A543E] text-[#D4AF37] font-bold">✕</button>
                  </div>
                </div>
                {!currentUser ? (
                  <div className="manuscript-frame p-6 sm:p-8 text-center space-y-5 my-8">
                    <div className="w-12 h-12 mx-auto rounded-lg bg-[#0B3323] border border-[#D4AF37]/45 flex items-center justify-center text-[#F3DC8B] text-xl">🔒</div>
                    <div className="space-y-2 max-w-md mx-auto">
                      <h3 className="font-luxury text-2xl font-bold text-[#F7F2E2]">Sign In to Access Your Private Portfolio Vault</h3>
                      <p className="text-sm text-[#CBD7D0] leading-relaxed">Save your holdings, live P&amp;L, and combined Tathir purification totals.</p>
                    </div>
                    <div className="flex flex-wrap items-center justify-center gap-3 pt-1">
                      <button onClick={() => openAuthModal('login')} className="px-6 py-2.5 rounded-lg bg-[#D4AF37] hover:bg-[#E5C255] text-[#040706] text-sm font-semibold border border-[#F3DC8B]/60 transition-colors">Sign In</button>
                      <div className="inline-flex items-center gap-2">
                        <button onClick={() => openAuthModal('signup')} className="px-6 py-2.5 rounded-lg bg-[#10291E] hover:bg-[#163829] border border-[#2A5E44] hover:border-[#D4AF37]/60 text-[#F3DC8B] text-sm font-semibold transition-colors">Create Account</button>
                        <SecurityInfoIcon align="center" />
                      </div>
                    </div>
                  </div>
                ) : (
                <>
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs font-tabular items-stretch">
                  <div className="obsidian-card tile-hover h-full flex flex-col justify-between p-3.5"><span className="text-[10px] font-sans uppercase tracking-wider text-[#869D90] block">Total Value</span><strong className="text-lg text-[#F7F2E2] mt-1 block">${(portfolioData.summary?.total_value || 0).toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}</strong></div>
                  <div className="obsidian-card tile-hover h-full flex flex-col justify-between p-3.5"><span className="text-[10px] font-sans uppercase tracking-wider text-[#869D90] block">Unrealized P&amp;L</span><strong className={`text-lg mt-1 block ${(portfolioData.summary?.total_pnl || 0) >= 0 ? 'text-[#6EE7B7]' : 'text-[#FCA5A5]'}`}>{(portfolioData.summary?.total_pnl || 0) >= 0 ? '+' : ''}${(portfolioData.summary?.total_pnl || 0).toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}</strong><span className="text-[10px] text-[#869D90]">({(portfolioData.summary?.total_pnl_pct || 0).toFixed(2)}%)</span></div>
                  <div className="obsidian-card tile-hover h-full flex flex-col justify-between p-3.5"><span className="text-[10px] font-sans uppercase tracking-wider text-[#869D90] block">Compliant Weight</span><strong className="text-lg text-[#6EE7B7] mt-1 block">{(portfolioData.summary?.compliant_weight_pct || 0).toFixed(1)}%</strong></div>
                  <div className="obsidian-card-gold tile-hover h-full flex flex-col justify-between p-3.5"><span className="text-[10px] font-sans uppercase tracking-wider text-[#D4AF37] block">Combined Tathir</span><strong className="text-lg text-[#F3DC8B] mt-1 block">${(portfolioData.summary?.total_tathir_due || 0).toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}</strong></div>
                </div>
                <form onSubmit={handleSaveHolding} className="grid grid-cols-2 sm:grid-cols-6 gap-2.5 items-end bg-[#11231B] p-4 rounded-xl border border-[#1D3B2C] text-xs">
                  <div><label className="block text-[10px] uppercase tracking-wider text-[#869D90] mb-1">Ticker</label><input value={pfTicker} onChange={(e) => setPfTicker(e.target.value.toUpperCase())} placeholder={selectedTicker} className="w-full px-2.5 py-2 rounded-lg border border-[#2A543E] bg-[#070D0A] text-[#F7F2E2] font-tabular font-semibold focus:outline-none focus:border-[#D4AF37]" /></div>
                  <div><label className="block text-[10px] uppercase tracking-wider text-[#869D90] mb-1">Shares</label><input type="number" step="any" min="0.0001" value={pfShares} onChange={(e) => setPfShares(e.target.value)} placeholder="10" className="w-full px-2.5 py-2 rounded-lg border border-[#2A543E] bg-[#070D0A] text-[#F7F2E2] font-tabular focus:outline-none focus:border-[#D4AF37]" /></div>
                  <div><label className="block text-[10px] uppercase tracking-wider text-[#869D90] mb-1">Avg Cost ($)</label><input type="number" step="any" min="0" value={pfAvgCost} onChange={(e) => setPfAvgCost(e.target.value)} placeholder={activeStock.price ? activeStock.price.toFixed(2) : '150'} className="w-full px-2.5 py-2 rounded-lg border border-[#2A543E] bg-[#070D0A] text-[#F7F2E2] font-tabular focus:outline-none focus:border-[#D4AF37]" /></div>
                  <div><label className="block text-[10px] uppercase tracking-wider text-[#869D90] mb-1">Dividends ($)</label><input type="number" step="any" min="0" value={pfDividends} onChange={(e) => setPfDividends(e.target.value)} placeholder="0" className="w-full px-2.5 py-2 rounded-lg border border-[#2A543E] bg-[#070D0A] text-[#F7F2E2] font-tabular focus:outline-none focus:border-[#D4AF37]" /></div>
                  <div className="col-span-2 flex gap-2">
                    <button type="button" onClick={() => { setPfTicker(selectedTicker); if (activeStock.price) setPfAvgCost(activeStock.price.toFixed(2)); }} className="px-2.5 py-2 rounded-lg border border-[#D4AF37]/40 bg-[#070D0A] hover:bg-[#162E23] font-tabular text-[11px] text-[#F3DC8B] whitespace-nowrap transition-colors">Use {selectedTicker}</button>
                    <button type="submit" disabled={pfBusy} className="flex-1 px-3 py-2 rounded-lg bg-[#10291E] hover:bg-[#163829] border border-[#34D399]/50 text-[#F7F2E2] font-semibold disabled:opacity-60 transition-colors">{pfBusy ? 'Saving...' : 'Save'}</button>
                  </div>
                </form>
                {pfError && <div className="text-xs text-[#FCA5A5] bg-[#DC2626]/15 border border-[#F87171]/48 rounded-lg px-3 py-2">{pfError}</div>}
                {portfolioData.holdings?.length > 0 ? (
                  <div className="overflow-x-auto rounded-xl border border-[#1D3B2C] bg-[#0C1813]">
                    <table className="w-full text-xs text-left border-collapse font-tabular">
                      <thead className="bg-[#11231B]">
                        <tr className="border-b border-[#1D3B2C] text-[#869D90] uppercase text-[10px] tracking-wider">
                          <th className="py-3 pl-4 pr-2">Asset</th><th className="py-3 px-2 text-right">Shares</th><th className="py-3 px-2 text-right">Live</th><th className="py-3 px-2 text-right">Value</th><th className="py-3 px-2 text-right">P&amp;L</th><th className="py-3 px-2">Status</th><th className="py-3 px-2 text-right">Tathir</th><th className="py-3 pr-3 text-right"></th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#1D3B2C]">
                        {portfolioData.holdings.map((h) => (
                          <tr key={h.ticker} className="hover:bg-[#162E23] transition-colors">
                            <td className="py-3 pl-4 pr-2"><button onClick={() => handleSelectTicker(h.ticker)} className="font-bold text-[#F3DC8B] hover:underline underline-offset-4">{h.ticker}</button><div className="text-[11px] font-sans text-[#869D90] truncate max-w-[130px]">{h.company_name}</div></td>
                            <td className="py-3 px-2 text-right text-[#CBD7D0]">{h.shares}</td>
                            <td className="py-3 px-2 text-right text-[#CBD7D0]">${Number(h.current_price || 0).toFixed(2)}</td>
                            <td className="py-3 px-2 text-right font-semibold text-[#F7F2E2]">${Number(h.market_value || 0).toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}</td>
                            <td className={`py-3 px-2 text-right font-semibold ${Number(h.unrealized_pnl || 0) >= 0 ? 'text-[#6EE7B7]' : 'text-[#FCA5A5]'}`}>{Number(h.unrealized_pnl || 0) >= 0 ? '+' : ''}${Number(h.unrealized_pnl || 0).toFixed(2)}<span className="block text-[10px] opacity-75">{Number(h.unrealized_pnl_pct || 0).toFixed(1)}%</span></td>
                            <td className="py-3 px-2"><span className={`px-2 py-0.5 rounded-[5px] text-[10px] font-semibold uppercase tracking-wider ${statusBadgeClasses(h.compliance_status)}`}>{(h.compliance_status || 'PENDING').replace(/_/g, ' ')}</span></td>
                            <td className="py-3 px-2 text-right text-[#F3DC8B] font-semibold">${Number(h.tathir_due || 0).toFixed(2)}<span className="block text-[10px] text-[#869D90]">{Number.isFinite(h.impure_revenue_pct) ? `${h.impure_revenue_pct.toFixed(2)}%` : 'N/A'}</span></td>
                            <td className="py-3 pr-3 text-right"><button onClick={() => handleDeleteHolding(h.ticker)} className="text-[#869D90] hover:text-[#FCA5A5] font-bold px-1.5" title="Remove holding">✕</button></td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <div className="text-xs text-[#869D90] text-center py-8 bg-[#11231B] rounded-xl border border-dashed border-[#2A543E]">No holdings saved yet. Add a position above to track live P&amp;L, compliance weight, and combined Tathir purification.</div>
                )}
                </>
                )}
              </div>
            </div>
          )}

          {billingBanner && (
            <div className="max-w-7xl mx-auto px-4 sm:px-6 pt-3">
              <div className={`flex items-center justify-between gap-3 px-4 py-2.5 rounded-lg border text-xs ${billingBanner.type === 'ok' ? 'bg-[#0B3323] border-[#34D399]/45 text-[#CBD7D0]' : 'bg-[#11231B] border-[#D4AF37]/45 text-[#F3DC8B]'}`}>
                <span>{billingBanner.text}</span>
                <button type="button" onClick={() => setBillingBanner(null)} className="text-[#869D90] hover:text-[#F7F2E2] underline text-[11px]">Dismiss</button>
              </div>
            </div>
          )}

          {billingModalOpen && (
            <div className="fixed inset-0 z-50 bg-black/80 flex items-center justify-center p-3 sm:p-4" onClick={() => !billingBusy && setBillingModalOpen(false)}>
              <div className="anim-fade w-full max-w-lg bg-[#0C1813] border border-[#D4AF37]/45 rounded-xl overflow-hidden shadow-2xl" onClick={(e) => e.stopPropagation()}>
                <div className="px-5 sm:px-6 pt-5 sm:pt-6 pb-4 border-b border-[#1D3B2C] flex items-start justify-between gap-4">
                  <div>
                    <div className="text-[10px] font-tabular uppercase tracking-[0.18em] text-[#D4AF37]">AuditMAL Pro Billing</div>
                    <h2 className="font-luxury text-2xl font-bold text-[#F7F2E2] mt-1">
                      {currentUser && currentUser.is_pro ? 'Your Pro Subscription' : 'Upgrade to AuditMAL Pro'}
                    </h2>
                    <p className="text-xs text-[#869D90] mt-1">
                      Unlimited Ask AuditMAL AI briefs, full SEC 10-K/20-F audit trails, and priority portfolio monitoring.
                    </p>
                  </div>
                  <button
                    type="button"
                    disabled={billingBusy}
                    onClick={() => setBillingModalOpen(false)}
                    className="px-3 py-1.5 rounded-lg bg-[#070D0A] border border-[#2A543E] text-[#D4AF37] font-bold text-xs disabled:opacity-50"
                  >
                    ✕
                  </button>
                </div>

                <div className="p-5 sm:p-6 space-y-5 text-xs">
                  {billingStatus && billingStatus.subscription_status === 'past_due' && (
                    <div className="px-3.5 py-2.5 rounded-lg bg-[#D4AF37]/14 border border-[#F3DC8B]/45 text-[#F3DC8B] flex items-center justify-between gap-3">
                      <span>Your last payment failed. Update your payment method to avoid interruption.</span>
                      <button type="button" onClick={openBillingPortal} disabled={billingBusy} className="underline text-[#F3DC8B] font-semibold shrink-0">
                        Update Card
                      </button>
                    </div>
                  )}

                  {currentUser && currentUser.is_pro ? (
                    <div className="space-y-4">
                      <div className="p-4 rounded-lg bg-[#070D0A] border border-[#1D3B2C] space-y-2">
                        <div className="flex items-center justify-between">
                          <span className="text-[#869D90] uppercase tracking-wider text-[10px] font-tabular">Current Plan</span>
                          <span className="font-tabular font-semibold text-[#F3DC8B]">
                            {billingStatus && billingStatus.is_lifetime ? 'PRO LIFETIME' : `PRO (${billingStatus && billingStatus.subscription_interval === 'year' ? 'Annual' : 'Monthly'})`}
                          </span>
                        </div>
                        {billingStatus && billingStatus.subscription_status && (
                          <div className="flex items-center justify-between">
                            <span className="text-[#869D90]">Status</span>
                            <span className="font-tabular uppercase text-[#6EE7B7]">{billingStatus.subscription_status}{billingStatus.cancel_at_period_end ? ' (cancels at period end)' : ''}</span>
                          </div>
                        )}
                        {billingStatus && billingStatus.current_period_end && (
                          <div className="flex items-center justify-between">
                            <span className="text-[#869D90]">{billingStatus.cancel_at_period_end ? 'Access Until' : 'Next Renewal'}</span>
                            <span className="font-tabular text-[#CBD7D0]">{new Date(billingStatus.current_period_end * 1000).toLocaleDateString()}</span>
                          </div>
                        )}
                      </div>
                      {billingStatus && billingStatus.has_stripe_customer && !billingStatus.is_lifetime && (
                        <button
                          type="button"
                          disabled={billingBusy}
                          onClick={openBillingPortal}
                          className="w-full py-2.5 px-4 rounded-lg bg-[#10291E] hover:bg-[#163829] border border-[#D4AF37]/50 text-[#F7F2E2] font-semibold text-sm transition-colors disabled:opacity-50"
                        >
                          {billingBusy ? 'Opening Stripe Portal...' : 'Manage Subscription & Invoices'}
                        </button>
                      )}
                    </div>
                  ) : (
                    <>
                      <div className="flex items-center gap-6 border-b border-[#1D3B2C]">
                        <button
                          type="button"
                          onClick={() => setBillingInterval('year')}
                          className={`pb-2.5 text-xs font-semibold border-b-2 transition-colors ${billingInterval === 'year' ? 'border-[#D4AF37] text-[#F3DC8B]' : 'border-transparent text-[#869D90] hover:text-[#F7F2E2]'}`}
                        >
                          Annual — CA$79.99/yr (Save 26%)
                        </button>
                        <button
                          type="button"
                          onClick={() => setBillingInterval('month')}
                          className={`pb-2.5 text-xs font-semibold border-b-2 transition-colors ${billingInterval === 'month' ? 'border-[#D4AF37] text-[#F3DC8B]' : 'border-transparent text-[#869D90] hover:text-[#F7F2E2]'}`}
                        >
                          Monthly — CA$8.99/mo
                        </button>
                      </div>

                      <div className="p-4 rounded-lg bg-[#070D0A] border border-[#1D3B2C] space-y-3">
                        <div className="flex items-baseline justify-between gap-2">
                          <div>
                            <div className="text-sm font-semibold text-[#F7F2E2]">
                              {billingInterval === 'year' ? 'AuditMAL Pro Annual' : 'AuditMAL Pro Monthly'}
                            </div>
                            <div className="text-[11px] text-[#869D90] mt-0.5">
                              {billingInterval === 'year' ? 'Billed yearly in CAD · Equivalent to CA$6.67/mo' : 'Billed monthly in CAD · Cancel anytime'}
                            </div>
                          </div>
                          <div className="text-right font-tabular shrink-0">
                            <span className="text-2xl font-bold text-[#F3DC8B]">{billingInterval === 'year' ? 'CA$79.99' : 'CA$8.99'}</span>
                            <span className="text-[#869D90] text-[11px]">{billingInterval === 'year' ? '/yr' : '/mo'}</span>
                          </div>
                        </div>
                        <ul className="space-y-1.5 text-[#CBD7D0] border-t border-[#1D3B2C] pt-3">
                          <li>• Unlimited Ask AuditMAL AI Shariah &amp; Ethics research briefs</li>
                          <li>• Full Tier 1–3 screening audits with SEC 10-K/20-F citations</li>
                          <li>• Self-serve plan switching, invoices &amp; cancellation via Stripe Portal</li>
                        </ul>
                      </div>

                      <button
                        type="button"
                        disabled={billingBusy}
                        onClick={() => startProCheckout(billingInterval)}
                        className="w-full py-2.5 px-4 rounded-lg bg-[#D4AF37] hover:bg-[#E5C255] border border-[#F3DC8B]/60 text-[#040706] font-semibold text-sm transition-colors disabled:opacity-50"
                      >
                        {billingBusy
                          ? 'Redirecting to Stripe Checkout...'
                          : (currentUser ? `Continue to Checkout (${billingInterval === 'year' ? 'CA$79.99/yr' : 'CA$8.99/mo'})` : 'Create Account to Subscribe')}
                      </button>
                    </>
                  )}

                  {billingError && (
                    <div className="px-3 py-2 rounded-lg bg-[#DC2626]/15 border border-[#F87171]/48 text-[#FCA5A5] text-xs">
                      {billingError}
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}

          {authModalOpen && (
            <div className="fixed inset-0 z-50 bg-black/80 flex items-center justify-center p-3 sm:p-4" onClick={() => !authBusy && setAuthModalOpen(false)}>
              <div className="anim-fade w-full max-w-md bg-[#0C1813] border border-[#D4AF37]/45 rounded-xl overflow-hidden shadow-2xl" onClick={(e) => e.stopPropagation()}>
                <div className="px-5 sm:px-6 pt-5 sm:pt-6 pb-4 border-b border-[#1D3B2C] flex items-start justify-between gap-4">
                  <div key={`auth-head-${authMode}`} className={authMode === 'signup' ? 'swap-in-right' : 'swap-in-left'}>
                    <div className="text-[10px] font-tabular uppercase tracking-[0.18em] text-[#D4AF37]">AuditMAL Security Vault</div>
                    <h2 className="font-luxury text-2xl font-bold text-[#F7F2E2] mt-1">
                      {authMode === 'signup' ? 'Create Your Account' : 'Sign In to AuditMAL'}
                    </h2>
                    <p className="text-xs text-[#869D90] mt-1">
                      {authMode === 'signup'
                        ? 'Track holdings, compliant weight, and combined Tathir.'
                        : 'Access your private Portfolio Vault and combined Tathir.'}
                    </p>
                  </div>
                  <button
                    type="button"
                    disabled={authBusy}
                    onClick={() => setAuthModalOpen(false)}
                    className="px-3 py-1.5 rounded-lg bg-[#070D0A] border border-[#2A543E] text-[#D4AF37] font-bold text-xs disabled:opacity-50"
                  >
                    ✕
                  </button>
                </div>

                <div className="px-5 sm:px-6 pt-4">
                  <div className="flex items-center gap-6 border-b border-[#1D3B2C] text-sm font-semibold">
                    <button
                      type="button"
                      onClick={() => { setAuthMode('login'); setAuthError(null); }}
                      data-active={authMode === 'login'}
                      className={`tab-underline-item pb-2.5 -mb-px border-b-2 ${authMode === 'login' ? 'border-transparent text-[#F3DC8B]' : 'border-transparent text-[#869D90] hover:text-[#F7F2E2]'}`}
                    >
                      Sign In
                    </button>
                    <button
                      type="button"
                      onClick={() => { setAuthMode('signup'); setAuthError(null); }}
                      data-active={authMode === 'signup'}
                      className={`tab-underline-item pb-2.5 -mb-px border-b-2 ${authMode === 'signup' ? 'border-transparent text-[#F3DC8B]' : 'border-transparent text-[#869D90] hover:text-[#F7F2E2]'}`}
                    >
                      Create Account
                    </button>
                  </div>
                </div>

                <form onSubmit={handleAuthSubmit} className="p-5 sm:p-6 space-y-4 text-xs">
                  {authMode === 'signup' && (
                    <div>
                      <div className="flex items-center justify-between mb-1.5">
                        <label className="text-[10px] font-tabular uppercase tracking-wider text-[#869D90]">Username</label>
                        <span className={`font-tabular text-[10px] ${authUsername.length >= 3 && authUsername.length < 15 && !/\s/.test(authUsername) ? 'text-[#6EE7B7]' : 'text-[#869D90]'}`}>
                          {authUsername.length}/14 • no spaces
                        </span>
                      </div>
                      <input
                        type="text"
                        autoComplete="username"
                        required
                        minLength={3}
                        maxLength={14}
                        value={authUsername}
                        onChange={(e) => setAuthUsername(e.target.value.replace(/\s+/g, ''))}
                        placeholder="e.g. halal_investor"
                        className="w-full px-3.5 py-2.5 rounded-lg border border-[#2A543E] bg-[#070D0A] text-[#F7F2E2] placeholder-[#5A7064] focus:outline-none focus:border-[#D4AF37]"
                      />
                    </div>
                  )}
                  <div>
                    <label className="block text-[10px] font-tabular uppercase tracking-wider text-[#869D90] mb-1.5">Email Address</label>
                    <input
                      type="email"
                      autoComplete="email"
                      required
                      value={authEmail}
                      onChange={(e) => setAuthEmail(e.target.value)}
                      placeholder="you@example.com"
                      className="w-full px-3.5 py-2.5 rounded-lg border border-[#2A543E] bg-[#070D0A] text-[#F7F2E2] placeholder-[#5A7064] focus:outline-none focus:border-[#D4AF37]"
                    />
                  </div>
                  <div>
                    <div className="flex items-center justify-between mb-1.5">
                      <label className="text-[10px] font-tabular uppercase tracking-wider text-[#869D90]">Password</label>
                      {authMode === 'signup' && (
                        <span className={`font-tabular text-[10px] ${authPassword.length >= 12 && authPassword.length <= 128 ? 'text-[#6EE7B7]' : 'text-[#869D90]'}`}>
                          {authPassword.length}/12+ chars
                        </span>
                      )}
                    </div>
                    <div className="relative flex items-center">
                      <input
                        type={authShowPw ? 'text' : 'password'}
                        autoComplete={authMode === 'signup' ? 'new-password' : 'current-password'}
                        required
                        minLength={authMode === 'signup' ? 12 : 1}
                        maxLength={128}
                        value={authPassword}
                        onChange={(e) => setAuthPassword(e.target.value)}
                        placeholder={authMode === 'signup' ? 'Minimum 12 characters' : 'Enter your password'}
                        className="w-full pl-3.5 pr-16 py-2.5 rounded-lg border border-[#2A543E] bg-[#070D0A] text-[#F7F2E2] placeholder-[#5A7064] focus:outline-none focus:border-[#D4AF37]"
                      />
                      <button
                        type="button"
                        onClick={() => setAuthShowPw((v) => !v)}
                        className="absolute right-2.5 px-2 py-1 rounded-[5px] text-[10px] font-tabular text-[#F3DC8B] hover:bg-[#11231B]"
                      >
                        {authShowPw ? 'Hide' : 'Show'}
                      </button>
                    </div>
                  </div>

                  {authError && (
                    <div className="text-xs text-[#FCA5A5] bg-[#DC2626]/15 border border-[#F87171]/48 rounded-lg px-3.5 py-2.5">
                      {authError}
                    </div>
                  )}

                  <div className="flex items-center gap-2.5 pt-1">
                    <button
                      type="submit"
                      disabled={authBusy}
                      className="flex-1 py-3 px-5 rounded-lg bg-[#D4AF37] hover:bg-[#E5C255] text-[#040706] text-sm font-semibold tracking-wide border border-[#F3DC8B]/60 transition-colors disabled:opacity-60"
                    >
                      {authBusy
                        ? (authMode === 'signup' ? 'Creating Account...' : 'Signing In...')
                        : (authMode === 'signup' ? 'Create Account & Enter Vault' : 'Sign In')}
                    </button>
                    <SecurityInfoIcon align="right" />
                  </div>
                </form>
              </div>
            </div>
          )}

          {reportModalOpen && (
            <div className="fixed inset-0 z-50 bg-black/80 flex items-center justify-center p-3 sm:p-4" onClick={() => !reportBusy && setReportModalOpen(false)}>
              <div className="anim-fade w-full max-w-md bg-[#0C1813] border border-[#D4AF37]/45 rounded-xl overflow-hidden shadow-2xl" onClick={(e) => e.stopPropagation()}>
                <div className="px-5 sm:px-6 pt-5 pb-4 border-b border-[#1D3B2C] flex items-start justify-between gap-4">
                  <div>
                    <div className="text-[10px] font-tabular uppercase tracking-[0.18em] text-[#D4AF37]">Beta Feedback • {selectedTicker} ({policyMode})</div>
                    <h2 className="font-luxury text-2xl font-bold text-[#F7F2E2] mt-1">Report Data or Flag Verdict</h2>
                  </div>
                  <button type="button" disabled={reportBusy} onClick={() => setReportModalOpen(false)} className="px-2.5 py-1.5 rounded-lg bg-[#070D0A] border border-[#2A543E] text-[#D4AF37] font-bold text-xs">✕</button>
                </div>
                <form onSubmit={handleSubmitReport} className="p-5 sm:p-6 space-y-4 text-xs">
                  <div>
                    <label className="block text-[10px] font-tabular uppercase tracking-wider text-[#869D90] mb-1.5">Issue Category</label>
                    <select value={reportCategory} onChange={(e) => setReportCategory(e.target.value)} className="w-full px-3.5 py-2.5 rounded-lg border border-[#2A543E] bg-[#070D0A] text-[#F7F2E2] focus:outline-none focus:border-[#D4AF37]">
                      <option value="Tier 3 Ethics / PAC / DoD">Tier 3 Ethics / PAC / DoD Receipt</option>
                      <option value="Financial Ratio">Tier 1 / Tier 2 Financial Ratio</option>
                      <option value="Chart / Price">Chart or Market Price</option>
                      <option value="AI Analyst Brief">AI Analyst Brief / Product Screen</option>
                      <option value="Other">Other Issue</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-[10px] font-tabular uppercase tracking-wider text-[#869D90] mb-1.5">What looks wrong or missing?</label>
                    <textarea rows="4" maxLength={1000} required value={reportNote} onChange={(e) => setReportNote(e.target.value)} placeholder="Include the filing, ratio, or source link if you have one..." className="w-full px-3.5 py-2.5 rounded-lg border border-[#2A543E] bg-[#070D0A] text-[#F7F2E2] placeholder-[#5A7064] focus:outline-none focus:border-[#D4AF37]" />
                  </div>
                  {reportFeedback && (
                    <div className={`text-xs rounded-lg px-3.5 py-2.5 border ${reportFeedback.type === 'ok' ? 'bg-[#10B981]/16 border-[#34D399]/46 text-[#6EE7B7]' : 'bg-[#DC2626]/15 border-[#F87171]/48 text-[#FCA5A5]'}`}>
                      {reportFeedback.msg}
                    </div>
                  )}
                  <button type="submit" disabled={reportBusy} className="w-full py-2.5 rounded-lg bg-[#10291E] hover:bg-[#163829] border border-[#34D399]/50 text-[#F7F2E2] font-semibold transition-colors disabled:opacity-60">
                    {reportBusy ? 'Submitting...' : 'Submit Report'}
                  </button>
                </form>
              </div>
            </div>
          )}

          {onboardingOpen && (
            <div className="fixed inset-0 z-50 bg-black/80 flex items-center justify-center p-3 sm:p-4" onClick={() => setOnboardingOpen(false)}>
              <div className="anim-fade w-full max-w-2xl bg-[#0C1813] border border-[#D4AF37]/50 rounded-xl overflow-hidden shadow-2xl" onClick={(e) => e.stopPropagation()}>
                <div className="px-5 sm:px-6 pt-5 sm:pt-6 pb-4 border-b border-[#1D3B2C] flex items-start justify-between gap-4">
                  <div>
                    <div className="flex items-center gap-2 text-[10px] font-tabular uppercase tracking-[0.18em] text-[#D4AF37]">
                      <span>AuditMAL Quick Setup</span>
                      <span className="text-[#5A7064]">•</span>
                      <span>Step {onboardingStep} of 3</span>
                    </div>
                    <h2 className="font-luxury text-2xl sm:text-3xl font-bold text-[#F7F2E2] mt-1">
                      {onboardingStep === 1 ? 'Choose Your Screening Standard' : onboardingStep === 2 ? 'Pick Starter Stocks to Watch' : 'Save Your Private Portfolio Vault'}
                    </h2>
                  </div>
                  <button type="button" onClick={() => setOnboardingOpen(false)} className="px-2.5 py-1.5 rounded-lg bg-[#070D0A] border border-[#2A543E] text-[#D4AF37] font-bold text-xs">✕</button>
                </div>

                <div className="px-5 sm:px-6 pt-3">
                  <div className="grid grid-cols-3 gap-2">
                    {[1, 2, 3].map((step) => (
                      <div key={step} className={`h-1.5 rounded-[3px] transition-colors ${onboardingStep >= step ? 'bg-[#D4AF37]' : 'bg-[#1D3B2C]'}`} />
                    ))}
                  </div>
                </div>

                <div className="p-5 sm:p-6 space-y-5 text-xs">
                  {onboardingStep === 1 && (
                    <div className="space-y-4">
                      <p className="text-sm text-[#CBD7D0] leading-relaxed">
                        You can switch between modes at any time from the top bar. Pick your default standard:
                      </p>
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                        <button
                          type="button"
                          onClick={() => setPolicyMode('STRICT')}
                          className={`text-left p-4 rounded-lg border transition-colors space-y-2 ${policyMode === 'STRICT' ? 'bg-[#11231B] border-[#D4AF37]' : 'bg-[#070D0A] border-[#1D3B2C] hover:border-[#2A543E]'}`}
                        >
                          <div className="flex items-center justify-between">
                            <span className="font-luxury text-lg font-bold text-[#F3DC8B]">Strict Mode</span>
                            <span className="font-tabular text-[10px] px-2 py-0.5 rounded-[5px] bg-[#D4AF37]/15 text-[#F3DC8B] border border-[#D4AF37]/45 uppercase tracking-wider">Recommended</span>
                          </div>
                          <p className="text-xs text-[#CBD7D0] leading-relaxed">
                            Full AAOIFI financial ratios plus zero-tolerance Tier 3 gates for dual-use military cloud/AI, anti-Islamic PAC/lobbying, and sovereign R&amp;D/capex exposure.
                          </p>
                        </button>
                        <button
                          type="button"
                          onClick={() => setPolicyMode('STANDARD')}
                          className={`text-left p-4 rounded-lg border transition-colors space-y-2 ${policyMode === 'STANDARD' ? 'bg-[#11231B] border-[#D4AF37]' : 'bg-[#070D0A] border-[#1D3B2C] hover:border-[#2A543E]'}`}
                        >
                          <div className="flex items-center justify-between">
                            <span className="font-luxury text-lg font-bold text-[#F7F2E2]">Standard Mode</span>
                            <span className="font-tabular text-[10px] px-2 py-0.5 rounded-[5px] bg-[#0B3323] text-[#6EE7B7] border border-[#34D399]/40 uppercase tracking-wider">Core AAOIFI</span>
                          </div>
                          <p className="text-xs text-[#CBD7D0] leading-relaxed">
                            Core AAOIFI 21/59 revenue &amp; Riba caps plus kinetic weapons and PAC hard gates, without the Strict sovereign R&amp;D workforce/capex screen.
                          </p>
                        </button>
                      </div>
                    </div>
                  )}

                  {onboardingStep === 2 && (
                    <div className="space-y-4">
                      <p className="text-sm text-[#CBD7D0] leading-relaxed">
                        Select a few stocks to pre-load into your Watchlist so you can compare Strict vs. Standard verdicts right away.
                      </p>
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                        {ONBOARDING_STARTERS.map((item) => {
                          const picked = onboardingPicks.includes(item.ticker);
                          return (
                            <button
                              key={item.ticker}
                              type="button"
                              onClick={() => toggleOnboardingPick(item.ticker)}
                              className={`flex items-center justify-between gap-3 px-3.5 py-3 rounded-lg border text-left transition-colors ${picked ? 'bg-[#11231B] border-[#D4AF37] text-[#F7F2E2]' : 'bg-[#070D0A] border-[#1D3B2C] text-[#CBD7D0] hover:border-[#2A543E]'}`}
                            >
                              <div className="min-w-0">
                                <div className="flex items-center gap-2">
                                  <span className="font-tabular font-bold text-sm text-[#F3DC8B]">{item.ticker}</span>
                                  <span className="text-[11px] text-[#869D90] truncate">{item.name}</span>
                                </div>
                                <div className="text-[10px] text-[#6EE7B7] mt-0.5">{item.tag}</div>
                              </div>
                              <span className={`w-5 h-5 rounded-[5px] flex items-center justify-center text-xs font-bold shrink-0 ${picked ? 'bg-[#D4AF37] text-[#040706]' : 'border border-[#2A543E] text-transparent'}`}>✓</span>
                            </button>
                          );
                        })}
                      </div>
                    </div>
                  )}

                  {onboardingStep === 3 && (
                    <div className="space-y-4">
                      <div className="obsidian-card-gold p-5 space-y-3">
                        <div className="flex items-center gap-3">
                          <div className="w-10 h-10 rounded-lg bg-[#0B3323] border border-[#D4AF37]/45 flex items-center justify-center text-lg">🔒</div>
                          <h3 className="font-luxury text-lg font-bold text-[#F7F2E2]">Private Portfolio Vault &amp; Tathir Purification</h3>
                        </div>
                        <p className="text-sm text-[#CBD7D0] leading-relaxed">
                          Single-stock screening and your Watchlist are free with no account required. Create a free account anytime to track holdings, live P&amp;L, and exact annual dividend purification.
                        </p>
                      </div>
                      <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-3">
                        {!currentUser && (
                          <div className="flex-1 flex items-center gap-2">
                            <button
                              type="button"
                              onClick={() => completeOnboarding(true)}
                              className="flex-1 py-3 px-5 rounded-lg bg-[#D4AF37] hover:bg-[#E5C255] text-[#040706] text-sm font-semibold border border-[#F3DC8B]/60 transition-colors"
                            >
                              Create Free Vault Account
                            </button>
                            <SecurityInfoIcon align="center" />
                          </div>
                        )}
                        <button
                          type="button"
                          onClick={() => completeOnboarding(false)}
                          className={`flex-1 py-3 px-5 rounded-lg text-sm font-semibold transition-colors ${currentUser ? 'bg-[#D4AF37] hover:bg-[#E5C255] text-[#040706] border border-[#F3DC8B]/60' : 'bg-[#10291E] hover:bg-[#163829] border border-[#2A5E44] hover:border-[#D4AF37]/60 text-[#F3DC8B]'}`}
                        >
                          {currentUser ? 'Enter Screener Dashboard' : 'Continue Without Account'}
                        </button>
                      </div>
                    </div>
                  )}
                </div>

                <div className="px-5 sm:px-6 py-4 bg-[#070D0A] border-t border-[#1D3B2C] flex items-center justify-between text-xs">
                  <button
                    type="button"
                    onClick={() => onboardingStep > 1 ? setOnboardingStep((s) => s - 1) : enterDashboard()}
                    className="px-3.5 py-2 rounded-lg text-[#869D90] hover:text-[#F7F2E2] transition-colors"
                  >
                    {onboardingStep > 1 ? '← Back' : 'Skip to Dashboard'}
                  </button>
                  {onboardingStep < 3 && (
                    <button
                      type="button"
                      onClick={() => setOnboardingStep((s) => s + 1)}
                      className="px-5 py-2 rounded-lg bg-[#D4AF37] hover:bg-[#E5C255] text-[#040706] font-semibold border border-[#F3DC8B]/60 transition-colors"
                    >
                      Continue →
                    </button>
                  )}
                </div>
              </div>
            </div>
          )}

          <main className="relative z-10 w-full max-w-[1600px] 2xl:max-w-[1880px] mx-auto px-3 sm:px-5 lg:px-8 2xl:px-10 py-5 sm:py-6 space-y-6 flex-1 min-w-0">
            {apiError && <div className="bg-[#D4AF37]/14 border border-[#F3DC8B]/45 rounded-lg px-4 py-2.5 text-xs text-[#F3DC8B]"><strong className="mr-1.5">Notice:</strong>{apiError}</div>}
            {activeView === 'landing' ? (
              <LandingShowcase
                currentUser={currentUser}
                startOnboarding={startOnboarding}
                enterDashboard={enterDashboard}
                openWhitepaper={() => setWhitepaperOpen(true)}
                openAuthModal={openAuthModal}
                onOpenVault={() => { enterDashboard(); setPortfolioOpen(true); }}
                onSelectTicker={(sym) => {
                  try { localStorage.setItem('auditmal_onboarded_v1', 'true'); } catch (_) {}
                  handleSelectTicker(sym);
                }}
              />
            ) : (activeView === 'privacy' || activeView === 'terms') ? (
              <div className="max-w-4xl mx-auto py-4 sm:py-6 space-y-6 anim-fade">
                <div className="flex flex-wrap items-center justify-between gap-4 border-b border-[#1D3B2C] pb-4">
                  <a
                    href="/"
                    onClick={(e) => { e.preventDefault(); goHome(); }}
                    className="inline-flex items-center gap-1.5 text-sm text-[#F3DC8B] hover:text-[#F7F2E2] hover:underline underline-offset-4 transition-colors"
                  >
                    <UiIcon name="arrow-left" className="w-4 h-4" />
                    <span>Back to AuditMAL</span>
                  </a>
                  <nav className="flex items-center gap-6 text-sm" aria-label="Legal documents">
                    <a
                      href="/privacy"
                      onClick={(e) => openLegalPage('privacy', e)}
                      className={`pb-1.5 border-b-2 transition-colors ${activeView === 'privacy' ? 'border-[#D4AF37] text-[#F7F2E2] font-semibold' : 'border-transparent text-[#869D90] hover:text-[#F3DC8B]'}`}
                    >
                      Privacy Policy
                    </a>
                    <a
                      href="/terms"
                      onClick={(e) => openLegalPage('terms', e)}
                      className={`pb-1.5 border-b-2 transition-colors ${activeView === 'terms' ? 'border-[#D4AF37] text-[#F7F2E2] font-semibold' : 'border-transparent text-[#869D90] hover:text-[#F3DC8B]'}`}
                    >
                      Terms of Service
                    </a>
                  </nav>
                </div>

                {activeView === 'privacy' ? (
                  <article className="manuscript-frame p-5 sm:p-10 space-y-6 text-sm text-[#CBD7D0] leading-relaxed">
                    <header className="space-y-2 border-b border-[#1D3B2C] pb-5">
                      <div className="text-xs font-tabular uppercase tracking-[0.2em] text-[#D4AF37]">AuditMAL Legal</div>
                      <h1 className="font-luxury text-3xl sm:text-4xl font-bold text-[#F7F2E2]">Privacy Policy</h1>
                      <p className="text-xs font-tabular text-[#869D90]">Effective Date: December 2026 • Beta Release</p>
                    </header>

                    <section className="space-y-2">
                      <h2 className="font-luxury text-xl font-bold text-[#F3DC8B]">1. What We Collect</h2>
                      <p>AuditMAL collects only the minimum data required to operate your account and portfolio screening tools:</p>
                      <ul className="list-disc pl-5 space-y-1.5 text-[#CBD7D0]">
                        <li><strong className="text-[#F7F2E2]">Account Information:</strong> Your email address, chosen username, and a cryptographically salted &amp; peppered Argon2id password hash (we never store plaintext passwords).</li>
                        <li><strong className="text-[#F7F2E2]">Portfolio &amp; Screening Data:</strong> Holdings, share counts, average costs, dividend amounts for Tathir purification, and any beta feedback reports you choose to submit.</li>
                        <li><strong className="text-[#F7F2E2]">Session &amp; Abuse Protection:</strong> Strictly necessary HttpOnly session cookies, CSRF tokens, failed-login lockout counters, and daily rate-limit counters for Ask AuditMAL.</li>
                      </ul>
                    </section>

                    <section className="space-y-2">
                      <h2 className="font-luxury text-xl font-bold text-[#F3DC8B]">2. What We Do Not Collect</h2>
                      <p>We do not sell your personal data, run third-party advertising networks, embed cross-site behavioral trackers, or request your brokerage login credentials.</p>
                    </section>

                    <section className="space-y-2">
                      <h2 className="font-luxury text-xl font-bold text-[#F3DC8B]">3. Infrastructure &amp; Third-Party Services</h2>
                      <p>Account and portfolio records are stored in an encrypted PostgreSQL database (Neon) hosted with our web application on Render. Public market, filing, and regulatory lookups use SEC EDGAR, Alpaca, Finnhub, Yahoo Finance, USAspending, and OpenFEC. When you submit a question to Ask AuditMAL, only the selected ticker context and your question (never your personal identity or portfolio) are sent to our AI provider (Google Gemini).</p>
                    </section>

                    <section className="space-y-2">
                      <h2 className="font-luxury text-xl font-bold text-[#F3DC8B]">4. Security</h2>
                      <p>We protect accounts using Argon2id password hashing with a server-side pepper, HttpOnly/SameSite cookies, CSRF verification, brute-force login lockouts, and per-user portfolio isolation.</p>
                    </section>

                    <section className="space-y-2">
                      <h2 className="font-luxury text-xl font-bold text-[#F3DC8B]">5. Data Retention &amp; Deletion</h2>
                      <p>You may remove portfolio holdings at any time from your Portfolio Vault. To request full account deletion or data export, email <a href="mailto:contact@auditmal.org" className="text-[#F3DC8B] hover:underline underline-offset-4">contact@auditmal.org</a> from your registered email address.</p>
                    </section>
                  </article>
                ) : (
                  <article className="manuscript-frame p-5 sm:p-10 space-y-6 text-sm text-[#CBD7D0] leading-relaxed">
                    <header className="space-y-2 border-b border-[#1D3B2C] pb-5">
                      <div className="text-xs font-tabular uppercase tracking-[0.2em] text-[#D4AF37]">AuditMAL Legal</div>
                      <h1 className="font-luxury text-3xl sm:text-4xl font-bold text-[#F7F2E2]">Terms of Service</h1>
                      <p className="text-xs font-tabular text-[#869D90]">Effective Date: December 2026 • Beta Release</p>
                    </header>

                    <section className="space-y-2">
                      <h2 className="font-luxury text-xl font-bold text-[#F3DC8B]">1. Informational &amp; Research Use Only</h2>
                      <p>AuditMAL is an algorithmic Shariah and ethical equity screening tool grounded in AAOIFI Standards 20, 21, 57, and 59 and AuditMAL Whitepaper v2.0. Nothing on AuditMAL constitutes financial advice, investment recommendations, tax/legal advice, or a formal religious fatwa. Always verify material holdings with a qualified Islamic scholar and a licensed financial advisor before making investment decisions.</p>
                    </section>

                    <section className="space-y-2">
                      <h2 className="font-luxury text-xl font-bold text-[#F3DC8B]">2. Beta Service &amp; Data Accuracy</h2>
                      <p>AuditMAL is provided in beta on an &ldquo;as is&rdquo; and &ldquo;as available&rdquo; basis. Financial statements, market prices, commodity benchmarks, defense contract records, and political contribution feeds are aggregated from third-party public and commercial sources that may contain delays, revisions, or omissions. AuditMAL makes no warranty of completeness or uninterrupted availability.</p>
                    </section>

                    <section className="space-y-2">
                      <h2 className="font-luxury text-xl font-bold text-[#F3DC8B]">3. Accounts &amp; Acceptable Use</h2>
                      <p>You are responsible for maintaining the confidentiality of your account credentials. You agree not to scrape, overload, reverse-engineer, bypass rate limits, or use AuditMAL for unlawful purposes. We may suspend accounts that abuse platform infrastructure.</p>
                    </section>

                    <section className="space-y-2">
                      <h2 className="font-luxury text-xl font-bold text-[#F3DC8B]">4. Intellectual Property</h2>
                      <p>The AuditMAL name, interface, methodology documentation, and scoring implementation are owned by AuditMAL. Public SEC EDGAR filings, government datasets, and linked news articles remain the property of their respective publishers.</p>
                    </section>

                    <section className="space-y-2">
                      <h2 className="font-luxury text-xl font-bold text-[#F3DC8B]">5. Limitation of Liability</h2>
                      <p>To the maximum extent permitted by law, AuditMAL and its contributors are not liable for any trading losses, missed opportunities, purification calculation discrepancies, or indirect damages arising from your use of the platform.</p>
                    </section>

                    <section className="space-y-2">
                      <h2 className="font-luxury text-xl font-bold text-[#F3DC8B]">6. Contact</h2>
                      <p>Questions about these Terms or the screening methodology can be directed to <a href="mailto:contact@auditmal.org" className="text-[#F3DC8B] hover:underline underline-offset-4">contact@auditmal.org</a>.</p>
                    </section>
                  </article>
                )}
              </div>
            ) : activeView === 'home' ? (
              <div className="space-y-6 anim-fade">
                <section className="manuscript-frame p-4 sm:p-6 lg:p-8 relative z-30">
                  <div className="absolute inset-0 overflow-hidden rounded-xl pointer-events-none"><div className="absolute -right-10 -top-10 opacity-[0.06]"><RubElHizbBrandMark size={220} /></div></div>
                  <div className="relative z-10 grid grid-cols-1 lg:grid-cols-[1.45fr_1fr] gap-5 sm:gap-6 items-stretch text-left">
                    <div className="flex flex-col justify-between space-y-4 min-w-0">
                      <span className="inline-flex items-center gap-2 px-2.5 py-1 rounded-[5px] bg-[#0B3323] border border-[#D4AF37]/48 text-[#F3DC8B] text-[10px] font-tabular uppercase tracking-[0.18em] w-fit">AAOIFI Standard 21 / 59</span>
                      <h2 className="font-luxury text-3xl sm:text-5xl font-bold text-[#F7F2E2] min-h-[2.75rem] sm:min-h-[3.25rem] tracking-tight">{twText}<span className="tw-caret"></span></h2>
                      <p className="text-sm sm:text-base text-[#CBD7D0] max-w-2xl leading-relaxed">Instant Three-Tier Shariah screening across revenue purity, Riba ratios, SEC EDGAR filings, and ethical hard gates.</p>
                      <div ref={heroSearchRef} className="relative w-full max-w-2xl pt-1 text-left">
                        <div className="relative flex items-center">
                          <svg className="w-4 h-4 text-[#D4AF37] absolute left-4 pointer-events-none" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth="2"><path strokeLinecap="round" strokeLinejoin="round" d="M21 21l-4.35-4.35M17 11a6 6 0 11-12 0 6 6 0 0112 0z" /></svg>
                          <input
                            value={searchQuery}
                            onFocus={() => setIsSearchOpen(true)}
                            onChange={(e) => { setSearchQuery(e.target.value); setIsSearchOpen(true); }}
                            onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); handleSelectTicker(searchResults[0]?.ticker || searchQuery); } }}
                            placeholder="Search any stock, ETF, or commodity (AAPL, TSM, SPY, GC=F)..."
                            className="w-full pl-11 pr-16 sm:pr-20 py-3.5 rounded-lg bg-[#070D0A] border border-[#2A543E] focus:border-[#D4AF37] text-sm sm:text-base text-[#F7F2E2] placeholder-[#5A7064] focus:outline-none transition-colors"
                          />
                          <span className="absolute right-3.5 text-[11px] font-tabular px-2 py-0.5 rounded-[5px] bg-[#11231B] border border-[#2A543E] text-[#D4AF37]">⌘K</span>
                        </div>
                        {isSearchOpen && (
                          <div className="absolute left-0 right-0 mt-1.5 bg-[#11231B] text-[#F7F2E2] rounded-xl border border-[#D4AF37]/45 max-h-80 overflow-y-auto z-50 divide-y divide-[#1D3B2C] shadow-2xl">
                            {searchResults.length === 0 ? (
                              <div className="p-4 text-sm text-[#869D90] text-center">{debouncedQuery ? 'No matching stocks — press Enter for live lookup' : 'Type a ticker or company name'}</div>
                            ) : searchResults.map((item) => (
                              <button key={item.ticker} onClick={() => handleSelectTicker(item.ticker)} className="w-full px-4 py-3 text-left hover:bg-[#162E23] flex justify-between items-center gap-3 transition-colors">
                                <div className="min-w-0 flex items-center gap-2.5"><TickerEmblem ticker={item.ticker} size={28} /><span className="font-tabular font-bold text-sm text-[#F3DC8B] shrink-0">{item.ticker}</span><span className="text-sm text-[#CBD7D0] truncate">{item.name}</span></div>
                                <span className="text-[10px] font-tabular px-2 py-0.5 rounded-[5px] bg-[#0B3323] text-[#6EE7B7] border border-[#34D399]/40 shrink-0">{item.exchange || item.asset_type || 'CS'}</span>
                              </button>
                            ))}
                          </div>
                        )}
                      </div>
                    </div>

                    <div data-tilt="3" onDoubleClick={() => setExpandedTile('standards')} title="Double-click to expand Three-Tier Whitepaper thresholds" className="rounded-xl bg-[#11231B] border border-[#1D3B2C] p-4 sm:p-5 h-full flex flex-col justify-between gap-4 tile-hover tilt-3d cursor-zoom-in min-w-0">
                      <div className="flex items-center justify-between border-b border-[#1D3B2C] pb-3">
                        <span className="text-[11px] font-tabular uppercase tracking-[0.16em] text-[#F3DC8B] font-semibold">Three-Tier Standards</span>
                        <span key={`pol-badge-${policyMode}`} className={`text-[10px] font-tabular px-2 py-0.5 rounded-[5px] bg-[#0B3323] text-[#6EE7B7] border border-[#34D399]/45 font-semibold uppercase tracking-wider ${policyMode === 'STANDARD' ? 'swap-in-right' : 'swap-in-left'}`}>{policyMode}</span>
                      </div>
                      <div className="grid grid-cols-3 gap-2.5 text-center font-tabular items-stretch">
                        <div data-tilt="5" className="rounded-lg bg-[#070D0A] border border-[#1D3B2C] border-t-2 border-t-[#10B981] p-3 h-full flex flex-col items-center justify-center tile-hover tilt-3d">
                          <UiIcon name="shield-check" className="w-4 h-4 text-[#34D399] mb-1.5" />
                          <span className="text-xs font-sans font-semibold text-[#CBD7D0] block">Purity</span>
                          <strong className="text-base text-[#6EE7B7] block mt-0.5">&lt;5%</strong>
                        </div>
                        <div data-tilt="5" className="rounded-lg bg-[#070D0A] border border-[#1D3B2C] border-t-2 border-t-[#10B981] p-3 h-full flex flex-col items-center justify-center tile-hover tilt-3d">
                          <UiIcon name="scale" className="w-4 h-4 text-[#34D399] mb-1.5" />
                          <span className="text-xs font-sans font-semibold text-[#CBD7D0] block">Riba Cap</span>
                          <strong className="text-base text-[#6EE7B7] block mt-0.5">&lt;30%</strong>
                        </div>
                        <div data-tilt="5" className="rounded-lg bg-[#070D0A] border border-[#1D3B2C] border-t-2 border-t-[#D4AF37] p-3 h-full flex flex-col items-center justify-center tile-hover tilt-3d">
                          <UiIcon name="globe" className="w-4 h-4 text-[#D4AF37] mb-1.5" />
                          <span className="text-xs font-sans font-semibold text-[#F3DC8B] block">Ethics</span>
                          <strong className="text-base text-[#F3DC8B] block mt-0.5">&lt;1% DoD</strong>
                        </div>
                      </div>
                      <div className="space-y-2">
                        <div className="text-[10px] font-tabular uppercase tracking-[0.16em] text-[#869D90] font-semibold">Quick Benchmarks</div>
                        <div className="flex flex-wrap gap-1.5">
                          {['AAPL', 'COST', 'TSM', 'AMD', 'NVDA', 'JPM', 'LMT', 'SPY'].map((t) => (
                            <button key={t} onClick={() => handleSelectTicker(t)} className="px-2.5 py-1 rounded-[5px] bg-[#070D0A] hover:bg-[#162E23] border border-[#2A543E] hover:border-[#D4AF37]/70 font-tabular text-xs font-semibold text-[#F7F2E2] hover:text-[#F3DC8B] transition-colors">{t}</button>
                          ))}
                        </div>
                      </div>
                    </div>
                  </div>
                </section>

                <section
                  onMouseEnter={() => setApprovedHoverPaused(true)}
                  onMouseLeave={() => setApprovedHoverPaused(false)}
                  className="obsidian-card p-4 sm:p-6"
                >
                  <div className="flex flex-wrap justify-between items-center gap-3 pb-4 border-b border-[#1D3B2C]">
                    <div className="flex flex-wrap items-center gap-2.5 sm:gap-3">
                      <h3 className="font-luxury text-xl sm:text-2xl font-bold text-[#F7F2E2] flex items-center gap-2.5"><UiIcon name="shield-check" className="w-5 h-5 text-[#34D399]" /><span>Approved Equities</span> <span className="font-tabular text-base text-[#D4AF37]">({approvedStocks.length})</span></h3>
                      <span className="text-[10px] font-tabular uppercase tracking-[0.14em] px-2.5 py-0.5 rounded-[5px] bg-[#0B3323] text-[#6EE7B7] border border-[#34D399]/40 font-semibold">Hover to Pause</span>
                    </div>
                    <div className="flex items-center gap-1.5 font-tabular text-xs">
                      <button onClick={() => { if (approvedReelRef.current) approvedReelRef.current.scrollBy({ left: -approvedReelRef.current.clientWidth, behavior: 'smooth' }); }} className="px-2.5 py-1.5 rounded-lg bg-[#070D0A] border border-[#2A543E] hover:border-[#D4AF37]/70 text-[#CBD7D0] hover:text-[#F3DC8B] transition-colors" title="Previous stock">◀</button>
                      <button onClick={() => setApprovedAutoScroll((v) => !v)} className="px-3 py-1.5 rounded-lg bg-[#070D0A] border border-[#2A543E] hover:border-[#D4AF37]/70 text-[#F3DC8B] font-bold transition-colors" title={approvedAutoScroll ? 'Pause horizontal reel' : 'Resume horizontal reel'}>{approvedAutoScroll && !approvedHoverPaused ? '❚❚' : '▶'}</button>
                      <button onClick={() => { if (approvedReelRef.current) approvedReelRef.current.scrollBy({ left: approvedReelRef.current.clientWidth, behavior: 'smooth' }); }} className="px-2.5 py-1.5 rounded-lg bg-[#070D0A] border border-[#2A543E] hover:border-[#D4AF37]/70 text-[#CBD7D0] hover:text-[#F3DC8B] transition-colors" title="Next stock">▶</button>
                    </div>
                  </div>
                  {approvedLoading ? (
                    <div className="mt-4 p-3 rounded-xl bg-[#060B09] border border-[#1D3B2C] space-y-3">
                      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
                        {[0, 1, 2, 3].map((i) => (
                          <div key={i} className="h-44 p-4 rounded-xl bg-[#0E1E17] border border-[#1D3B2C] flex flex-col justify-between">
                            <div className="space-y-2.5">
                              <div className="flex items-center justify-between gap-2">
                                <div className={`shimmer-line h-5 w-20 rounded-[5px] shimmer-delay-${i}`} />
                                <div className={`shimmer-line h-5 w-14 rounded-[5px] shimmer-delay-${i}`} />
                              </div>
                              <div className={`shimmer-line h-4 w-3/4 rounded-[4px] shimmer-delay-${i}`} />
                              <div className={`shimmer-line h-3 w-1/2 rounded-[4px] shimmer-delay-${i}`} />
                            </div>
                            <div className="pt-3 border-t border-[#1D3B2C] flex items-center justify-between">
                              <div className={`shimmer-line h-5 w-16 rounded-[4px] shimmer-delay-${i}`} />
                              <div className={`shimmer-line h-5 w-12 rounded-[5px] shimmer-delay-${i}`} />
                            </div>
                          </div>
                        ))}
                      </div>
                      <div className="text-center text-xs font-tabular uppercase tracking-widest">
                        <span className="shimmer-text-loading">Auditing approved stocks with live market data...</span>
                      </div>
                    </div>
                  ) : approvedStocks.length === 0 ? (
                    <div className="py-8 text-center text-sm text-[#869D90]">No compliant stocks loaded yet. Use ⌘K search above to screen any ticker.</div>
                  ) : (
                    <div className="mt-4 p-3 rounded-xl bg-[#060B09] border border-[#1D3B2C] overflow-x-auto sm:overflow-hidden">
                      <div ref={approvedReelRef} className="overflow-x-auto sm:overflow-x-hidden flex items-stretch gap-3.5 h-44 sm:h-48">
                        {[...approvedStocks, ...approvedStocks].map((s, idx) => (
                          <button
                            key={`${s.ticker}-${idx}`}
                            data-tilt="4.5"
                            onClick={() => handleSelectTicker(s.ticker)}
                            className="tilt-3d h-full w-[250px] sm:w-[290px] shrink-0 p-4 rounded-xl text-left bg-[#0E1E17] hover:bg-[#162E23] border border-[#1D3B2C] hover:border-[#D4AF37]/60 group flex flex-col justify-between"
                          >
                            <div className="w-full space-y-2">
                              <div className="flex items-center justify-between gap-2">
                                <div className="flex items-center gap-2.5 min-w-0">
                                  <TickerEmblem ticker={s.ticker} size={34} />
                                  <span className="font-tabular font-bold text-lg text-[#F3DC8B] group-hover:text-[#F7F2E2] truncate">{s.ticker}</span>
                                </div>
                                <span className="font-tabular text-[11px] font-bold px-2 py-0.5 rounded-[5px] bg-[#10B981]/16 text-[#6EE7B7] border border-[#34D399]/46 shrink-0">{s.total_score}/100</span>
                              </div>
                              <div className="font-luxury text-base font-bold text-[#F7F2E2] truncate">{s.company_name}</div>
                              <div className="inline-flex items-center gap-1.5 text-xs text-[#869D90] truncate max-w-full">
                                <UiIcon name={sectorIconName(s.sector)} className="w-3.5 h-3.5 text-[#34D399] shrink-0" />
                                <span className="truncate">{s.sector || 'Public Equity'}</span>
                              </div>
                            </div>
                            <div className="w-full flex items-baseline justify-between gap-2 pt-3 border-t border-[#1D3B2C] font-tabular">
                              <span className="text-lg font-bold text-[#F7F2E2]">{s.price != null ? `$${Number(s.price).toFixed(2)}` : 'Live'}</span>
                              <span className={`text-xs font-semibold px-2 py-0.5 rounded-[5px] border ${s.change_1d_pct >= 0 ? 'bg-[#10B981]/16 text-[#6EE7B7] border-[#34D399]/40' : 'bg-[#DC2626]/15 text-[#FCA5A5] border-[#F87171]/45'}`}>
                                {s.change_1d_pct != null ? `${s.change_1d_pct >= 0 ? '+' : ''}${Number(s.change_1d_pct).toFixed(2)}%` : '—'}
                              </span>
                            </div>
                          </button>
                        ))}
                      </div>
                    </div>
                  )}
                </section>
              </div>
            ) : (
              <div className="space-y-5 anim-fade">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <button type="button" onClick={goHome} className="inline-flex items-center gap-1.5 text-xs font-medium text-[#CBD7D0] hover:text-[#F3DC8B] underline-offset-4 hover:underline decoration-[#D4AF37] transition-colors"><UiIcon name="arrow-left" className="w-3.5 h-3.5 text-[#D4AF37]" /> Back to Overview</button>
                  <span className="text-xs font-tabular text-[#869D90]">{activeStock.quarter} • {activeStock.fromCache ? 'Quarterly Cache' : 'Live Audit'}</span>
                </div>

                {activeStock.assetType === 'COMMODITY' ? (
                  <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 sm:gap-5 items-start">
                    {/* Commodity Live Price & OHLCV Chart */}
                    <div className="lg:col-span-8 flex flex-col gap-5 min-w-0">
                      <section className="obsidian-card p-4 sm:p-6 space-y-5 min-w-0">
                        <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4">
                          <div className="flex items-start gap-3.5 flex-1 min-w-0">
                            <TickerEmblem ticker={activeStock.ticker} size={48} />
                            <div className="min-w-0">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="font-tabular px-2 py-0.5 rounded-[5px] bg-[#0B3323] border border-[#2A543E] text-[#F7F2E2] text-xs font-bold">{activeStock.ticker}</span>
                                <span className="text-xs font-tabular text-[#869D90]">{activeStock.exchange}</span>
                                <span className="text-[11px] font-tabular text-[#D4AF37] uppercase tracking-wider">Commodity Benchmark</span>
                                <button type="button" onClick={handleCopyShareLink} className={`inline-flex items-center gap-1 text-xs font-medium transition-colors ${copiedLink ? 'text-[#6EE7B7]' : 'text-[#869D90] hover:text-[#F3DC8B]'}`} title="Copy shareable link">
                                  <UiIcon name={copiedLink ? 'check' : 'external-link'} className="w-3 h-3 text-[#D4AF37]" />
                                  <span>{copiedLink ? 'Copied' : 'Share'}</span>
                                </button>
                              </div>
                              <h2 className="font-luxury text-2xl sm:text-3xl font-bold text-[#F7F2E2] mt-1.5 leading-tight">{activeStock.name}</h2>
                              <p className="text-sm text-[#869D90] mt-1">{activeStock.industry || 'Commodity Benchmark Price'}</p>
                            </div>
                          </div>
                          <div className="shrink-0 sm:text-right font-tabular">
                            <div className="text-3xl sm:text-4xl font-bold text-[#F7F2E2] tracking-tight whitespace-nowrap">
                              {activeStock.price ? `$${activeStock.price.toFixed(2)}` : 'N/A'}
                              {activeStock.commodityMeta?.unit && <span className="text-sm font-sans font-medium text-[#F3DC8B] ml-1.5">/ {activeStock.commodityMeta.unit}</span>}
                            </div>
                            <div className={`text-sm font-semibold mt-0.5 ${activeStock.change >= 0 ? 'text-[#6EE7B7]' : 'text-[#FCA5A5]'}`}>{activeStock.change >= 0 ? '+' : ''}{(activeStock.change || 0).toFixed(2)} ({activeStock.change >= 0 ? '+' : ''}{(activeStock.changePct || 0).toFixed(2)}%)</div>
                          </div>
                        </div>
                        {activeStock.commodityMeta?.unit === 'troy oz' && activeStock.commodityMeta?.spot_price != null && (
                          <div className="manuscript-frame grid grid-cols-2 sm:grid-cols-4 gap-3 p-4 bg-[#122018] border-[#D4AF37]/55 font-tabular">
                            <div>
                              <span className="text-[10px] font-sans uppercase tracking-wider text-[#D4AF37] block">{activeStock.commodityMeta.metal_label || 'Metal'} / Troy Oz</span>
                              <strong className="text-base text-[#F3DC8B] mt-0.5 block">${Number(activeStock.commodityMeta.spot_price).toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}</strong>
                              <span className="text-[10px] font-sans text-[#869D90]">{activeStock.commodityMeta.spot_source || 'Per Troy Ounce'}</span>
                            </div>
                            <div>
                              <span className="text-[10px] font-sans uppercase tracking-wider text-[#869D90] block">Per Gram (24K)</span>
                              <strong className="text-base text-[#F7F2E2] mt-0.5 block">{activeStock.commodityMeta.price_per_gram != null ? `$${Number(activeStock.commodityMeta.price_per_gram).toFixed(2)}` : 'N/A'}</strong>
                              <span className="text-[10px] font-sans text-[#869D90]">1 oz = 31.1035g</span>
                            </div>
                            <div>
                              <span className="text-[10px] font-sans uppercase tracking-wider text-[#869D90] block">Per Kilogram</span>
                              <strong className="text-base text-[#F7F2E2] mt-0.5 block">{activeStock.commodityMeta.price_per_kg != null ? `$${Number(activeStock.commodityMeta.price_per_kg).toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}` : 'N/A'}</strong>
                              <span className="text-[10px] font-sans text-[#869D90]">32.1507 troy oz</span>
                            </div>
                            {activeStock.commodityMeta.nisab_usd != null && (
                              <div>
                                <span className="text-[10px] font-sans uppercase tracking-wider text-[#34D399] block">Zakat Nisab ({activeStock.commodityMeta.nisab_grams}g)</span>
                                <strong className="text-base text-[#34D399] mt-0.5 block">${Number(activeStock.commodityMeta.nisab_usd).toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}</strong>
                                <span className="text-[10px] font-sans text-[#869D90]">Spot equivalent</span>
                              </div>
                            )}
                          </div>
                        )}
                        <div className="flex flex-nowrap overflow-x-auto items-center gap-4 sm:gap-5 border-b border-[#1D3B2C] pb-0.5">
                          {['1D', '5D', '1M', '6M', 'YTD', '1Y', '5Y'].map((tf) => (
                            <button key={tf} type="button" onClick={() => handleTimeframeChange(tf)} className={`pb-2.5 -mb-px shrink-0 border-b-2 font-tabular text-xs font-semibold transition-colors ${timeframe === tf ? 'border-[#D4AF37] text-[#F3DC8B]' : 'border-transparent text-[#869D90] hover:text-[#F7F2E2]'}`}>{tf}</button>
                          ))}
                        </div>
                        <div className="relative">
                          {((isLoading && !isReauditing) || chartLoading) && (
                            <div className="absolute inset-0 z-20 rounded-lg bg-[#040706]/88 flex flex-col items-center justify-center gap-3 p-6 anim-fade">
                              <div className="w-full max-w-sm space-y-2">
                                <div className="shimmer-line h-2.5 rounded-[4px] w-full" />
                                <div className="shimmer-line h-2.5 rounded-[4px] w-4/5 shimmer-delay-1" />
                              </div>
                              <div className="audit-spinner" />
                              <div className="text-xs font-tabular font-semibold tracking-wider uppercase shimmer-text-loading">{isLoading ? `Loading ${selectedTicker} price data...` : `Loading ${timeframe} OHLCV bars...`}</div>
                            </div>
                          )}
                          <TradingViewOHLCVChart bars={chartBars.length ? chartBars : (activeStock.historicalBars || [])} timeframe={timeframe} ticker={activeStock.ticker} />
                        </div>
                        <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 pt-2 border-t border-[#1D3B2C] font-tabular">
                          <div className="bg-[#070D0A] border border-[#1D3B2C] rounded-lg p-3.5"><span className="text-xs font-sans text-[#869D90] block">Prev / Open</span><strong className="text-sm text-[#F7F2E2] mt-1 block">{activeStock.previousClose ? `$${activeStock.previousClose.toFixed(2)}` : 'N/A'} / {activeStock.open ? `$${activeStock.open.toFixed(2)}` : 'N/A'}</strong></div>
                          <div className="bg-[#070D0A] border border-[#1D3B2C] rounded-lg p-3.5"><span className="text-xs font-sans text-[#869D90] block">Day Range</span><strong className="text-sm text-[#F7F2E2] mt-1 block">{activeStock.dayLow && activeStock.dayHigh ? `$${activeStock.dayLow.toFixed(2)}–$${activeStock.dayHigh.toFixed(2)}` : 'N/A'}</strong></div>
                          <div className="bg-[#070D0A] border border-[#1D3B2C] rounded-lg p-3.5 col-span-2 sm:col-span-1"><span className="text-xs font-sans text-[#869D90] block">52W Range</span><strong className="text-sm text-[#F7F2E2] mt-1 block">{activeStock.w52Low && activeStock.w52High ? `$${activeStock.w52Low.toFixed(2)}–$${activeStock.w52High.toFixed(2)}` : 'N/A'}</strong></div>
                        </div>
                      </section>
                    </div>

                    {/* Commodity Shariah & Futures Notice Card */}
                    <div className="lg:col-span-4 flex flex-col gap-5 min-w-0">
                      <div className="obsidian-card-crimson p-5 border-l-[3px] border-l-[#EF4444] space-y-2.5">
                        <div className="flex items-center gap-2 text-[#FCA5A5]">
                          <UiIcon name="shield-alert" className="w-5 h-5 shrink-0 text-[#EF4444]" />
                          <h3 className="font-luxury text-lg font-bold text-[#FCA5A5]">Futures Contracts Are Prohibited</h3>
                        </div>
                        <p className="text-sm text-[#F7F2E2]/90 leading-relaxed">
                          This ticker (<span className="font-tabular font-semibold">{activeStock.ticker}</span>) is displayed strictly as a <strong className="text-[#F7F2E2]">market benchmark price</strong>. Exchange-traded futures contracts are <strong className="text-[#FCA5A5]">prohibited under AAOIFI Standards 20 &amp; 57</strong> due to deferred settlement of both countervalues (<em>Bay&apos; al-Kali bil-Kali</em>) and margin leverage.
                        </p>
                      </div>

                      <div className="obsidian-card p-5 space-y-4">
                        <div className="flex items-center justify-between gap-2 pb-3 border-b border-[#1D3B2C]">
                          <span className="text-[11px] font-tabular uppercase tracking-[0.18em] text-[#D4AF37]">Physical Commodity Guide</span>
                          <span className={`px-2 py-0.5 rounded-[5px] text-[10px] font-tabular font-bold uppercase tracking-wider ${activeStock.commodityMeta?.underlying_halal === false ? 'bg-[#DC2626]/15 text-[#FCA5A5] border border-[#F87171]/48' : 'bg-[#10B981]/16 text-[#6EE7B7] border border-[#34D399]/46'}`}>
                            {activeStock.commodityMeta?.underlying_halal === false ? 'UNDERLYING: HARAM' : 'UNDERLYING: HALAL'}
                          </span>
                        </div>
                        <div className="space-y-3 text-sm text-[#CBD7D0] leading-relaxed">
                          <p>{activeStock.description}</p>
                          {activeStock.commodityMeta?.ribawi && (
                            <div className="p-3.5 rounded-lg bg-[#121D16] border border-[#D4AF37]/40 text-xs text-[#F3DC8B] leading-relaxed">
                              <strong>Ribawi Metal Rule (AAOIFI Std 57):</strong> Gold and silver must be purchased on a spot basis with immediate settlement and 100% allocated physical backing—no leverage or unallocated IOUs.
                            </div>
                          )}
                          {activeStock.commodityMeta?.alternatives && (
                            <div className="p-3.5 rounded-lg bg-[#070D0A] border border-[#1D3B2C] text-xs text-[#CBD7D0] leading-relaxed">
                              <span className="block font-tabular uppercase tracking-wider text-[10px] text-[#D4AF37] mb-1">Shariah-Aligned Access</span>
                              {activeStock.commodityMeta.alternatives}
                            </div>
                          )}
                        </div>
                        <div className="pt-2 border-t border-[#1D3B2C] text-[11px] text-[#869D90]">
                          Corporate equity ratios (0–100 index, debt/cash caps, and Tathir dividends) do not apply to physical commodities.
                        </div>
                      </div>
                    </div>
                  </div>
                ) : (
                /* 3-Column Institutional Terminal Layout (3 / 6 / 3 on xl+) */
                <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 sm:gap-5 items-stretch">
                  {/* COL 1: Compliance Verdict + Tathir Purification */}
                  <div className="lg:col-span-5 xl:col-span-3 flex flex-col gap-5 min-w-0">
                    <div data-tilt="2.8" className={`verdict-rim tile-hover tilt-3d border-t-2 ${activeEval.overallStatus === 'NON_COMPLIANT' ? 'border-t-[#EF4444]' : activeEval.overallStatus === 'DOUBTFUL_AUDIT_REQUIRED' ? 'border-t-[#D4AF37]' : 'border-t-[#10B981]'}`}>
                      <div className="verdict-inner relative p-5 sm:p-6 space-y-5">
                        {(isLoading || (!isStockLoaded && !apiError)) && (
                          <div className="absolute inset-0 z-20 rounded-xl bg-[#040706]/90 flex flex-col items-center justify-center gap-3 p-6 text-center anim-fade">
                            <div className="audit-spinner" />
                            <div className="font-luxury text-lg font-bold shimmer-text-loading">Auditing {selectedTicker}...</div>
                            <div className="text-[11px] font-tabular text-[#869D90] tracking-wider uppercase">SEC EDGAR • Alpaca • Tier 1–3</div>
                            <div className="w-full max-w-[200px] space-y-2 pt-1">
                              <div className="shimmer-line h-2 rounded-[4px] w-full" />
                              <div className="shimmer-line h-2 rounded-[4px] w-3/4 mx-auto shimmer-delay-1" />
                            </div>
                          </div>
                        )}
                        <div className="space-y-2.5">
                          <div className="flex items-center justify-between gap-2">
                            <div className="text-[10px] font-tabular uppercase tracking-[0.2em] text-[#D4AF37] flex items-center gap-1.5 min-w-0">
                              <UiIcon name={activeEval.overallStatus === 'NON_COMPLIANT' ? 'shield-alert' : 'shield-check'} className={`w-3.5 h-3.5 shrink-0 ${activeEval.overallStatus === 'NON_COMPLIANT' ? 'text-[#FCA5A5]' : 'text-[#34D399]'}`} />
                              <span className="truncate">Compliance Verdict</span>
                            </div>
                            <button type="button" onClick={() => handleSelectTicker(selectedTicker, true)} disabled={isLoading} className="p-1.5 rounded-lg text-[#869D90] hover:text-[#F3DC8B] hover:bg-[#11231B] transition-colors disabled:opacity-50 shrink-0" title="Bypass cache and re-run live audit" aria-label="Re-audit stock">
                              <UiIcon name="refresh" className={`w-3.5 h-3.5 ${isLoading ? 'animate-spin' : ''}`} />
                            </button>
                          </div>
                          <div className="flex items-baseline gap-2 min-w-0">
                            <h3 className="font-luxury text-2xl font-bold text-[#F7F2E2] leading-tight truncate">{activeStock.ticker}</h3>
                            <span className="text-xs font-tabular uppercase tracking-wider text-[#869D90] shrink-0">{policyMode}</span>
                          </div>
                          <div>
                            <span className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[5px] text-[10px] font-tabular font-bold tracking-[0.12em] uppercase max-w-full leading-snug ${statusBadgeClasses(activeEval.overallStatus)}`}>
                              <span className="shrink-0">{activeEval.overallStatus === 'NON_COMPLIANT' ? '✕' : activeEval.overallStatus === 'DOUBTFUL_AUDIT_REQUIRED' ? '!' : '✓'}</span>
                              <span>{(activeEval.overallStatus || 'DOUBTFUL_AUDIT_REQUIRED').replace(/_/g, ' ')}</span>
                            </span>
                          </div>
                        </div>
                        <RadialComplianceGauge score={activeEval.totalScore} status={activeEval.overallStatus} />
                        <div className="grid grid-cols-3 gap-2 text-center font-tabular">
                          <div className={`rounded-lg p-2.5 border flex flex-col items-center justify-between gap-1 ${activeEval.t1Failed ? 'bg-[#1A0D0F] border-[#EF4444]/50' : activeEval.t1Score == null ? 'bg-[#121D16] border-[#D4AF37]/45' : 'bg-[#070D0A] border-[#1D3B2C]'}`}>
                            <UiIcon name="shield-check" className={`w-3.5 h-3.5 ${activeEval.t1Failed ? 'text-[#FCA5A5]' : 'text-[#34D399]'}`} />
                            <span className="text-[11px] font-sans font-medium text-[#CBD7D0] leading-tight">Business</span>
                            <div className="leading-none">
                              <strong className={`text-sm font-bold ${activeEval.t1Failed ? 'text-[#FCA5A5]' : activeEval.t1Score == null ? 'text-[#F3DC8B]' : 'text-[#F7F2E2]'}`}>{activeEval.t1Score != null ? Number(activeEval.t1Score).toFixed(1) : 'N/A'}</strong>
                              <span className="text-[10px] text-[#869D90]">/35</span>
                            </div>
                          </div>
                          <div className={`rounded-lg p-2.5 border flex flex-col items-center justify-between gap-1 ${activeEval.t2Failed ? 'bg-[#1A0D0F] border-[#EF4444]/50' : activeEval.t2Score == null ? 'bg-[#121D16] border-[#D4AF37]/45' : 'bg-[#070D0A] border-[#1D3B2C]'}`}>
                            <UiIcon name="scale" className={`w-3.5 h-3.5 ${activeEval.t2Failed ? 'text-[#FCA5A5]' : 'text-[#34D399]'}`} />
                            <span className="text-[11px] font-sans font-medium text-[#CBD7D0] leading-tight">Balance</span>
                            <div className="leading-none">
                              <strong className={`text-sm font-bold ${activeEval.t2Failed ? 'text-[#FCA5A5]' : activeEval.t2Score == null ? 'text-[#F3DC8B]' : 'text-[#F7F2E2]'}`}>{activeEval.t2Score != null ? Number(activeEval.t2Score).toFixed(1) : 'N/A'}</strong>
                              <span className="text-[10px] text-[#869D90]">/35</span>
                            </div>
                          </div>
                          <div className={`rounded-lg p-2.5 border flex flex-col items-center justify-between gap-1 ${activeEval.t3Failed ? 'bg-[#1A0D0F] border-[#EF4444]/50' : activeEval.t3Score == null ? 'bg-[#121D16] border-[#D4AF37]/45' : 'bg-[#070D0A] border-[#D4AF37]/40'}`}>
                            <UiIcon name="globe" className={`w-3.5 h-3.5 ${activeEval.t3Failed ? 'text-[#FCA5A5]' : activeEval.t3Score == null ? 'text-[#F3DC8B]' : 'text-[#D4AF37]'}`} />
                            <span className="text-[11px] font-sans font-medium text-[#F3DC8B] leading-tight">Ethics</span>
                            <div className="leading-none">
                              <strong className={`text-sm font-bold ${activeEval.t3Failed ? 'text-[#FCA5A5]' : activeEval.t3Score == null ? 'text-[#F3DC8B]' : 'text-[#F3DC8B]'}`}>{activeEval.t3Score != null ? Number(activeEval.t3Score).toFixed(1) : 'N/A'}</strong>
                              <span className="text-[10px] text-[#869D90]">/30</span>
                            </div>
                          </div>
                        </div>
                        {activeEval.hardGateTriggered && (
                          <div className="anim-fade p-3.5 rounded-lg bg-[#1A0D0F] border border-[#EF4444]/50 border-l-[3px] border-l-[#EF4444] text-xs text-[#FCA5A5] flex items-start gap-2.5"><UiIcon name="alert-triangle" className="w-4 h-4 text-[#EF4444] mt-0.5 shrink-0" /><div><strong className="text-[#FCA5A5]">Hard-Gate Exclusion:</strong> {activeEval.hardGateReasons[0]}</div></div>
                        )}
                        {!activeEval.hardGateTriggered && activeEval.borderlineTriggered && (
                          <div className="anim-fade p-3.5 rounded-lg bg-[#121D16] border border-[#D4AF37]/48 border-l-[3px] border-l-[#D4AF37] text-xs text-[#F3DC8B] flex items-start gap-2.5"><UiIcon name="alert-triangle" className="w-4 h-4 text-[#D4AF37] mt-0.5 shrink-0" /><div><strong className="text-[#F3DC8B]">Borderline Review:</strong> {activeEval.hardGateReasons[0]}</div></div>
                        )}
                        <div className="rounded-lg bg-[#070D0A] border border-[#1D3B2C] overflow-hidden">
                          <button
                            type="button"
                            onClick={() => setProhibitedOpen((o) => !o)}
                            className="w-full px-3 py-2.5 flex items-center justify-between gap-2 text-left hover:bg-[#11231B] transition-colors"
                          >
                            <div className="flex items-center gap-2 min-w-0">
                              <UiIcon name={(activeStock.prohibitedServices?.length || 0) > 0 ? 'shield-alert' : 'shield-check'} className={`w-3.5 h-3.5 shrink-0 ${(activeStock.prohibitedServices?.length || 0) > 0 ? 'text-[#FCA5A5]' : 'text-[#34D399]'}`} />
                              <span className="text-xs font-semibold text-[#F7F2E2] leading-snug">Prohibited Services &amp; Exposure</span>
                            </div>
                            <div className="flex items-center gap-2 shrink-0">
                              <span className={`font-tabular text-[10px] font-bold px-1.5 py-0.5 rounded-[5px] border ${(activeStock.prohibitedServices?.length || 0) > 0 ? 'bg-[#DC2626]/15 text-[#FCA5A5] border-[#F87171]/48' : 'bg-[#10B981]/16 text-[#6EE7B7] border-[#34D399]/46'}`}>
                                {activeStock.prohibitedServices?.length || 0}
                              </span>
                              <span className="text-[10px] font-tabular text-[#D4AF37]">{prohibitedOpen ? '▲' : '▼'}</span>
                            </div>
                          </button>
                          {prohibitedOpen && (
                            <div className="anim-fade px-3.5 pb-3.5 pt-2.5 border-t border-[#1D3B2C] space-y-2 max-h-64 overflow-y-auto">
                              {(activeStock.prohibitedServices?.length || 0) === 0 ? (
                                <div className="text-[11px] text-[#6EE7B7] bg-[#10B981]/14 border border-[#34D399]/40 rounded-lg px-3 py-2 flex items-center gap-2">
                                  <UiIcon name="shield-check" className="w-3.5 h-3.5 text-[#34D399]" />
                                  <span>No prohibited business segments, weapons, PAC, or non-permissible service exposures detected.</span>
                                </div>
                              ) : (
                                activeStock.prohibitedServices.map((svc, idx) => {
                                  const sevBadge =
                                    svc.severity === 'HARD_FAIL'
                                      ? 'bg-[#DC2626]/15 text-[#FCA5A5] border-[#F87171]/48'
                                      : svc.severity === 'STRICT_FAIL' || svc.severity === 'BORDERLINE'
                                        ? 'bg-[#D4AF37]/14 text-[#F3DC8B] border-[#F3DC8B]/48'
                                        : 'bg-[#D4AF37]/14 text-[#F3DC8B] border-[#D4AF37]/44';
                                  const iconTone =
                                    svc.severity === 'HARD_FAIL'
                                      ? 'text-[#FCA5A5]'
                                      : 'text-[#F3DC8B]';
                                  return (
                                    <div key={idx} className="p-2.5 rounded-lg bg-[#0C1813] border border-[#1D3B2C] space-y-1 text-[11px]">
                                      <div className="flex items-center justify-between gap-2">
                                        <span className="font-semibold text-[#F7F2E2] flex items-center gap-1.5 min-w-0"><UiIcon name={prohibitedIconName(svc.category)} className={`w-3.5 h-3.5 ${iconTone}`} /><span className="truncate">{svc.category}</span></span>
                                        <span className={`font-tabular text-[9px] font-bold px-1.5 py-0.5 rounded-[5px] border shrink-0 ${sevBadge}`}>{svc.tier || 'Audit'} • {(svc.severity || 'FLAG').replace(/_/g, ' ')}</span>
                                      </div>
                                      <p className="text-[#869D90] leading-snug">{svc.detail}</p>
                                    </div>
                                  );
                                })
                              )}
                            </div>
                          )}
                        </div>
                      </div>
                    </div>

                    <section onDoubleClick={() => setExpandedTile('tathir')} title="Double-click to expand Tathir breakdown" className="obsidian-card-gold tile-hover flex-1 p-5 flex flex-col justify-between space-y-4 cursor-zoom-in">
                        <div className="space-y-3.5">
                          <div className="flex items-center justify-between pb-3 border-b border-[#D4AF37]/25">
                            <div className="flex items-center gap-2.5">
                              <div className="p-2 rounded-lg bg-[#070D0A] border border-[#D4AF37]/44"><UiIcon name="coins" className="w-4 h-4 text-[#F3DC8B]" /></div>
                              <h3 className="font-luxury text-xl font-bold text-[#F7F2E2]">Tathir Purification</h3>
                            </div>
                            <span className="font-tabular text-xs font-bold px-2 py-1 rounded-[5px] bg-[#070D0A] border border-[#D4AF37]/48 text-[#F3DC8B]">{impureRatio.toFixed(2)}%</span>
                          </div>
                          <div>
                            <label className="block text-xs font-medium text-[#CBD7D0] mb-1.5">Dividends (USD)</label>
                            <div className="relative">
                              <span className="absolute left-3.5 top-1/2 -translate-y-1/2 font-tabular text-[#F3DC8B] text-base">$</span>
                              <input type="number" min="0" step="any" value={dividendInput} onChange={(e) => setDividendInput(e.target.value)} className="w-full pl-8 pr-3.5 py-2.5 rounded-lg bg-[#070D0A] border border-[#2A543E] focus:border-[#D4AF37] font-tabular text-base font-semibold text-[#F7F2E2] focus:outline-none" aria-label="Dividend amount in USD" />
                            </div>
                            <div className="flex gap-1.5 mt-2">
                              {['500', '1000', '5000'].map((amt) => (
                                <button key={amt} onClick={() => setDividendInput(amt)} className={`flex-1 py-1.5 rounded-[5px] font-tabular text-xs font-semibold border transition-colors ${dividendInput === amt ? 'bg-[#D4AF37]/16 border-[#D4AF37] text-[#F3DC8B]' : 'bg-[#070D0A] border-[#1D3B2C] text-[#869D90] hover:text-[#F7F2E2]'}`}>${Number(amt).toLocaleString()}</button>
                              ))}
                            </div>
                          </div>
                          <div className="grid grid-cols-2 gap-2.5 font-tabular pt-1">
                            <div className="p-3.5 rounded-lg bg-[#070D0A] border border-[#D4AF37]/44"><span className="text-xs font-sans font-medium text-[#D4AF37] block">Charity Due</span><strong className="text-xl text-[#F3DC8B] mt-0.5 block">${tathirAmt}</strong></div>
                            <div className="p-3.5 rounded-lg bg-[#070D0A] border border-[#1D3B2C]"><span className="text-xs font-sans font-medium text-[#869D90] block">Net Kept</span><strong className="text-xl text-[#6EE7B7] mt-0.5 block">${netPurifiedDiv.toFixed(2)}</strong></div>
                          </div>
                        </div>
                        <button type="button" onClick={() => { setPfTicker(activeStock.ticker); if (activeStock.price) setPfAvgCost(activeStock.price.toFixed(2)); setPfDividends(String(divNum)); setPortfolioOpen(true); }} className="w-full py-2.5 rounded-lg bg-[#10291E] hover:bg-[#163829] border border-[#34D399]/45 text-xs font-semibold text-[#F7F2E2] transition-colors">+ Save to Portfolio</button>
                      </section>
                  </div>

                  {/* COL 2: Live TradingView OHLCV Chart + Stage C Analyst Brief */}
                  <div className="lg:col-span-7 xl:col-span-6 flex flex-col gap-5 min-w-0">
                    <section onDoubleClick={() => setExpandedTile('chart')} title="Double-click to expand full market telemetry" className="obsidian-card tile-hover p-4 sm:p-6 space-y-5 cursor-zoom-in min-w-0">
                      <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4">
                        <div className="flex items-start gap-3.5 flex-1 min-w-0">
                          <TickerEmblem ticker={activeStock.ticker} size={48} />
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-2" onDoubleClick={(e) => e.stopPropagation()}>
                              <span className="font-tabular px-2 py-0.5 rounded-[5px] bg-[#0B3323] border border-[#2A543E] text-[#F7F2E2] text-xs font-bold">{activeStock.ticker}</span>
                              <span className="text-xs font-tabular text-[#869D90]">{activeStock.exchange}</span>
                              {activeStock.assetType === 'ETF' && <span className="text-[11px] font-tabular text-[#D4AF37] uppercase tracking-wider">ETF</span>}
                              {activeStock.assetType === 'COMMODITY' && <span className="text-[11px] font-tabular text-[#D4AF37] uppercase tracking-wider">Commodity</span>}
                              <span className="text-[#2A543E]">•</span>
                              <button type="button" onClick={() => toggleWatchlist(activeStock, activeEval)} className={`inline-flex items-center gap-1 text-xs font-medium transition-colors whitespace-nowrap ${isWatched(activeStock.ticker) ? 'text-[#F3DC8B]' : 'text-[#869D90] hover:text-[#F3DC8B]'}`} title={isWatched(activeStock.ticker) ? 'Remove from Watchlist' : 'Add to Watchlist'}>
                                <svg className="w-3.5 h-3.5 text-[#D4AF37]" fill={isWatched(activeStock.ticker) ? 'currentColor' : 'none'} viewBox="0 0 24 24" stroke="currentColor" strokeWidth="2"><path strokeLinecap="round" strokeLinejoin="round" d="M11.48 3.499a.562.562 0 011.04 0l2.125 5.111a.563.563 0 00.475.345l5.518.442c.499.04.701.663.321.988l-4.204 3.602a.563.563 0 00-.182.557l1.285 5.385a.562.562 0 01-.84.61l-4.725-2.885a.563.563 0 00-.586 0L6.982 20.54a.562.562 0 01-.84-.61l1.285-5.386a.562.562 0 00-.182-.557l-4.204-3.602a.563.563 0 01.321-.988l5.518-.442a.563.563 0 00.475-.345L11.48 3.5z" /></svg>
                                <span>{isWatched(activeStock.ticker) ? 'Watching' : 'Watch'}</span>
                              </button>
                              <button type="button" onClick={handleCopyShareLink} className={`inline-flex items-center gap-1 text-xs font-medium transition-colors whitespace-nowrap ${copiedLink ? 'text-[#6EE7B7]' : 'text-[#869D90] hover:text-[#F3DC8B]'}`} title="Copy shareable link">
                                <UiIcon name={copiedLink ? 'check' : 'external-link'} className="w-3.5 h-3.5 text-[#D4AF37]" />
                                <span>{copiedLink ? 'Copied' : 'Share'}</span>
                              </button>
                            </div>
                            <h2 className="font-luxury text-2xl sm:text-3xl font-bold text-[#F7F2E2] mt-1.5 leading-tight break-words">{activeStock.name}</h2>
                            <p className="text-sm text-[#869D90] mt-1 flex items-center gap-1.5"><UiIcon name={sectorIconName(activeStock.sector, activeStock.assetType)} className="w-4 h-4 text-[#D4AF37]" /><span>{activeStock.sector}</span></p>
                          </div>
                        </div>
                        <div className="shrink-0 sm:text-right font-tabular">
                          <div className="text-3xl sm:text-4xl font-bold text-[#F7F2E2] tracking-tight whitespace-nowrap">${(activeStock.price || 0).toFixed(2)}</div>
                          <div className={`text-sm font-semibold mt-0.5 whitespace-nowrap ${activeStock.change >= 0 ? 'text-[#6EE7B7]' : 'text-[#FCA5A5]'}`}>{activeStock.change >= 0 ? '+' : ''}{(activeStock.change || 0).toFixed(2)} ({activeStock.change >= 0 ? '+' : ''}{(activeStock.changePct || 0).toFixed(2)}%)</div>
                        </div>
                      </div>
                      <div className="flex flex-nowrap overflow-x-auto items-center gap-4 sm:gap-5 border-b border-[#1D3B2C] pb-0.5">
                        {['1D', '5D', '1M', '6M', 'YTD', '1Y', '5Y'].map((tf) => (
                          <button key={tf} type="button" onClick={() => handleTimeframeChange(tf)} className={`pb-2.5 -mb-px shrink-0 border-b-2 font-tabular text-xs font-semibold transition-colors ${timeframe === tf ? 'border-[#D4AF37] text-[#F3DC8B]' : 'border-transparent text-[#869D90] hover:text-[#F7F2E2]'}`}>{tf}</button>
                        ))}
                      </div>
                      <div className="relative">
                        {((isLoading && !isReauditing) || chartLoading) && (
                          <div className="absolute inset-0 z-20 rounded-lg bg-[#040706]/88 flex flex-col items-center justify-center gap-3 p-6 anim-fade">
                            <div className="w-full max-w-sm space-y-2">
                              <div className="shimmer-line h-2.5 rounded-[4px] w-full" />
                              <div className="shimmer-line h-2.5 rounded-[4px] w-3/4 shimmer-delay-1" />
                            </div>
                            <div className="audit-spinner" />
                            <div className="text-xs font-tabular font-semibold tracking-wider uppercase shimmer-text-loading">{isLoading ? `Loading ${selectedTicker} market data...` : `Loading ${timeframe} OHLCV bars...`}</div>
                          </div>
                        )}
                        <TradingViewOHLCVChart bars={chartBars.length ? chartBars : (activeStock.historicalBars || [])} timeframe={timeframe} ticker={activeStock.ticker} />
                      </div>
                      <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 pt-2 border-t border-[#1D3B2C] font-tabular items-stretch">
                        <div data-tilt="5" className="bg-[#070D0A] border border-[#1D3B2C] rounded-lg p-3.5 tile-hover tilt-3d"><span className="text-xs font-sans text-[#869D90] block">Prev / Open</span><strong className="text-sm text-[#F7F2E2] mt-1 block">{activeStock.previousClose ? `$${activeStock.previousClose.toFixed(2)}` : 'N/A'} / {activeStock.open ? `$${activeStock.open.toFixed(2)}` : 'N/A'}</strong></div>
                        <div data-tilt="5" className="bg-[#070D0A] border border-[#1D3B2C] rounded-lg p-3.5 tile-hover tilt-3d"><span className="text-xs font-sans text-[#869D90] block">Day Range</span><strong className="text-sm text-[#F7F2E2] mt-1 block">{activeStock.dayLow && activeStock.dayHigh ? `$${activeStock.dayLow.toFixed(2)}–$${activeStock.dayHigh.toFixed(2)}` : 'N/A'}</strong></div>
                        <div data-tilt="5" className="bg-[#070D0A] border border-[#1D3B2C] rounded-lg p-3.5 tile-hover tilt-3d"><span className="text-xs font-sans text-[#869D90] block">52W Range</span><strong className="text-sm text-[#F7F2E2] mt-1 block">{activeStock.w52Low && activeStock.w52High ? `$${activeStock.w52Low.toFixed(2)}–$${activeStock.w52High.toFixed(2)}` : 'N/A'}</strong></div>
                        <div data-tilt="5" className="bg-[#070D0A] border border-[#D4AF37]/48 rounded-lg p-3.5 tile-hover tilt-3d"><span className="text-xs font-sans text-[#D4AF37] block">36M Avg Cap</span><strong className="text-sm text-[#F3DC8B] mt-1 block">{fmtUsd(activeStock.marketCap36m)}</strong></div>
                        <div data-tilt="5" className="bg-[#070D0A] border border-[#1D3B2C] rounded-lg p-3.5 tile-hover tilt-3d"><span className="text-xs font-sans text-[#869D90] block">Revenue</span><strong className="text-sm text-[#F7F2E2] mt-1 block">{fmtUsd(activeStock.tier1.totalRevenueUsd)}</strong></div>
                        <div data-tilt="5" className="bg-[#070D0A] border border-[#1D3B2C] rounded-lg p-3.5 tile-hover tilt-3d"><span className="text-xs font-sans text-[#869D90] block">Total Debt</span><strong className="text-sm text-[#F7F2E2] mt-1 block">{fmtUsd(activeStock.tier2.totalDebtUsd)}</strong></div>
                      </div>
                    </section>

                    <section onDoubleClick={() => setExpandedTile('brief')} title="Double-click header to expand full Analyst Brief & citations" className="obsidian-card-gold tile-hover flex-1 p-5 flex flex-col justify-between space-y-4">
                        <div className="space-y-3.5">
                          <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-[#D4AF37]/25 cursor-zoom-in">
                            <div className="flex items-center gap-2.5">
                              <div className="p-2 rounded-lg bg-[#070D0A] border border-[#D4AF37]/44"><UiIcon name="sparkles" className="w-4 h-4 text-[#F3DC8B]" /></div>
                              <div>
                                <h3 className="font-luxury text-xl font-bold text-[#F7F2E2] leading-tight">Analyst Brief &amp; Ask AuditMAL</h3>
                              </div>
                            </div>
                            <div className="flex items-center gap-1.5 flex-wrap">
                              <span className="text-[10px] font-tabular uppercase tracking-wider px-2 py-0.5 rounded-[5px] bg-[#D4AF37]/14 text-[#F3DC8B] border border-[#D4AF37]/44">{currentReview.provider}</span>
                              <span className={`text-[10px] font-tabular uppercase tracking-wider px-2 py-0.5 rounded-[5px] border ${askQuota.unlimited ? 'bg-[#D4AF37]/15 border-[#F3DC8B]/55 text-[#F3DC8B]' : (askQuota.remaining > 0 ? 'bg-[#10B981]/16 border-[#34D399]/46 text-[#6EE7B7]' : 'bg-[#D4AF37]/14 border-[#F3DC8B]/48 text-[#F3DC8B]')}`}>
                                {askQuota.unlimited ? '∞ PRO LIFETIME' : `${askQuota.remaining}/${askQuota.limit} Free • PRO PREVIEW`}
                              </span>
                            </div>
                          </div>
                          {(isLoading || !analystReviewsCache[cacheKey]) ? (
                            <div className="bg-[#070D0A] p-4 rounded-lg border border-[#1D3B2C] space-y-2.5">
                              <div className="flex items-center gap-2.5 text-xs font-tabular">
                                <span className="audit-spinner-sm" />
                                <span className="shimmer-text-loading font-semibold">{currentReview.summaryText}</span>
                              </div>
                              <div className="shimmer-line h-3 rounded-[4px] w-11/12" />
                              <div className="shimmer-line h-3 rounded-[4px] w-4/5 shimmer-delay-1" />
                              <div className="shimmer-line h-3 rounded-[4px] w-2/3 shimmer-delay-2" />
                            </div>
                          ) : (
                            <p className="text-sm text-[#CBD7D0] leading-relaxed bg-[#070D0A] p-4 rounded-lg border border-[#1D3B2C]">{currentReview.summaryText}</p>
                          )}

                          {/* Merged Ask AuditMAL Interactive Analyst */}
                          <div className="space-y-2.5 pt-1" onDoubleClick={(e) => e.stopPropagation()}>
                            {askMessages.length === 0 ? (
                              <div className="flex flex-wrap gap-1.5">
                                {[
                                  { label: `Why this ${policyMode} verdict?`, q: `Why did ${activeStock.ticker} get this ${policyMode} verdict?` },
                                  { label: 'Debt & ASC 842?', q: `Explain ${activeStock.ticker}'s debt, total assets, cash & ASC 842 lease ratios.` },
                                  { label: '$1k Tathir math?', q: `How much Tathir do I owe on $1,000 of ${activeStock.ticker} dividends?` },
                                  { label: 'Tier 3 & Rule 3.1c?', q: `What is ${activeStock.ticker}'s Tier 3 defense, PAC & Rule 3.1c status?` },
                                ].map((chip) => (
                                  <button
                                    key={chip.label}
                                    type="button"
                                    disabled={askBusy || (!askQuota.unlimited && askQuota.remaining <= 0)}
                                    onClick={() => sendAskQuestion(chip.q)}
                                    className="px-2.5 py-1.5 rounded-[5px] bg-[#070D0A] hover:bg-[#162E23] border border-[#2A543E] hover:border-[#D4AF37]/60 text-xs text-[#CBD7D0] hover:text-[#F3DC8B] transition-colors disabled:opacity-50"
                                  >
                                    ✦ {chip.label}
                                  </button>
                                ))}
                              </div>
                            ) : (
                              <div className="max-h-56 overflow-y-auto space-y-2.5 pr-1">
                                {askMessages.map((msg, idx) => (
                                  <div key={idx} className={`flex flex-col ${msg.role === 'user' ? 'items-end' : 'items-start'}`}>
                                    <div className={`max-w-[90%] rounded-lg px-3.5 py-2.5 text-xs leading-relaxed whitespace-pre-wrap ${msg.role === 'user' ? 'bg-[#0B3323] text-[#F7F2E2] border border-[#34D399]/46' : 'bg-[#070D0A] text-[#CBD7D0] border border-[#1D3B2C]'}`}>
                                      {msg.text}
                                    </div>
                                  </div>
                                ))}
                                {askBusy && (
                                  <div className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-[#070D0A] border border-[#1D3B2C] text-xs text-[#F3DC8B]">
                                    <span className="w-1.5 h-1.5 rotate-45 bg-[#D4AF37]" />
                                    Analyzing {activeStock.ticker} receipts...
                                  </div>
                                )}
                                <div ref={askEndRef} />
                              </div>
                            )}

                            {askError && (
                              <div className="text-xs text-[#FCA5A5] bg-[#1A0D0F] border border-[#EF4444]/50 rounded-lg px-3.5 py-2">
                                {askError}
                              </div>
                            )}

                            {!askQuota.unlimited && askQuota.remaining <= 0 && (
                              <div className="rounded-lg p-3 bg-[#070D0A] border border-[#D4AF37]/45 text-xs text-[#CBD7D0]">
                                <span className="font-tabular text-[10px] uppercase tracking-wider text-[#F3DC8B] mr-2">AuditMAL Pro</span>
                                Daily free limit reached ({askQuota.limit}/{askQuota.limit}). Pro unlocks unlimited stock Q&amp;A &amp; PDF audit exports.
                              </div>
                            )}

                            <form onSubmit={(e) => { e.preventDefault(); sendAskQuestion(); }} className="flex items-center gap-2">
                              <input
                                type="text"
                                value={askInput}
                                onChange={(e) => setAskInput(e.target.value)}
                                disabled={askBusy || (!askQuota.unlimited && askQuota.remaining <= 0)}
                                maxLength={500}
                                placeholder={(!askQuota.unlimited && askQuota.remaining <= 0) ? 'Daily free limit reached (resets 00:00 UTC)' : `Ask AuditMAL about ${activeStock.ticker}'s ratios, PACs, or Tathir...`}
                                className="flex-1 min-w-0 px-3.5 py-2.5 rounded-lg border border-[#2A543E] bg-[#070D0A] text-xs text-[#F7F2E2] placeholder-[#5A7064] focus:outline-none focus:border-[#D4AF37] disabled:opacity-50"
                              />
                              <button
                                type="submit"
                                disabled={askBusy || (!askQuota.unlimited && askQuota.remaining <= 0) || askInput.trim().length < 2}
                                className="px-4 py-2.5 rounded-lg bg-[#D4AF37] hover:bg-[#E5C255] text-[#040706] text-xs font-semibold border border-[#F3DC8B]/60 transition-colors disabled:opacity-50 shrink-0"
                              >
                                Ask →
                              </button>
                            </form>
                          </div>
                        </div>
                        <div className="flex flex-wrap items-center justify-between gap-2 pt-2.5 border-t border-[#D4AF37]/20 text-xs">
                          <span className="text-[#869D90]">Grounded in SEC/FEC/SIPRI • Not financial advice or a fatwa</span>
                          <a href={safeHttpUrl(activeStock.filingUrl)} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1.5 font-tabular text-xs font-semibold text-[#F3DC8B] hover:text-[#F7F2E2] underline-offset-4 hover:underline decoration-[#D4AF37] shrink-0"><span>SEC EDGAR</span><UiIcon name="external-link" className="w-3.5 h-3.5" /></a>
                        </div>
                      </section>
                  </div>

                  {/* COL 3: Compliance Ledger + Entity / ETF Look-Through + Live News Wire */}
                  <div className="lg:col-span-12 xl:col-span-3 flex flex-col gap-5 min-w-0">
                    <section onDoubleClick={() => setExpandedTile('ledger')} title="Double-click to expand all Three-Tier XBRL details" className="obsidian-card tile-hover p-5 space-y-4 cursor-zoom-in">
                      <div className="flex items-center justify-between gap-2 pb-3 border-b border-[#1D3B2C]">
                        <h3 className="font-luxury text-lg font-bold text-[#F7F2E2] whitespace-nowrap">Compliance Ledger</h3>
                        <div className="flex items-center gap-2.5 shrink-0 whitespace-nowrap" onDoubleClick={(e) => e.stopPropagation()}>
                          <button type="button" onClick={openReportModal} className="text-[11px] font-tabular font-medium text-[#869D90] hover:text-[#F3DC8B] transition-colors whitespace-nowrap" title="Flag a ratio, receipt, or verdict issue">⚑ Flag</button>
                          <span className="text-[11px] font-tabular font-semibold text-[#D4AF37] uppercase tracking-wider whitespace-nowrap">AAOIFI 21</span>
                        </div>
                      </div>

                      <div className={`rounded-lg bg-[#11231B] border border-[#1D3B2C] border-l-[3px] ${activeStock.tier1.status === 'PASS' ? 'border-l-[#10B981]' : activeStock.tier1.status === 'DOUBTFUL' ? 'border-l-[#D4AF37]' : 'border-l-[#EF4444]'} hover:border-[#D4AF37]/50 transition-colors overflow-hidden`}>
                        <button onClick={() => setExpandedTier(expandedTier === 1 ? null : 1)} className="w-full p-3.5 text-left space-y-3">
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-xs font-semibold text-[#F7F2E2] flex items-center gap-2"><UiIcon name="shield-check" className="w-4 h-4 text-[#34D399]" />Core Business &amp; Purity</span>
                            <span className={`text-[10px] font-tabular font-bold px-2 py-0.5 rounded-[5px] border ${activeStock.tier1.status === 'PASS' ? 'bg-[#10B981]/16 text-[#6EE7B7] border-[#34D399]/46' : activeStock.tier1.status === 'DOUBTFUL' ? 'bg-[#D4AF37]/14 text-[#F3DC8B] border-[#F3DC8B]/48' : 'bg-[#DC2626]/15 text-[#FCA5A5] border-[#F87171]/48'}`}>{activeStock.tier1.status}</span>
                          </div>
                          <ThresholdBar label="Impure &amp; Interest Revenue" valuePct={activeStock.tier1.impureRevenueRatioPct} thresholdPct={5.0} maxScalePct={10.0} breached={activeStock.tier1.prohibitedSectorFlag} />
                        </button>
                        {expandedTier === 1 && (
                          <div className="anim-fade px-3.5 pb-3.5 pt-2 border-t border-[#1D3B2C] text-[11px] text-[#CBD7D0] space-y-1 bg-[#070D0A]">
                            <div><strong className="text-[#F3DC8B]">Citation:</strong> {activeStock.tier1.xbrlCitation}</div>
                            <div className="font-tabular">Impure: <strong className="text-[#F7F2E2]">{fmtUsd(activeStock.tier1.interestIncomeUsd)}</strong> ÷ Revenue <strong className="text-[#F7F2E2]">{fmtUsd(activeStock.tier1.totalRevenueUsd)}</strong> = <strong className="text-[#6EE7B7]">{activeStock.tier1.impureRevenueRatioPct !== null ? activeStock.tier1.impureRevenueRatioPct.toFixed(2) + '%' : 'N/A'}</strong></div>
                          </div>
                        )}
                      </div>

                      <div className={`rounded-lg bg-[#11231B] border border-[#1D3B2C] border-l-[3px] ${activeEval.t2Failed ? 'border-l-[#EF4444]' : activeStock.tier2.status === 'PASS' ? 'border-l-[#10B981]' : activeStock.tier2.status === 'DOUBTFUL' ? 'border-l-[#D4AF37]' : 'border-l-[#EF4444]'} hover:border-[#D4AF37]/50 transition-colors overflow-hidden`}>
                        <button onClick={() => setExpandedTier(expandedTier === 2 ? null : 2)} className="w-full p-3.5 text-left space-y-3">
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-xs font-semibold text-[#F7F2E2] flex items-center gap-2"><UiIcon name="scale" className="w-4 h-4 text-[#34D399]" />Balance Sheet &amp; Riba</span>
                            <span className={`text-[10px] font-tabular font-bold px-2 py-0.5 rounded-[5px] border ${activeEval.t2Failed ? 'bg-[#DC2626]/15 text-[#FCA5A5] border-[#F87171]/48' : activeStock.tier2.status === 'PASS' ? 'bg-[#10B981]/16 text-[#6EE7B7] border-[#34D399]/46' : activeStock.tier2.status === 'DOUBTFUL' ? 'bg-[#D4AF37]/14 text-[#F3DC8B] border-[#F3DC8B]/48' : 'bg-[#DC2626]/15 text-[#FCA5A5] border-[#F87171]/48'}`}>{activeEval.t2Failed ? 'FAIL' : activeStock.tier2.status}</span>
                          </div>
                          <ThresholdBar label="Interest-Bearing Debt / 36M Cap" valuePct={activeStock.tier2.debtRatio36mPct} thresholdPct={30.0} maxScalePct={50.0} />
                          {activeStock.tier2.debtToAssetsPct !== null && activeStock.tier2.debtToAssetsPct !== undefined && (
                            <ThresholdBar label="Debt / Total Assets (Strict <33%)" valuePct={activeStock.tier2.debtToAssetsPct} thresholdPct={33.0} maxScalePct={60.0} />
                          )}
                          <ThresholdBar label="Cash &amp; Marketable / 36M Cap" valuePct={activeStock.tier2.cashRatio36mPct} thresholdPct={30.0} maxScalePct={50.0} />
                        </button>
                        {expandedTier === 2 && (
                          <div className="anim-fade px-3.5 pb-3.5 pt-2 border-t border-[#1D3B2C] text-[11px] text-[#CBD7D0] space-y-1 bg-[#070D0A] font-tabular">
                            <div>Debt (excl. ASC 842): <strong className="text-[#F7F2E2]">{fmtUsd(activeStock.tier2.totalDebtUsd)}</strong> ÷ 36M Cap <strong className="text-[#F7F2E2]">{fmtUsd(activeStock.marketCap36m)}</strong></div>
                            {activeStock.tier2.totalAssetsUsd > 0 && (
                              <div>Debt / Total Assets: <strong className="text-[#F7F2E2]">{fmtUsd(activeStock.tier2.totalDebtUsd)}</strong> ÷ Assets <strong className="text-[#F7F2E2]">{fmtUsd(activeStock.tier2.totalAssetsUsd)}</strong> ({activeStock.tier2.debtToAssetsPct?.toFixed(2)}%)</div>
                            )}
                            <div>Cash &amp; ST Inv: <strong className="text-[#F7F2E2]">{fmtUsd(activeStock.tier2.cashAndMarketableUsd)}</strong> ÷ 36M Cap <strong className="text-[#F7F2E2]">{fmtUsd(activeStock.marketCap36m)}</strong></div>
                            {activeStock.tier2.pitVolatilityWarning && <div className="text-[#F3DC8B] font-sans pt-1">⚠ Spot ratio exceeds 30% or Debt/Assets exceeds 33% despite passing 36M average.</div>}
                          </div>
                        )}
                      </div>

                      <div className={`rounded-lg bg-[#11231B] border border-[#1D3B2C] border-l-[3px] ${activeEval.t3Failed ? 'border-l-[#EF4444]' : (policyMode === 'STRICT' ? activeStock.tier3.strictStatus : activeStock.tier3.standardStatus) === 'PASS' ? 'border-l-[#10B981]' : (policyMode === 'STRICT' ? activeStock.tier3.strictStatus : activeStock.tier3.standardStatus) === 'DOUBTFUL' ? 'border-l-[#D4AF37]' : 'border-l-[#EF4444]'} hover:border-[#D4AF37]/65 transition-colors overflow-hidden`}>
                        <button onClick={() => setExpandedTier(expandedTier === 3 ? null : 3)} className="w-full p-3.5 text-left space-y-3">
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-xs font-semibold text-[#F7F2E2] flex items-center gap-2"><UiIcon name="globe" className="w-4 h-4 text-[#D4AF37]" />Ethics, Defense &amp; PAC</span>
                            <span className={`text-[10px] font-tabular font-bold px-2 py-0.5 rounded-[5px] border ${activeEval.t3Failed ? 'bg-[#DC2626]/15 text-[#FCA5A5] border-[#F87171]/48' : (policyMode === 'STRICT' ? activeStock.tier3.strictStatus : activeStock.tier3.standardStatus) === 'PASS' ? 'bg-[#10B981]/16 text-[#6EE7B7] border-[#34D399]/46' : (policyMode === 'STRICT' ? activeStock.tier3.strictStatus : activeStock.tier3.standardStatus) === 'DOUBTFUL' ? 'bg-[#D4AF37]/14 text-[#F3DC8B] border-[#F3DC8B]/48' : 'bg-[#DC2626]/15 text-[#FCA5A5] border-[#F87171]/48'}`}>{activeEval.t3Failed ? 'FAIL' : (policyMode === 'STRICT' ? activeStock.tier3.strictStatus : activeStock.tier3.standardStatus)}</span>
                          </div>
                          <ThresholdBar label="Dual-Use DoD Obligations" valuePct={activeStock.tier3.dodRatioPct} thresholdPct={1.0} maxScalePct={2.0} breached={Boolean(activeEval.t3Failed || (activeStock.tier3.geopoliticalFlag && (policyMode === 'STRICT' || (activeStock.tier3.geopoliticalFlag.mode || 'ALL') !== 'STRICT')) || activeStock.tier3.sipriMatch || activeStock.tier3.kineticDodUsd > 0)} />
                          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 pt-1 text-[10px] font-tabular border-t border-[#1D3B2C]">
                            <span className={`whitespace-nowrap ${activeStock.tier3.sipriMatch || activeStock.tier3.kineticDodUsd > 0 ? 'text-[#FCA5A5] font-semibold' : 'text-[#6EE7B7]'}`}>SIPRI: {activeStock.tier3.sipriMatch || activeStock.tier3.kineticDodUsd > 0 ? 'FLAG' : 'CLEAR'}</span>
                            <span className={`whitespace-nowrap ${activeStock.tier3.pacDisbursements4yrUsd > 0 || activeStock.tier3.ldaFlag ? 'text-[#FCA5A5] font-semibold' : 'text-[#6EE7B7]'}`}>PAC/LDA: {activeStock.tier3.pacDisbursements4yrUsd > 0 || activeStock.tier3.ldaFlag ? 'FLAG' : 'CLEAR'}</span>
                            <span className={`whitespace-nowrap ${activeStock.tier3.geopoliticalFlag || currentReview.aiGeopoliticalFlag ? 'text-[#FCA5A5] font-semibold' : 'text-[#6EE7B7]'}`}>Geo: {activeStock.tier3.geopoliticalFlag || currentReview.aiGeopoliticalFlag ? 'FLAG' : 'CLEAR'}</span>
                          </div>
                        </button>
                        {expandedTier === 3 && (
                          <div className="anim-fade px-3.5 pb-3.5 pt-2 border-t border-[#1D3B2C] text-[11px] text-[#CBD7D0] space-y-1 bg-[#070D0A]">
                            <div><strong className="text-[#F3DC8B]">Kinetic Weapons (SIPRI / PSC 10–14):</strong> {activeStock.tier3.sipriMatch || activeStock.tier3.kineticDodUsd > 0 ? 'FLAGGED (0% Cap)' : 'Clear'}</div>
                            <div><strong className="text-[#F3DC8B]">DoD Dual-Use Cloud/IT:</strong> {Number(activeStock.tier3?.dodRatioPct || 0).toFixed(2)}% ({fmtUsd(activeStock.tier3?.dodAwardsUsd)}, Cap &lt;1.00%)</div>
                            <div><strong className="text-[#F3DC8B]">PAC / Lobbying (4-Yr):</strong> {activeStock.tier3.pacDisbursements4yrUsd > 0 || activeStock.tier3.ldaFlag ? 'FLAGGED' : (activeStock.tier3.pacApiChecked || activeStock.tier3.ldaApiChecked ? 'Verified Clear' : 'Registry & DoD Clear')}</div>
                            <div><strong className="text-[#F3DC8B]">Geopolitical / AI Screen:</strong> {activeStock.tier3.geopoliticalFlag ? activeStock.tier3.geopoliticalFlag.summary : (currentReview.aiGeopoliticalFlag || 'Clear')}</div>
                          </div>
                        )}
                      </div>
                    </section>

                    <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-1 gap-5 flex-1">
                    <section onDoubleClick={() => setExpandedTile('entities')} title="Double-click to expand full entity list" className="obsidian-card tile-hover p-5 space-y-3 cursor-zoom-in min-w-0">
                      <div className="flex items-center justify-between gap-2 pb-2.5 border-b border-[#1D3B2C]">
                        <h4 className="font-luxury text-lg font-bold text-[#F7F2E2] flex items-center gap-2 min-w-0"><UiIcon name={activeStock.etfHoldings ? 'layers' : 'building'} className="w-4 h-4 text-[#34D399] shrink-0" /><span className="truncate">{activeStock.etfHoldings ? 'ETF Constituents' : 'Entities & Subsidiaries'}</span></h4>
                        <span className="text-[10px] font-tabular font-semibold uppercase tracking-wider px-2 py-0.5 rounded-[5px] bg-[#070D0A] border border-[#2A543E] text-[#6EE7B7] shrink-0">{activeStock.etfHoldings ? `Top ${activeStock.etfHoldings.length}` : activeStock.assetType}</span>
                      </div>
                      <div className="space-y-2 max-h-44 overflow-y-auto pr-1">
                        {activeStock.tier3.subsidiaries.map((sub, idx) => (
                          <div key={idx} className="p-3 rounded-lg bg-[#070D0A] border border-[#1D3B2C] space-y-1.5">
                            <div className="flex items-start justify-between gap-2">
                              <div className="min-w-0 font-medium text-xs text-[#F7F2E2] leading-snug">{sub.name}</div>
                              <span className={`font-tabular text-[9px] uppercase tracking-wider font-semibold px-1.5 py-0.5 rounded-[5px] border shrink-0 ${sub.status === 'FLAGGED' ? 'bg-[#DC2626]/15 text-[#FCA5A5] border-[#F87171]/48' : sub.status === 'LOOK_THROUGH' || sub.status === 'REVIEW' ? 'bg-[#D4AF37]/14 text-[#F3DC8B] border-[#F3DC8B]/48' : 'bg-[#10B981]/16 text-[#6EE7B7] border-[#34D399]/46'}`}>{sub.status || 'CLEAN'}</span>
                            </div>
                            <div className="font-tabular text-[10px] text-[#869D90] truncate">{sub.jurisdiction}</div>
                          </div>
                        ))}
                      </div>
                    </section>

                    <section
                      onMouseEnter={() => setNewsHoverPaused(true)}
                      onMouseLeave={() => setNewsHoverPaused(false)}
                      onDoubleClick={() => setExpandedTile('news')}
                      title="Double-click for full wire"
                      className="obsidian-card news-reel-card flex-1 p-5 flex flex-col justify-between gap-3 cursor-zoom-in min-w-0"
                    >
                      <div className="space-y-3">
                        <div className="flex items-center justify-between gap-2 pb-2.5 border-b border-[#1D3B2C]">
                          <div className="flex items-center gap-2">
                            <span className="live-blinker" aria-hidden="true"></span>
                            <span className="font-tabular text-[10px] font-bold uppercase tracking-[0.14em] text-[#FCA5A5]">LIVE</span>
                            <h4 className="font-luxury text-lg font-bold text-[#F7F2E2]">News Wire</h4>
                          </div>
                          <div className="flex items-center gap-2.5 text-xs font-tabular shrink-0" onDoubleClick={(e) => e.stopPropagation()}>
                            {[['all', 'All'], ['rss', 'News'], ['sec', 'SEC']].map(([k, lbl]) => (
                              <button key={k} onClick={() => setNewsFilter(k)} data-active={newsFilter === k} className={`tab-underline-item pb-1 border-b ${newsFilter === k ? 'border-transparent text-[#F3DC8B] font-semibold' : 'border-transparent text-[#869D90] hover:text-[#F7F2E2]'}`}>{lbl}</button>
                            ))}
                            <button onClick={() => setNewsAutoScroll((v) => !v)} className={`pl-1.5 border-l border-[#1D3B2C] transition-colors ${newsAutoScroll ? 'text-[#F3DC8B] font-semibold' : 'text-[#869D90]'}`} title={newsAutoScroll ? 'Pause auto-scroll' : 'Resume auto-scroll'}>{newsAutoScroll ? '❚❚' : '▶'}</button>
                          </div>
                        </div>

                        <div key={`news-list-${newsFilter}`} ref={newsReelRef} className="space-y-2 max-h-72 overflow-y-auto pr-1 swap-in-up">
                          {newsLoading ? (
                            <div className="py-4 space-y-2.5">
                              <div className="flex items-center justify-center gap-2 text-xs font-tabular">
                                <span className="audit-spinner-sm" />
                                <span className="shimmer-text-loading font-semibold">Loading live headlines for {activeStock.ticker}...</span>
                              </div>
                              {[0, 1, 2].map((i) => (
                                <div key={i} className="p-3 rounded-lg bg-[#070D0A] border border-[#1D3B2C] space-y-2">
                                  <div className={`shimmer-line h-2.5 rounded-[4px] w-1/3 shimmer-delay-${i}`} />
                                  <div className={`shimmer-line h-3 rounded-[4px] w-11/12 shimmer-delay-${i}`} />
                                </div>
                              ))}
                            </div>
                          ) : (() => {
                            const filtered = newsFilter === 'all' ? newsItems : newsItems.filter((n) => n.kind === newsFilter);
                            if (!filtered.length) {
                              return <div className="py-6 text-center text-sm text-[#869D90]">No recent {newsFilter === 'sec' ? 'SEC filings' : 'headlines'} found.</div>;
                            }
                            return filtered.map((item, idx) => (
                              <a key={idx} href={safeHttpUrl(item.url)} target="_blank" rel="noopener noreferrer" className="news-item block p-3 rounded-lg bg-[#070D0A] border border-[#1D3B2C] group">
                                <div className="flex items-center justify-between gap-2 mb-1.5">
                                  <span className={`font-tabular text-[10px] uppercase tracking-wider px-1.5 py-0.5 rounded-[5px] font-bold border ${item.kind === 'sec' ? 'bg-[#10B981]/16 text-[#6EE7B7] border-[#34D399]/46' : 'bg-[#D4AF37]/14 text-[#F3DC8B] border-[#D4AF37]/44'}`}>{item.kind === 'sec' ? (item.badge || 'SEC') : item.source}</span>
                                  <span className="font-tabular text-[11px] text-[#869D90] flex items-center gap-1 shrink-0">
                                    <span>{item.published_label}</span>
                                    <UiIcon name="arrow-up-right" className="w-3 h-3 text-[#D4AF37] opacity-80 group-hover:opacity-100" />
                                  </span>
                                </div>
                                <div className="news-reel-headline text-xs sm:text-sm font-medium text-[#F7F2E2] group-hover:text-[#F3DC8B] leading-snug transition-colors">{item.title}</div>
                              </a>
                            ));
                          })()}
                        </div>
                      </div>
                      <div className="pt-2 border-t border-[#1D3B2C] text-[11px] text-[#869D90] leading-snug">
                        Public RSS metadata &amp; SEC EDGAR (public domain) • Articles belong to publishers.
                      </div>
                    </section>
                    </div>
                  </div>
                </div>
                )}
              </div>
            )}

            {expandedTile && (
              <div onClick={() => setExpandedTile(null)} className="fixed inset-0 z-50 bg-black/80 flex items-center justify-center p-3 sm:p-6 anim-fade">
                <div onClick={(e) => e.stopPropagation()} onDoubleClick={() => setExpandedTile(null)} className="manuscript-frame bg-[#0C1813] border-[#D4AF37]/50 max-w-3xl w-full max-h-[85vh] overflow-y-auto p-5 sm:p-8 space-y-5 shadow-2xl">
                  <div className="flex items-center justify-between border-b border-[#1D3B2C] pb-4 gap-3">
                    <h3 className="font-luxury text-xl sm:text-2xl font-bold text-[#F7F2E2]">
                      {expandedTile === 'standards' && 'Three-Tier Screening Methodology'}
                      {expandedTile === 'tathir' && `${activeStock.ticker} — Tathir Dividend Purification`}
                      {expandedTile === 'chart' && `${activeStock.ticker} — Full Market & Financial Telemetry`}
                      {expandedTile === 'brief' && `${activeStock.ticker} — Stage C Analyst Brief & Verdicts`}
                      {expandedTile === 'ledger' && `${activeStock.ticker} — Full Compliance XBRL Ledger`}
                      {expandedTile === 'entities' && `${activeStock.ticker} — ${activeStock.etfHoldings ? 'ETF Look-Through Constituents' : 'Entities & Subsidiaries'}`}
                      {expandedTile === 'news' && `${activeStock.ticker} — Full Company News & SEC Filings Wire`}
                    </h3>
                    <button onClick={() => setExpandedTile(null)} className="px-3 py-1.5 rounded-lg bg-[#070D0A] border border-[#2A543E] hover:border-[#D4AF37] text-[#F3DC8B] text-xs font-bold transition-colors shrink-0">✕ Close</button>
                  </div>

                  {expandedTile === 'standards' && (
                    <div className="space-y-4 text-sm text-[#CBD7D0] leading-relaxed">
                      <div className="p-4 rounded-lg bg-[#070D0A] border border-[#1D3B2C] border-l-[3px] border-l-[#10B981]"><strong className="text-[#6EE7B7] block mb-1">Core Business &amp; Revenue Purity (&lt;5% Cap)</strong>Screens out prohibited primary sectors (riba banking, alcohol, tobacco, pork, gambling, adult media, kinetic weapons) and caps total impure + interest revenue at strictly under 5.00% of total revenue.</div>
                      <div className="p-4 rounded-lg bg-[#070D0A] border border-[#1D3B2C] border-l-[3px] border-l-[#10B981]"><strong className="text-[#6EE7B7] block mb-1">Balance Sheet &amp; Riba Ratios (&lt;30% Cap)</strong>Measures total interest-bearing debt (excluding ASC 842 operating leases) and cash/interest-bearing marketable securities against trailing 36-month average market capitalization (AAOIFI Standard 21), plus a strict &lt;33% Debt / Total Assets cap.</div>
                      <div className="p-4 rounded-lg bg-[#070D0A] border border-[#D4AF37]/44 border-l-[3px] border-l-[#D4AF37]"><strong className="text-[#F3DC8B] block mb-1">Ethics, Defense, PAC &amp; Geopolitics</strong>Zero tolerance (0% cap) for kinetic weapons (SIPRI / PSC 10–14) and prohibited PAC/lobbying ties; dual-use DoD IT/cloud obligations capped at &lt;1.00% of revenue.</div>
                    </div>
                  )}

                  {expandedTile === 'tathir' && (
                    <div className="space-y-4 text-sm text-[#CBD7D0] leading-relaxed">
                      <p>Tathir cleansing removes the proportional share of non-permissible income ({impureRatio.toFixed(2)}%) from cash dividends received on {activeStock.name} ({activeStock.ticker}).</p>
                      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 font-tabular">
                        <div className="p-4 rounded-lg bg-[#070D0A] border border-[#1D3B2C]"><span className="text-xs text-[#869D90] block">Dividends Entered</span><strong className="text-xl text-[#F7F2E2] mt-1 block">${divNum.toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}</strong></div>
                        <div className="p-4 rounded-lg bg-[#070D0A] border border-[#D4AF37]/48"><span className="text-xs text-[#D4AF37] block">Charity Purification ({impureRatio.toFixed(2)}%)</span><strong className="text-xl text-[#F3DC8B] mt-1 block">${tathirAmt}</strong></div>
                        <div className="p-4 rounded-lg bg-[#070D0A] border border-[#1D3B2C]"><span className="text-xs text-[#6EE7B7] block">Net Purified Dividends</span><strong className="text-xl text-[#6EE7B7] mt-1 block">${netPurifiedDiv.toFixed(2)}</strong></div>
                      </div>
                    </div>
                  )}

                  {expandedTile === 'chart' && (
                    <div className="space-y-4 text-sm text-[#CBD7D0]">
                      <div className="font-tabular text-xs text-[#869D90]">{activeStock.exchange} • CIK {activeStock.cik} • {activeStock.sector} — {activeStock.industry}</div>
                      <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 font-tabular">
                        <div className="p-4 rounded-lg bg-[#070D0A] border border-[#1D3B2C]"><span className="text-xs text-[#869D90] block">Prev Close / Open</span><strong className="text-base text-[#F7F2E2] mt-1 block">{activeStock.previousClose ? `$${activeStock.previousClose.toFixed(2)}` : 'N/A'} / {activeStock.open ? `$${activeStock.open.toFixed(2)}` : 'N/A'}</strong></div>
                        <div className="p-4 rounded-lg bg-[#070D0A] border border-[#1D3B2C]"><span className="text-xs text-[#869D90] block">Day Range</span><strong className="text-base text-[#F7F2E2] mt-1 block">{activeStock.dayLow && activeStock.dayHigh ? `$${activeStock.dayLow.toFixed(2)}–$${activeStock.dayHigh.toFixed(2)}` : 'N/A'}</strong></div>
                        <div className="p-4 rounded-lg bg-[#070D0A] border border-[#1D3B2C]"><span className="text-xs text-[#869D90] block">52-Week Range</span><strong className="text-base text-[#F7F2E2] mt-1 block">{activeStock.w52Low && activeStock.w52High ? `$${activeStock.w52Low.toFixed(2)}–$${activeStock.w52High.toFixed(2)}` : 'N/A'}</strong></div>
                        <div className="p-4 rounded-lg bg-[#070D0A] border border-[#D4AF37]/44"><span className="text-xs text-[#D4AF37] block">36M Avg Market Cap</span><strong className="text-base text-[#F3DC8B] mt-1 block">{fmtUsd(activeStock.marketCap36m)}</strong></div>
                        <div className="p-4 rounded-lg bg-[#070D0A] border border-[#1D3B2C]"><span className="text-xs text-[#869D90] block">Total Revenue</span><strong className="text-base text-[#F7F2E2] mt-1 block">{fmtUsd(activeStock.tier1.totalRevenueUsd)}</strong></div>
                        <div className="p-4 rounded-lg bg-[#070D0A] border border-[#1D3B2C]"><span className="text-xs text-[#869D90] block">Interest-Bearing Debt</span><strong className="text-base text-[#F7F2E2] mt-1 block">{fmtUsd(activeStock.tier2.totalDebtUsd)}</strong></div>
                      </div>
                    </div>
                  )}

                  {expandedTile === 'brief' && (
                    <div className="space-y-4 text-sm text-[#CBD7D0] leading-relaxed">
                      <div className="flex items-center gap-2 font-tabular text-xs">
                        <span className="px-2 py-0.5 rounded-[5px] bg-[#D4AF37]/15 text-[#F3DC8B] border border-[#D4AF37]/44">Provider: {currentReview.provider}</span>
                        {currentReview.cached && <span className="px-2 py-0.5 rounded-[5px] bg-[#10B981]/16 text-[#6EE7B7] border border-[#34D399]/46">30-Day Cache</span>}
                      </div>
                      <p className="bg-[#070D0A] p-4 rounded-lg border border-[#1D3B2C]">{currentReview.summaryText}</p>
                      <div className="space-y-2 font-tabular text-xs">
                        {currentReview.tier1Verdict && <div className="p-3 rounded-lg bg-[#070D0A] border border-[#1D3B2C]"><strong className="text-[#6EE7B7] mr-2">Tier 1:</strong>{currentReview.tier1Verdict}</div>}
                        {currentReview.tier2Verdict && <div className="p-3 rounded-lg bg-[#070D0A] border border-[#1D3B2C]"><strong className="text-[#6EE7B7] mr-2">Tier 2:</strong>{currentReview.tier2Verdict}</div>}
                        {currentReview.tier3Verdict && <div className="p-3 rounded-lg bg-[#070D0A] border border-[#D4AF37]/44"><strong className="text-[#F3DC8B] mr-2">Tier 3:</strong>{currentReview.tier3Verdict}</div>}
                      </div>
                      <a href={safeHttpUrl(activeStock.filingUrl)} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-2 font-tabular text-sm font-semibold text-[#F3DC8B] hover:underline underline-offset-4">Open Primary SEC EDGAR XBRL Filings <UiIcon name="external-link" className="w-4 h-4" /></a>
                    </div>
                  )}

                  {expandedTile === 'ledger' && (
                    <div className="space-y-4 text-sm text-[#CBD7D0]">
                      <div className="p-4 rounded-lg bg-[#070D0A] border border-[#1D3B2C] border-l-[3px] border-l-[#10B981] space-y-1.5">
                        <div className="font-bold text-[#6EE7B7]">Core Business &amp; Revenue Purity ({activeStock.tier1.status})</div>
                        <div><strong className="text-[#F3DC8B]">XBRL Citation:</strong> {activeStock.tier1.xbrlCitation}</div>
                        <div className="font-tabular">Impure Income: {fmtUsd(activeStock.tier1.interestIncomeUsd)} ÷ Revenue: {fmtUsd(activeStock.tier1.totalRevenueUsd)} = {Number.isFinite(activeStock.tier1.impureRevenueRatioPct) ? activeStock.tier1.impureRevenueRatioPct.toFixed(2) + '%' : 'N/A'}</div>
                      </div>
                      <div className="p-4 rounded-lg bg-[#070D0A] border border-[#1D3B2C] border-l-[3px] border-l-[#10B981] space-y-1.5 font-tabular">
                        <div className="font-sans font-bold text-[#6EE7B7]">Balance Sheet &amp; Riba Ratios ({activeEval.t2Failed ? 'FAIL' : activeStock.tier2.status})</div>
                        <div>Debt (excl. ASC 842): {fmtUsd(activeStock.tier2.totalDebtUsd)} ÷ 36M Cap {fmtUsd(activeStock.marketCap36m)} ({activeStock.tier2.debtRatio36mPct?.toFixed(2) ?? 'N/A'}%)</div>
                        {activeStock.tier2.totalAssetsUsd > 0 && <div>Debt / Total Assets (Strict &lt;33%): {fmtUsd(activeStock.tier2.totalDebtUsd)} ÷ Assets {fmtUsd(activeStock.tier2.totalAssetsUsd)} ({activeStock.tier2.debtToAssetsPct?.toFixed(2) ?? 'N/A'}%)</div>}
                        <div>Cash &amp; Marketable: {fmtUsd(activeStock.tier2.cashAndMarketableUsd)} ÷ 36M Cap {fmtUsd(activeStock.marketCap36m)} ({activeStock.tier2.cashRatio36mPct?.toFixed(2) ?? 'N/A'}%)</div>
                      </div>
                      <div className="p-4 rounded-lg bg-[#070D0A] border border-[#D4AF37]/44 border-l-[3px] border-l-[#D4AF37] space-y-1.5">
                        <div className="font-bold text-[#F3DC8B]">Ethics, Defense &amp; PAC ({activeEval.t3Failed ? 'FAIL' : (policyMode === 'STRICT' ? activeStock.tier3.strictStatus : activeStock.tier3.standardStatus)})</div>
                        <div><strong>Kinetic Weapons (SIPRI / PSC 10–14):</strong> {activeStock.tier3.sipriMatch || activeStock.tier3.kineticDodUsd > 0 ? 'FLAGGED (0% Cap)' : 'Clear'}</div>
                        <div><strong>DoD Dual-Use Cloud/IT:</strong> {Number(activeStock.tier3?.dodRatioPct || 0).toFixed(2)}% ({fmtUsd(activeStock.tier3?.dodAwardsUsd)}, Cap &lt;1.00%)</div>
                        <div><strong>PAC / Lobbying (4-Yr):</strong> {activeStock.tier3.pacDisbursements4yrUsd > 0 || activeStock.tier3.ldaFlag ? 'FLAGGED' : 'Clear'}</div>
                        <div><strong>Geopolitical / AI Screen:</strong> {activeStock.tier3.geopoliticalFlag ? activeStock.tier3.geopoliticalFlag.summary : (currentReview.aiGeopoliticalFlag || 'Clear')}</div>
                      </div>
                    </div>
                  )}

                  {expandedTile === 'entities' && (
                    <div className="space-y-2.5">
                      {(activeStock.tier3?.subsidiaries || []).map((sub, idx) => (
                        <div key={idx} className="p-3.5 rounded-lg bg-[#070D0A] border border-[#1D3B2C] flex items-center justify-between gap-3">
                          <div className="min-w-0">
                            <div className="text-sm font-semibold text-[#F7F2E2]">{sub.name}</div>
                            <div className="text-xs text-[#869D90] mt-0.5">{sub.note}</div>
                          </div>
                          <span className={`font-tabular text-[11px] font-semibold px-2 py-0.5 rounded-[5px] border shrink-0 ${sub.status === 'FLAGGED' ? 'bg-[#DC2626]/15 text-[#FCA5A5] border-[#F87171]/48' : sub.status === 'LOOK_THROUGH' || sub.status === 'REVIEW' ? 'bg-[#D4AF37]/14 text-[#F3DC8B] border-[#F3DC8B]/48' : 'bg-[#10B981]/16 text-[#6EE7B7] border-[#34D399]/46'}`}>{sub.jurisdiction}</span>
                        </div>
                      ))}
                    </div>
                  )}

                  {expandedTile === 'news' && (
                    <div className="space-y-3">
                      <div className="space-y-2.5">
                        {newsItems.map((item, idx) => (
                          <a key={idx} href={safeHttpUrl(item.url)} target="_blank" rel="noopener noreferrer" className="news-item block p-3.5 rounded-lg bg-[#070D0A] border border-[#1D3B2C] group">
                            <div className="flex items-center justify-between gap-2 mb-1">
                              <span className={`font-tabular text-[11px] uppercase tracking-wider px-2 py-0.5 rounded-[5px] font-bold border ${item.kind === 'sec' ? 'bg-[#10B981]/16 text-[#6EE7B7] border-[#34D399]/46' : 'bg-[#D4AF37]/14 text-[#F3DC8B] border-[#D4AF37]/44'}`}>{item.kind === 'sec' ? (item.badge || 'SEC') : item.source}</span>
                              <span className="font-tabular text-xs text-[#869D90] flex items-center gap-1">{item.published_label} <UiIcon name="arrow-up-right" className="w-3.5 h-3.5 text-[#D4AF37]" /></span>
                            </div>
                            <div className="text-sm font-medium text-[#F7F2E2] group-hover:text-[#F3DC8B]">{item.title}</div>
                          </a>
                        ))}
                      </div>
                      <div className="text-xs text-[#869D90] pt-2 border-t border-[#1D3B2C]">Headlines &amp; outbound links via public RSS; filings via U.S. SEC EDGAR (public domain). All articles remain the property of their respective publishers.</div>
                    </div>
                  )}
                </div>
              </div>
            )}

            <MarketHeatmap
              data={heatmapData}
              loading={heatmapLoading}
              mode={heatmapMode}
              onModeChange={setHeatmapMode}
              policyMode={policyMode}
              onSelectTicker={handleSelectTicker}
            />
          </main>

          <footer className="relative z-10 bg-[#070D0A] border-t border-[#1D3B2C] px-3 sm:px-5 lg:px-8 2xl:px-10 py-4 text-xs text-[#869D90]">
            <div className="w-full max-w-[1600px] 2xl:max-w-[1880px] mx-auto flex flex-col sm:flex-row justify-between items-center gap-2">
              <span>AuditMAL — Strictly for informational, educational, and religious screening research; not financial advice.</span>
              <div className="flex flex-wrap items-center gap-4">
                <a href="/privacy" onClick={(e) => openLegalPage('privacy', e)} className="text-[#CBD7D0] hover:text-[#F3DC8B] hover:underline underline-offset-4 transition-colors">Privacy Policy</a>
                <span className="text-[#2A543E]" aria-hidden="true">•</span>
                <a href="/terms" onClick={(e) => openLegalPage('terms', e)} className="text-[#CBD7D0] hover:text-[#F3DC8B] hover:underline underline-offset-4 transition-colors">Terms of Service</a>
                <span className="text-[#2A543E]" aria-hidden="true">•</span>
                <a href="#disclaimer" onClick={(e) => { e.preventDefault(); reopenDisclaimer(); }} className="text-[#F3DC8B] font-semibold hover:underline underline-offset-4 transition-colors">Legal &amp; Shariah Disclaimer</a>
              </div>
            </div>
          </footer>
        </div>
      );
    }

    class AppErrorBoundary extends React.Component {
      constructor(props) {
        super(props);
        this.state = { hasError: false, message: '' };
      }
      static getDerivedStateFromError(error) {
        return { hasError: true, message: error?.message || String(error || 'Unexpected UI error') };
      }
      componentDidCatch(error, info) {
        console.error('AuditMAL UI error:', error, info);
      }
      render() {
        if (this.state.hasError) {
          return (
            <div className="min-h-screen bg-[#040706] text-[#F7F2E2] flex items-center justify-center p-6">
              <div className="max-w-lg w-full rounded-xl bg-[#0C1813] border border-[#D4AF37]/45 p-6 space-y-4">
                <div className="text-xs font-tabular uppercase tracking-widest text-[#F3DC8B]">AuditMAL Recovery</div>
                <h2 className="font-luxury text-2xl font-bold text-[#F7F2E2]">Something went wrong while rendering this stock</h2>
                <p className="text-xs font-tabular text-[#FCA5A5] bg-[#1A0D0F] border border-[#EF4444]/48 rounded-lg p-3 break-words">{this.state.message}</p>
                <div className="flex items-center gap-3">
                  <button type="button" onClick={() => { window.location.href = '/'; }} className="px-4 py-2 rounded-lg bg-[#D4AF37] hover:bg-[#E5C255] text-[#040706] text-xs font-semibold">Back to Overview</button>
                  <button type="button" onClick={() => window.location.reload()} className="px-4 py-2 rounded-lg bg-[#070D0A] border border-[#2A543E] hover:border-[#D4AF37] text-[#F3DC8B] text-xs font-semibold">Reload Page</button>
                </div>
              </div>
            </div>
          );
        }
        return this.props.children;
      }
    }

    ReactDOM.createRoot(document.getElementById('root')).render(<AppErrorBoundary><App /></AppErrorBoundary>);
  </script>
</body>
</html>
"""


_HEATMAP_CACHE: Dict[str, Dict[str, Any]] = {}
_HEATMAP_CACHE_TTL = 300
_STANDARD_MARKET_UNIVERSE: List[Dict[str, Any]] = [
    {"ticker": "AAPL", "name": "Apple Inc.", "sector": "Technology", "cap_b": 3450},
    {"ticker": "MSFT", "name": "Microsoft Corp.", "sector": "Technology", "cap_b": 3180},
    {"ticker": "NVDA", "name": "NVIDIA Corp.", "sector": "Technology", "cap_b": 3350},
    {"ticker": "AVGO", "name": "Broadcom Inc.", "sector": "Technology", "cap_b": 820},
    {"ticker": "TSM", "name": "Taiwan Semiconductor", "sector": "Technology", "cap_b": 980},
    {"ticker": "ORCL", "name": "Oracle Corp.", "sector": "Technology", "cap_b": 470},
    {"ticker": "AMD", "name": "Advanced Micro Devices", "sector": "Technology", "cap_b": 240},
    {"ticker": "ADBE", "name": "Adobe Inc.", "sector": "Technology", "cap_b": 225},
    {"ticker": "CSCO", "name": "Cisco Systems", "sector": "Technology", "cap_b": 230},
    {"ticker": "QCOM", "name": "Qualcomm Inc.", "sector": "Technology", "cap_b": 185},
    {"ticker": "GOOGL", "name": "Alphabet Inc.", "sector": "Communication", "cap_b": 2180},
    {"ticker": "META", "name": "Meta Platforms", "sector": "Communication", "cap_b": 1480},
    {"ticker": "NFLX", "name": "Netflix Inc.", "sector": "Communication", "cap_b": 360},
    {"ticker": "TMUS", "name": "T-Mobile US", "sector": "Communication", "cap_b": 255},
    {"ticker": "AMZN", "name": "Amazon.com Inc.", "sector": "Consumer", "cap_b": 2150},
    {"ticker": "TSLA", "name": "Tesla Inc.", "sector": "Consumer", "cap_b": 1050},
    {"ticker": "WMT", "name": "Walmart Inc.", "sector": "Consumer", "cap_b": 710},
    {"ticker": "COST", "name": "Costco Wholesale", "sector": "Consumer", "cap_b": 415},
    {"ticker": "HD", "name": "Home Depot Inc.", "sector": "Consumer", "cap_b": 405},
    {"ticker": "PG", "name": "Procter & Gamble", "sector": "Consumer", "cap_b": 395},
    {"ticker": "LLY", "name": "Eli Lilly & Co.", "sector": "Healthcare", "cap_b": 760},
    {"ticker": "UNH", "name": "UnitedHealth Group", "sector": "Healthcare", "cap_b": 540},
    {"ticker": "JNJ", "name": "Johnson & Johnson", "sector": "Healthcare", "cap_b": 375},
    {"ticker": "ABBV", "name": "AbbVie Inc.", "sector": "Healthcare", "cap_b": 320},
    {"ticker": "MRK", "name": "Merck & Co.", "sector": "Healthcare", "cap_b": 265},
    {"ticker": "TMO", "name": "Thermo Fisher Scientific", "sector": "Healthcare", "cap_b": 215},
    {"ticker": "BRK-B", "name": "Berkshire Hathaway", "sector": "Financials", "cap_b": 985},
    {"ticker": "JPM", "name": "JPMorgan Chase", "sector": "Financials", "cap_b": 665},
    {"ticker": "V", "name": "Visa Inc.", "sector": "Financials", "cap_b": 595},
    {"ticker": "MA", "name": "Mastercard Inc.", "sector": "Financials", "cap_b": 475},
    {"ticker": "XOM", "name": "Exxon Mobil", "sector": "Energy & Industrials", "cap_b": 520},
    {"ticker": "CVX", "name": "Chevron Corp.", "sector": "Energy & Industrials", "cap_b": 285},
    {"ticker": "GE", "name": "GE Aerospace", "sector": "Energy & Industrials", "cap_b": 195},
    {"ticker": "CAT", "name": "Caterpillar Inc.", "sector": "Energy & Industrials", "cap_b": 185},
]
_COMPLIANT_MAP_UNIVERSE: List[Dict[str, Any]] = [
    # Semiconductors
    {"ticker": "TSM", "name": "Taiwan Semiconductor", "sector": "Semiconductors", "cap_b": 980, "score": 90.5},
    {"ticker": "ASML", "name": "ASML Holding N.V.", "sector": "Semiconductors", "cap_b": 310, "score": 91.2},
    {"ticker": "AMD", "name": "Advanced Micro Devices", "sector": "Semiconductors", "cap_b": 240, "score": 95.4},
    {"ticker": "QCOM", "name": "Qualcomm Inc.", "sector": "Semiconductors", "cap_b": 185, "score": 88.4},
    {"ticker": "AMAT", "name": "Applied Materials", "sector": "Semiconductors", "cap_b": 155, "score": 91.8},
    {"ticker": "LRCX", "name": "Lam Research Corp.", "sector": "Semiconductors", "cap_b": 105, "score": 90.1},
    {"ticker": "KLAC", "name": "KLA Corporation", "sector": "Semiconductors", "cap_b": 102, "score": 89.6},
    {"ticker": "SNPS", "name": "Synopsys Inc.", "sector": "Semiconductors", "cap_b": 82, "score": 92.4},
    {"ticker": "CDNS", "name": "Cadence Design Systems", "sector": "Semiconductors", "cap_b": 78, "score": 92.8},
    {"ticker": "SMCI", "name": "Super Micro Computer", "sector": "Semiconductors", "cap_b": 32, "score": 93.9},
    {"ticker": "ACLS", "name": "Axcelis Technologies", "sector": "Semiconductors", "cap_b": 5, "score": 90.6},
    # Software & Tech (Standard mode also includes AAPL & NVDA)
    {"ticker": "AAPL", "name": "Apple Inc.", "sector": "Software & Tech", "cap_b": 3450, "score": 83.5, "standard_only": True},
    {"ticker": "NVDA", "name": "NVIDIA Corp.", "sector": "Semiconductors", "cap_b": 3350, "score": 85.5, "standard_only": True},
    {"ticker": "ADBE", "name": "Adobe Inc.", "sector": "Software & Tech", "cap_b": 225, "score": 91.5},
    {"ticker": "CRM", "name": "Salesforce Inc.", "sector": "Software & Tech", "cap_b": 295, "score": 89.8},
    {"ticker": "NOW", "name": "ServiceNow Inc.", "sector": "Software & Tech", "cap_b": 205, "score": 92.1},
    {"ticker": "INTU", "name": "Intuit Inc.", "sector": "Software & Tech", "cap_b": 185, "score": 90.4},
    {"ticker": "SHOP", "name": "Shopify Inc.", "sector": "Software & Tech", "cap_b": 145, "score": 91.0},
    {"ticker": "ANET", "name": "Arista Networks", "sector": "Software & Tech", "cap_b": 130, "score": 94.2},
    # Healthcare & Biotech
    {"ticker": "ISRG", "name": "Intuitive Surgical", "sector": "Healthcare & Biotech", "cap_b": 190, "score": 94.6},
    {"ticker": "TMO", "name": "Thermo Fisher Scientific", "sector": "Healthcare & Biotech", "cap_b": 215, "score": 88.9},
    {"ticker": "DHR", "name": "Danaher Corp.", "sector": "Healthcare & Biotech", "cap_b": 175, "score": 89.5},
    {"ticker": "VRTX", "name": "Vertex Pharmaceuticals", "sector": "Healthcare & Biotech", "cap_b": 118, "score": 93.4},
    {"ticker": "REGN", "name": "Regeneron Pharma", "sector": "Healthcare & Biotech", "cap_b": 92, "score": 92.7},
    {"ticker": "IDXX", "name": "IDEXX Laboratories", "sector": "Healthcare & Biotech", "cap_b": 42, "score": 91.3},
    {"ticker": "HIMS", "name": "Hims & Hers Health", "sector": "Healthcare & Biotech", "cap_b": 8, "score": 96.1},
    # Clean Energy, Industrials & Materials
    {"ticker": "LIN", "name": "Linde plc", "sector": "Energy & Industrials", "cap_b": 220, "score": 89.0},
    {"ticker": "ETN", "name": "Eaton Corporation", "sector": "Energy & Industrials", "cap_b": 140, "score": 88.6},
    {"ticker": "FAST", "name": "Fastenal Company", "sector": "Energy & Industrials", "cap_b": 46, "score": 93.2},
    {"ticker": "FSLR", "name": "First Solar Inc.", "sector": "Energy & Industrials", "cap_b": 24, "score": 91.9},
    {"ticker": "ENPH", "name": "Enphase Energy", "sector": "Energy & Industrials", "cap_b": 14, "score": 90.4},
]


async def _alpaca_chart_bars(sym: str, tf: str) -> List[Dict[str, Any]]:
    if not ALPACA_API_KEY or not ALPACA_API_SECRET:
        return []
    now = datetime.datetime.now(datetime.timezone.utc)
    tf_map = {
        "1D": ("15Min", now - datetime.timedelta(days=5)),
        "5D": ("1Hour", now - datetime.timedelta(days=10)),
        "1M": ("1Day", now - datetime.timedelta(days=35)),
        "6M": ("1Day", now - datetime.timedelta(days=190)),
        "YTD": ("1Day", datetime.datetime(now.year, 1, 1, tzinfo=datetime.timezone.utc)),
        "1Y": ("1Day", now - datetime.timedelta(days=370)),
        "5Y": ("1Week", now - datetime.timedelta(days=1830)),
    }
    timeframe, start_dt = tf_map.get(tf, ("1Day", now - datetime.timedelta(days=370)))
    url = f"https://data.alpaca.markets/v2/stocks/{quote_plus(_alpaca_symbol(sym))}/bars"
    params = {
        "timeframe": timeframe,
        "start": start_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "limit": 1000,
        "adjustment": "split",
        "feed": "iex",
    }
    headers = {"APCA-API-KEY-ID": ALPACA_API_KEY, "APCA-API-SECRET-KEY": ALPACA_API_SECRET}
    try:
        resp = await _get_http_client().get(url, params=params, headers=headers, timeout=8.0)
        if resp.status_code != 200:
            return []
        raw_bars = resp.json().get("bars") or []
        if tf == "1D" and raw_bars:
            latest_day = str(raw_bars[-1].get("t") or "")[:10]
            day_bars = [b for b in raw_bars if str(b.get("t") or "").startswith(latest_day)]
            if len(day_bars) >= 2:
                raw_bars = day_bars
        out: List[Dict[str, Any]] = []
        for b in raw_bars:
            ts_raw = str(b.get("t") or "")
            if not ts_raw:
                continue
            if timeframe in ("1Day", "1Week"):
                t_str = ts_raw[:10]
            else:
                t_str = ts_raw[:16].replace("T", " ")
            c_val = round(float(b.get("c", 0)), 4)
            out.append({
                "t": t_str,
                "o": round(float(b.get("o", c_val)), 4),
                "h": round(float(b.get("h", c_val)), 4),
                "l": round(float(b.get("l", c_val)), 4),
                "c": c_val,
                "v": int(b.get("v", 0) or 0),
            })
        return out
    except Exception as exc:
        logger.warning("Alpaca chart bars failed for %s: %s", sym, exc)
        return []


def _alpaca_symbol(sym: str) -> str:
    """Convert Yahoo-style hyphenated class tickers (e.g. BRK-B) to Alpaca dot format (BRK.B)."""
    return sym.strip().upper().replace("-", ".")


async def _alpaca_batch_snapshots(tickers: List[str]) -> Dict[str, Dict[str, float]]:
    if not ALPACA_API_KEY or not ALPACA_API_SECRET or not tickers:
        return {}
    url = "https://data.alpaca.markets/v2/stocks/snapshots"
    headers = {"APCA-API-KEY-ID": ALPACA_API_KEY, "APCA-API-SECRET-KEY": ALPACA_API_SECRET}
    alpaca_to_orig: Dict[str, str] = {}
    for t in tickers:
        a_sym = _alpaca_symbol(t)
        if a_sym:
            alpaca_to_orig[a_sym] = t
    if not alpaca_to_orig:
        return {}
    out: Dict[str, Dict[str, float]] = {}
    try:
        resp = await _get_http_client().get(
            url,
            params={"symbols": ",".join(alpaca_to_orig.keys()), "feed": "iex"},
            headers=headers,
            timeout=8.0,
        )
        if resp.status_code != 200:
            logger.warning("Alpaca batch snapshots returned HTTP %s", resp.status_code)
            return {}
        data = resp.json() or {}
        for sym, snap in data.items():
            if not isinstance(snap, dict):
                continue
            daily = snap.get("dailyBar") or {}
            prev = snap.get("prevDailyBar") or {}
            latest = snap.get("latestTrade") or {}
            last_p = float(latest.get("p") or daily.get("c") or 0)
            prev_p = float(prev.get("c") or daily.get("o") or 0)
            if last_p > 0:
                chg_pct = ((last_p - prev_p) / prev_p * 100.0) if prev_p > 0 else 0.0
                orig_sym = alpaca_to_orig.get(sym, sym)
                out[orig_sym] = {"price": round(last_p, 2), "change_pct": round(chg_pct, 2)}
    except Exception as exc:
        logger.warning("Alpaca batch snapshots failed: %s", exc)
    return out


def _fetch_batch_live_quotes(tickers: List[str]) -> Dict[str, Dict[str, float]]:
    out: Dict[str, Dict[str, float]] = {}
    if not tickers:
        return out
    try:
        df = yf.download(tickers, period="5d", interval="1d", group_by="ticker", threads=True, progress=False)
        for sym in tickers:
            try:
                sub = df[sym] if len(tickers) > 1 and sym in df else df
                closes = sub["Close"].dropna()
                if len(closes) >= 2:
                    last_p = float(closes.iloc[-1])
                    prev_p = float(closes.iloc[-2])
                    chg_pct = ((last_p - prev_p) / prev_p * 100.0) if prev_p else 0.0
                    out[sym] = {"price": round(last_p, 2), "change_pct": round(chg_pct, 2)}
                elif len(closes) == 1:
                    out[sym] = {"price": round(float(closes.iloc[-1]), 2), "change_pct": 0.0}
            except Exception:
                continue
    except Exception as exc:
        logger.warning("Batch heatmap quote fetch failed: %s", exc)
    return out


@app.get("/api/market/heatmap")
async def get_market_heatmap(
    mode: str = Query("standard", pattern="^(standard|compliant)$"),
    policy: str = Query("STRICT", pattern="^(STRICT|STANDARD)$"),
):
    cache_key = f"{mode}|{policy}"
    now = time.time()
    cached = _HEATMAP_CACHE.get(cache_key)
    if cached and (now - cached["ts"] < _HEATMAP_CACHE_TTL):
        return cached["payload"]

    grouped: Dict[str, List[Dict[str, Any]]] = {}
    if mode == "standard":
        syms = [row["ticker"] for row in _STANDARD_MARKET_UNIVERSE]
        quotes = await _alpaca_batch_snapshots(syms)
        if not quotes:
            quotes = await asyncio.to_thread(_fetch_batch_live_quotes, syms)
        for row in _STANDARD_MARKET_UNIVERSE:
            q = quotes.get(row["ticker"]) or {}
            sec = row["sector"]
            grouped.setdefault(sec, []).append({
                "ticker": row["ticker"],
                "name": row["name"],
                "sector": sec,
                "market_cap_b": row["cap_b"],
                "price": q.get("price"),
                "change_pct": q.get("change_pct", 0.0),
                "score": None,
            })
    else:
        eligible = []
        for row in _COMPLIANT_MAP_UNIVERSE:
            sym = row["ticker"]
            if row.get("standard_only") and policy == "STRICT":
                continue
            if sym in PROHIBITED_SERVICES_REGISTRY:
                continue
            geo = GEOPOLITICAL_EXCLUSIONS.get(sym)
            if geo and (policy == "STRICT" or geo.get("mode") != "STRICT"):
                continue
            eligible.append(row)

        syms = [row["ticker"] for row in eligible]
        quotes = await _alpaca_batch_snapshots(syms)
        if not quotes:
            quotes = await asyncio.to_thread(_fetch_batch_live_quotes, syms)
        for row in eligible:
            sym = row["ticker"]
            q = quotes.get(sym) or {}
            sec = row["sector"]
            score = row["score"]
            cached_audit = get_cached_audit(sym)
            if cached_audit:
                cached_quote = get_cached_quote(sym, ttl_sec=86400 * 30) or {}
                merged = {**cached_quote, **cached_audit}
                if merged.get("market_cap_36m_usd"):
                    snap = _evaluate_holding_snapshot(merged, policy_mode=policy)
                    if snap["status"] == "NON_COMPLIANT":
                        continue
            grouped.setdefault(sec, []).append({
                "ticker": sym,
                "name": row["name"],
                "sector": sec,
                "market_cap_b": row["cap_b"],
                "price": q.get("price"),
                "change_pct": q.get("change_pct", 0.0),
                "score": score,
            })

    sectors_list = [
        {"sector": sec, "stocks": sorted(stocks, key=lambda x: x["market_cap_b"], reverse=True)}
        for sec, stocks in grouped.items()
        if stocks
    ]
    payload = {
        "mode": mode,
        "policy": policy,
        "sectors": sectors_list,
        "total_count": sum(len(s["stocks"]) for s in sectors_list),
    }
    _HEATMAP_CACHE[cache_key] = {"ts": now, "payload": payload}
    return payload


_NEWS_CACHE: Dict[str, Dict[str, Any]] = {}
_NEWS_CACHE_TTL = 600
_SEC_FORM_LABELS = {
    "8-K": "Current Report (Material Event)",
    "10-Q": "Quarterly Financial Report",
    "10-K": "Annual Financial Report",
    "6-K": "Foreign Issuer Current Report",
    "20-F": "Foreign Issuer Annual Report",
    "DEF 14A": "Proxy Statement",
    "4": "Insider Ownership Filing",
}


async def _fetch_sec_recent_filings(cik: str) -> List[Dict[str, Any]]:
    digits = re.sub(r"\D", "", str(cik or ""))
    if not digits:
        return []
    cik10 = digits.zfill(10)
    cik_int = str(int(digits))
    url = f"https://data.sec.gov/submissions/CIK{cik10}.json"
    items: List[Dict[str, Any]] = []
    try:
        resp = await _get_http_client().get(url, headers={"User-Agent": SEC_USER_AGENT}, timeout=8.0)
        if resp.status_code != 200:
            return []
        recent = ((resp.json().get("filings") or {}).get("recent")) or {}
        forms, dates, accessions = recent.get("form") or [], recent.get("filingDate") or [], recent.get("accessionNumber") or []
        docs, descs = recent.get("primaryDocument") or [], recent.get("primaryDocDescription") or []
        for i in range(min(len(forms), len(dates), len(accessions))):
            form = str(forms[i] or "").strip()
            if form not in _SEC_FORM_LABELS:
                continue
            fdate, acc = str(dates[i] or "").strip(), str(accessions[i] or "").strip()
            pdoc = str(docs[i] if i < len(docs) else "").strip()
            pdesc = str(descs[i] if i < len(descs) else "").strip()
            filing_url = (
                f"https://www.sec.gov/Archives/edgar/data/{cik_int}/{acc.replace('-', '')}/{pdoc}"
                if pdoc else f"https://www.sec.gov/cgi-bin/browse-edgar?action=getcompany&CIK={cik10}&type={quote_plus(form)}"
            )
            try:
                ts = datetime.datetime.strptime(fdate, "%Y-%m-%d").replace(tzinfo=datetime.timezone.utc).timestamp()
            except Exception:
                ts = 0.0
            items.append(_news_item("U.S. SEC EDGAR", f"SEC Form {form} — {pdesc or _SEC_FORM_LABELS[form]}", filing_url, fdate, ts, kind="sec", badge=f"SEC {form}"))
            if len(items) >= 6:
                break
    except Exception as exc:
        logger.warning("SEC filings fetch failed for CIK %s: %s", cik10, exc)
    return items


_CORP_SUFFIX_RE = re.compile(r"\b(Inc\.?|Corp\.?|Corporation|Ltd\.?|PLC|Co\.?|Holdings|Group|Class [A-Z]|Incorporated)\b", re.I)


def _clean_company_name(company_name: str) -> str:
    return _CORP_SUFFIX_RE.sub("", company_name or "").strip(" ,.-/")


def _news_item(source: str, title: str, url: str, pub_label: str, ts: float, kind: str = "rss", badge: str = "NEWS") -> Dict[str, Any]:
    return {"kind": kind, "badge": badge, "source": source, "title": title, "url": url, "published_label": pub_label, "published_ts": ts}


async def _fetch_google_news_rss(ticker: str, company_name: str) -> List[Dict[str, Any]]:
    clean_name = _clean_company_name(company_name)
    query = f'"{clean_name}" OR {ticker} stock' if len(clean_name) >= 3 else f"{ticker} stock"
    rss_url = f"https://news.google.com/rss/search?q={quote_plus(query)}&hl=en-US&gl=US&ceid=US:en"
    items: List[Dict[str, Any]] = []
    try:
        resp = await _get_http_client().get(rss_url, headers={"User-Agent": SEC_USER_AGENT}, timeout=8.0)
        if resp.status_code != 200:
            return []
        for el in ET.fromstring(resp.text).findall("./channel/item"):
            raw_title, link, pub_raw = (el.findtext("title") or "").strip(), (el.findtext("link") or "").strip(), (el.findtext("pubDate") or "").strip()
            source_el = el.find("source")
            source_name = (source_el.text or "").strip() if source_el is not None and source_el.text else "News Publisher"
            if not raw_title or not link:
                continue
            headline = raw_title[: -(len(source_name) + 3)].strip() if source_name and raw_title.endswith(f" - {source_name}") else raw_title
            ts, pub_label = 0.0, "Recent"
            if pub_raw:
                try:
                    dt = parsedate_to_datetime(pub_raw)
                    dt = dt.replace(tzinfo=datetime.timezone.utc) if dt.tzinfo is None else dt
                    ts, pub_label = dt.timestamp(), dt.strftime("%b %d")
                except Exception:
                    pass
            items.append(_news_item(source_name, headline, link, pub_label, ts))
            if len(items) >= 8:
                break
    except Exception as exc:
        logger.warning("Google News RSS fetch failed for %s: %s", ticker, exc)
    return items


async def _fetch_finnhub_company_news(ticker: str, company_name: str = "") -> List[Dict[str, Any]]:
    if not FINNHUB_API_KEY:
        return []
    today = datetime.date.today()
    name_tokens = [w.lower() for w in re.split(r"\s+", _clean_company_name(company_name)) if len(w) >= 3][:2]
    sym_pat = re.compile(rf"\b{re.escape(ticker)}\b", re.I)
    items: List[Dict[str, Any]] = []
    try:
        resp = await _get_http_client().get(
            "https://finnhub.io/api/v1/company-news",
            params={"symbol": ticker, "from": (today - datetime.timedelta(days=21)).isoformat(), "to": today.isoformat(), "token": FINNHUB_API_KEY},
            timeout=8.0,
        )
        if resp.status_code != 200:
            return []
        for r in (resp.json() or []):
            headline, link = str(r.get("headline") or "").strip(), str(r.get("url") or "").strip()
            if not headline or not link:
                continue
            blob = f"{headline} {str(r.get('summary') or '').strip()}"
            if not (sym_pat.search(blob) or (name_tokens and any(tok in blob.lower() for tok in name_tokens))):
                continue
            ts = float(r.get("datetime") or 0.0)
            pub_label = datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime("%b %d") if ts > 0 else "Recent"
            items.append(_news_item(str(r.get("source") or "Finnhub").strip(), headline, link, pub_label, ts))
            if len(items) >= 8:
                break
    except Exception as exc:
        logger.warning("Finnhub news fetch failed for %s: %s", ticker, exc)
    return items


async def _fetch_marketaux_news(ticker: str) -> List[Dict[str, Any]]:
    if not MARKETAUX_API_KEY:
        return []
    items: List[Dict[str, Any]] = []
    try:
        resp = await _get_http_client().get(
            "https://api.marketaux.com/v1/news/all",
            params={"symbols": ticker, "filter_entities": "true", "language": "en", "limit": 8, "api_token": MARKETAUX_API_KEY},
            timeout=8.0,
        )
        if resp.status_code != 200:
            return []
        for r in ((resp.json() or {}).get("data") or []):
            headline, link = str(r.get("title") or "").strip(), str(r.get("url") or "").strip()
            if not headline or not link:
                continue
            ts, pub_label, pub_raw = 0.0, "Recent", str(r.get("published_at") or "").strip()
            if pub_raw:
                try:
                    dt = datetime.datetime.fromisoformat(pub_raw.replace("Z", "+00:00"))
                    ts, pub_label = dt.timestamp(), dt.strftime("%b %d")
                except Exception:
                    pass
            items.append(_news_item(str(r.get("source") or "Marketaux").strip(), headline, link, pub_label, ts))
    except Exception as exc:
        logger.warning("Marketaux news fetch failed for %s: %s", ticker, exc)
    return items


async def _fetch_gdelt_news(ticker: str, company_name: str) -> List[Dict[str, Any]]:
    clean_name = _clean_company_name(company_name)
    q = f'"{clean_name}" sourcelang:eng' if len(clean_name) >= 3 else f"{ticker} stock sourcelang:eng"
    items: List[Dict[str, Any]] = []
    try:
        resp = await _get_http_client().get(
            "https://api.gdeltproject.org/api/v2/doc/doc",
            params={"query": q, "mode": "ArtList", "maxrecords": 8, "format": "json", "sort": "DateDesc"},
            headers={"User-Agent": SEC_USER_AGENT},
            timeout=8.0,
        )
        if resp.status_code != 200:
            return []
        for r in ((resp.json() or {}).get("articles") or []):
            headline, link = str(r.get("title") or "").strip(), str(r.get("url") or "").strip()
            if not headline or not link:
                continue
            ts, pub_label, seen = 0.0, "Recent", str(r.get("seendate") or "").strip()
            if seen:
                try:
                    dt = datetime.datetime.strptime(seen[:15], "%Y%m%dT%H%M%S").replace(tzinfo=datetime.timezone.utc)
                    ts, pub_label = dt.timestamp(), dt.strftime("%b %d")
                except Exception:
                    pass
            items.append(_news_item(str(r.get("domain") or "GDELT").strip(), headline, link, pub_label, ts))
    except Exception as exc:
        logger.warning("GDELT news fetch failed for %s: %s", ticker, exc)
    return items


@app.get("/api/stock/{ticker}/news")
async def get_stock_news(
    ticker: str,
    name: str = Query(""),
    cik: str = Query(""),
):
    sym = re.sub(r"[^A-Z0-9.\-]", "", (ticker or "").upper())
    if not sym:
        raise HTTPException(status_code=400, detail="Invalid ticker symbol.")
    cache_key = f"{sym}|{cik}"
    now = time.time()
    cached = _NEWS_CACHE.get(cache_key)
    if cached and (now - cached["ts"] < _NEWS_CACHE_TTL):
        return cached["payload"]

    async def _get_news_provider() -> tuple[List[Dict[str, Any]], str]:
        if FINNHUB_API_KEY:
            rows = await _fetch_finnhub_company_news(sym, name)
            if rows:
                return rows, "Finnhub Company News API"
        if MARKETAUX_API_KEY:
            rows = await _fetch_marketaux_news(sym)
            if rows:
                return rows, "Marketaux Financial News API"
        rows = await _fetch_gdelt_news(sym, name)
        if rows:
            return rows, "GDELT 2.0 Open News Metadata"
        rows = await _fetch_google_news_rss(sym, name)
        return rows, "Public RSS Metadata"

    sec_items, (news_items, news_src) = await asyncio.gather(
        _fetch_sec_recent_filings(cik),
        _get_news_provider(),
    )
    combined = sorted(sec_items + news_items, key=lambda x: x.get("published_ts", 0.0), reverse=True)
    payload = {
        "ticker": sym,
        "items": combined,
        "sources": ["U.S. SEC EDGAR (Public Domain)", news_src],
        "legal_notice": f"Filings via U.S. SEC EDGAR (public domain); headlines & outbound links via {news_src}. All articles remain the property of their respective publishers.",
    }
    if len(_NEWS_CACHE) >= 500:
        oldest_nk = min(_NEWS_CACHE, key=lambda k: _NEWS_CACHE[k]["ts"])
        _NEWS_CACHE.pop(oldest_nk, None)
    _NEWS_CACHE[cache_key] = {"ts": now, "payload": payload}
    return payload


@app.get("/api/whitepaper/pdf")
async def serve_whitepaper_pdf(download: bool = Query(False)):
    if not os.path.isfile(WHITEPAPER_PDF_PATH):
        raise HTTPException(status_code=404, detail="Whitepaper PDF not found on server.")
    cache_hdr = {"Cache-Control": "public, max-age=86400"}
    if download:
        return FileResponse(WHITEPAPER_PDF_PATH, media_type="application/pdf", filename="AuditMAL_Whitepaper_v2.0.pdf", headers=cache_hdr)
    return FileResponse(WHITEPAPER_PDF_PATH, media_type="application/pdf", headers={**cache_hdr, "Content-Disposition": 'inline; filename="AuditMAL_Whitepaper_v2.0.pdf"'})


FAVICON_SVG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "favicon.svg")
_HTML_ETAG = f'"{hashlib.sha256(HTML_PAGE.encode("utf-8")).hexdigest()[:16]}"'


@app.get("/favicon.svg")
@app.get("/favicon.ico")
async def serve_favicon():
    if not os.path.isfile(FAVICON_SVG_PATH):
        raise HTTPException(status_code=404, detail="Favicon not found.")
    return FileResponse(FAVICON_SVG_PATH, media_type="image/svg+xml", headers={"Cache-Control": "public, max-age=86400"})


@app.get("/", response_class=HTMLResponse)
@app.get("/stock/{ticker}", response_class=HTMLResponse)
@app.get("/privacy", response_class=HTMLResponse)
@app.get("/terms", response_class=HTMLResponse)
async def serve_app(request: Request, ticker: Optional[str] = None):
    if request.headers.get("if-none-match") == _HTML_ETAG:
        return Response(status_code=304, headers={"ETag": _HTML_ETAG, "Cache-Control": "no-cache"})
    return HTMLResponse(content=HTML_PAGE, headers={"ETag": _HTML_ETAG, "Cache-Control": "no-cache"})


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)