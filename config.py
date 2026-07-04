"""App configuration from environment variables."""
import os
from pathlib import Path
from dotenv import load_dotenv
BASE_DIR = Path(__file__).resolve().parent
INSTANCE_DIR = BASE_DIR / "instance"
INSTANCE_DIR.mkdir(exist_ok=True)
load_dotenv(BASE_DIR / ".env")

def _int(name: str, default: int) -> int:
    try: return int(os.environ.get(name, default))
    except (TypeError, ValueError): return default

class Config:
    DATABASE = str(INSTANCE_DIR / "mfa.sqlite3")
    @staticmethod
    def _load_secret_key() -> str:
        key = os.environ.get("SECRET_KEY")
        if key: return key
        kf = INSTANCE_DIR / "secret_key"
        if kf.exists(): return kf.read_text().strip()
        key = os.urandom(32).hex()
        kf.write_text(key)
        return key
    SECRET_KEY = _load_secret_key()
    OTP_LENGTH = _int("OTP_LENGTH", 6)
    OTP_TTL_SECONDS = _int("OTP_TTL_SECONDS", 120)
    MAX_LOGIN_ATTEMPTS = _int("MAX_LOGIN_ATTEMPTS", 5)
    LOCKOUT_SECONDS = _int("LOCKOUT_SECONDS", 300)
    MAX_OTP_ATTEMPTS = _int("MAX_OTP_ATTEMPTS", 5)
    MAX_CODE_REISSUES = _int("MAX_CODE_REISSUES", 3)
    SMTP_HOST = os.environ.get("SMTP_HOST", "").strip()
    SMTP_PORT = _int("SMTP_PORT", 587)
    SMTP_USE_TLS = os.environ.get("SMTP_USE_TLS", "1") == "1"
    SMTP_USER = os.environ.get("SMTP_USER", "").strip()
    SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")
    MAIL_FROM = os.environ.get("MAIL_FROM", "CSC154 MFA <no-reply@example.com>")
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = True
