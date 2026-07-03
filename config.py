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
    SECRET_KEY = os.environ.get("SECRET_KEY") or os.urandom(32).hex()
    OTP_LENGTH = _int("OTP_LENGTH", 6)
    OTP_TTL_SECONDS = _int("OTP_TTL_SECONDS", 120)
    MAX_LOGIN_ATTEMPTS = _int("MAX_LOGIN_ATTEMPTS", 5)
    LOCKOUT_SECONDS = _int("LOCKOUT_SECONDS", 300)
    MAX_OTP_ATTEMPTS = _int("MAX_OTP_ATTEMPTS", 5)
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
