"""Password hashing, OTP generation, and lockout helpers."""
import secrets
from datetime import datetime, timedelta, timezone
import bcrypt

def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")

def verify_password(password: str, password_hash: str) -> bool:
    try: return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except (ValueError, TypeError): return False

def generate_code(length: int) -> str:
    upper = 10 ** length
    return str(secrets.randbelow(upper)).zfill(length)

def hash_code(code: str) -> str:
    return bcrypt.hashpw(code.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")

def verify_code(code: str, code_hash: str) -> bool:
    try: return bcrypt.checkpw(code.encode("utf-8"), code_hash.encode("utf-8"))
    except (ValueError, TypeError): return False

def expiry_timestamp(ttl_seconds: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)).isoformat()

def is_expired(expires_at_iso: str) -> bool:
    try: expires = datetime.fromisoformat(expires_at_iso)
    except ValueError: return True
    if expires.tzinfo is None: expires = expires.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc) >= expires

def lock_until(seconds: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat()

def is_locked(locked_until_iso: str | None) -> bool:
    if not locked_until_iso: return False
    try: until = datetime.fromisoformat(locked_until_iso)
    except ValueError: return False
    if until.tzinfo is None: until = until.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc) < until
