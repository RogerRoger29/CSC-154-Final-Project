"""Verify SQL injection resistance with parameterized queries."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from server import create_app
from server import auth, database as db
from config import Config


class _TestConfig(Config):
    DATABASE = str(Path(__file__).resolve().parent.parent / "instance" / "test_sqli.sqlite3")


def _fresh_app():
    dbfile = Path(_TestConfig.DATABASE)
    if dbfile.exists():
        dbfile.unlink()
    app = create_app(_TestConfig)
    return app


PAYLOADS = [
    "' OR '1'='1",
    "'; DROP TABLE users;--",
    "admin'--",
    "' UNION SELECT username, password_hash, 1,1,1,1,1,1 FROM users--",
]


def test_injection_login_is_rejected():
    """Injection payloads used as a username must not authenticate anyone."""
    app = _fresh_app()
    with app.app_context():
        db.create_user("alice", auth.hash_password("correct horse"), "a@x.test", None)

        for payload in PAYLOADS:
            user = db.get_user_by_username(payload)
            assert user is None, f"Payload matched a row: {payload!r}"


def test_injection_does_not_drop_table():
    """A DROP TABLE payload must be treated as data; the table survives."""
    app = _fresh_app()
    with app.app_context():
        db.create_user("bob", auth.hash_password("pw12345678"), "b@x.test", None)
        db.get_user_by_username("'; DROP TABLE users;--")
        assert db.get_user_by_username("bob") is not None


def test_injection_payload_can_be_a_literal_username():
    """Payload can be stored as a literal username without affecting queries."""
    app = _fresh_app()
    with app.app_context():
        weird = "' OR '1'='1"
        db.create_user(weird, auth.hash_password("pw12345678"), "c@x.test", None)
        row = db.get_user_by_username(weird)
        assert row is not None and row["username"] == weird


def _run_as_script():
    app = _fresh_app()
    with app.app_context():
        db.create_user("alice", auth.hash_password("correct horse"), "a@x.test", None)
        print("Testing SQL injection payloads:\n")
        for payload in PAYLOADS:
            user = db.get_user_by_username(payload)
            if user:
                print(f"  VULNERABLE: {payload!r}")
            else:
                print(f"  blocked: {payload!r}")
        print("\nusers table still exists after DROP payload:",
              db.get_user_by_username("alice") is not None)


if __name__ == "__main__":
    _run_as_script()
