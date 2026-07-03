"""End-to-end test of the MFA flow."""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config import Config
from server import create_app


class _TestConfig(Config):
    DATABASE = str(Path(__file__).resolve().parent.parent / "instance" / "test_flow.sqlite3")
    OTP_TTL_SECONDS = 120
    SMTP_HOST = ""            # force console delivery
    SECRET_KEY = "test-secret"


def _reset():
    for name in ("test_flow.sqlite3", "outbox.log"):
        p = Path(_TestConfig.DATABASE).parent / name
        if p.exists():
            p.unlink()


def _latest_code() -> str:
    outbox = Path(_TestConfig.DATABASE).parent / "outbox.log"
    text = outbox.read_text(encoding="utf-8")
    return re.findall(r": (\d+) \(", text)[-1]


def main() -> None:
    _reset()
    app = create_app(_TestConfig)
    client = app.test_client()
    ok = []

    # 1. Register
    r = client.post("/register", data={
        "username": "nick", "email": "nick@test.local",
        "phone": "+15550001111", "password": "supersecret1"},
        follow_redirects=True)
    ok.append(("register", b"log in" in r.data.lower()))

    # 2. Wrong password rejected
    r = client.post("/login", data={"username": "nick", "password": "wrong"},
                    follow_redirects=True)
    ok.append(("wrong password rejected", b"invalid username or password" in r.data.lower()))

    # 3. Correct password, code issued
    r = client.post("/login", data={"username": "nick", "password": "supersecret1"},
                    follow_redirects=True)
    ok.append(("password ok -> verify step", b"step 2 of 2" in r.data.lower()))
    code = _latest_code()

    # 4. Wrong code rejected
    wrong_code = "000000" if code != "000000" else "111111"
    r = client.post("/verify", data={"code": wrong_code},
                    follow_redirects=True)
    ok.append(("wrong code rejected", b"incorrect code" in r.data.lower()))

    # 5. Correct code, dashboard
    r = client.post("/verify", data={"code": code}, follow_redirects=True)
    ok.append(("correct code -> dashboard", b"protected resource" in r.data.lower()))

    # 6. Dashboard requires auth (fresh client is blocked)
    fresh = app.test_client()
    r = fresh.get("/dashboard", follow_redirects=True)
    ok.append(("dashboard blocked when unauthenticated", b"please log in" in r.data.lower()))

    # 7. Expired code rejected
    class _Expired(_TestConfig):
        OTP_TTL_SECONDS = -1        # already expired the instant it is issued
    _reset()
    app2 = create_app(_Expired)
    c2 = app2.test_client()
    c2.post("/register", data={"username": "e", "email": "e@t.local",
                               "password": "supersecret1"}, follow_redirects=True)
    c2.post("/login", data={"username": "e", "password": "supersecret1"},
            follow_redirects=True)
    code2 = _latest_code()
    r = c2.post("/verify", data={"code": code2}, follow_redirects=True)
    ok.append(("expired code rejected", b"expired" in r.data.lower()))

    print("\nEnd-to-end MFA flow results:")
    all_pass = True
    for name, passed in ok:
        print(f"  [{'PASS' if passed else 'FAIL'}] {name}")
        all_pass = all_pass and passed
    print("\n" + ("ALL CHECKS PASSED" if all_pass else "SOME CHECKS FAILED"))
    sys.exit(0 if all_pass else 1)


if __name__ == "__main__":
    main()
