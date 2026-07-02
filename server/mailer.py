"""One-time code delivery by email or printed to console."""
import smtplib
from email.message import EmailMessage
from pathlib import Path
from flask import current_app

def _console_deliver(to_address: str, code: str, ttl_seconds: int) -> None:
    minutes = max(1, ttl_seconds // 60)
    line = f"[MFA] code for {to_address}: {code} (valid ~{minutes} min)"
    print("\n" + "=" * 60)
    print(line)
    print("=" * 60 + "\n", flush=True)
    outbox = Path(current_app.config["DATABASE"]).parent / "outbox.log"
    with outbox.open("a", encoding="utf-8") as fh: fh.write(line + "\n")

def _smtp_deliver(to_address: str, code: str, ttl_seconds: int) -> None:
    cfg = current_app.config
    minutes = max(1, ttl_seconds // 60)
    msg = EmailMessage()
    msg["Subject"] = "Your verification code"
    msg["From"] = cfg["MAIL_FROM"]
    msg["To"] = to_address
    msg.set_content(f"Your one-time verification code is: {code}\n\nIt expires in about {minutes} minute(s). If you did not try to sign in, you can ignore this message.")
    with smtplib.SMTP(cfg["SMTP_HOST"], cfg["SMTP_PORT"], timeout=15) as smtp:
        if cfg["SMTP_USE_TLS"]: smtp.starttls()
        if cfg["SMTP_USER"]: smtp.login(cfg["SMTP_USER"], cfg["SMTP_PASSWORD"])
        smtp.send_message(msg)

def send_code(to_address: str, code: str, ttl_seconds: int) -> str:
    if current_app.config["SMTP_HOST"]:
        _smtp_deliver(to_address, code, ttl_seconds)
        return "email"
    _console_deliver(to_address, code, ttl_seconds)
    return "console"
