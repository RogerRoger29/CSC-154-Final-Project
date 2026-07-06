"""MFA routes: register, login, verify, and dashboard."""
import re, secrets, sqlite3
from functools import wraps
from flask import Blueprint, current_app, flash, redirect, render_template, request, session, url_for
from . import auth, database as db
from .mailer import send_code
bp = Blueprint("main", __name__)

@bp.before_app_request
def _csrf_protect():
    if "_csrf_token" not in session: session["_csrf_token"] = secrets.token_hex(32)
    if request.method in ("GET", "HEAD", "OPTIONS"): return
    token = session.get("_csrf_token", "")
    submitted = (request.form.get("_csrf_token") or "").strip()
    if not secrets.compare_digest(token, submitted):
        flash("Invalid form submission. Please try again.", "error")
        if request.endpoint == "main.register": return render_template("register.html")
        if request.endpoint == "main.verify": return redirect(url_for("main.login"))
        return redirect(url_for("main.login"))

def _client_ip() -> str: return request.remote_addr or "unknown"

def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("authenticated"):
            flash("Please log in to continue.", "error")
            return redirect(url_for("main.login"))
        return view(*args, **kwargs)
    return wrapped

@bp.route("/")
def index():
    if session.get("authenticated"): return redirect(url_for("main.dashboard"))
    return redirect(url_for("main.login"))

@bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        email = (request.form.get("email") or "").strip()
        phone = (request.form.get("phone") or "").strip() or None
        password = request.form.get("password") or ""
        if not username or not email or not password:
            flash("Username, email, and password are all required.", "error")
        elif not re.match(r"^[A-Za-z0-9_.-]{3,64}$", username):
            flash("Username must be 3-64 characters (letters, numbers, . _ -).", "error")
        elif not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
            flash("Please enter a valid email address.", "error")
        elif len(password) < 8:
            flash("Password must be at least 8 characters.", "error")
        elif db.get_user_by_username(username) is not None:
            flash("That username is not available.", "error")
        else:
            pw_hash = auth.hash_password(password)
            try:
                db.create_user(username, pw_hash, email, phone)
            except sqlite3.IntegrityError:
                flash("That username is not available.", "error")
                return render_template("register.html")
            except sqlite3.Error:
                flash("Something went wrong. Please try again.", "error")
                return render_template("register.html")
            db.audit("register", username=username, ip=_client_ip())
            flash("Account created. You can now log in.", "success")
            return redirect(url_for("main.login"))
    return render_template("register.html")

@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        cfg = current_app.config
        user = db.get_user_by_username(username)

        if user is not None and auth.is_locked(user["locked_until"]):
            db.audit("login_blocked_locked", username=username, ip=_client_ip())
            flash("Account temporarily locked due to failed attempts. "
                  "Try again later.", "error")
            return render_template("login.html")

        if user is not None and auth.verify_password(password, user["password_hash"]):
            reissues = session.get("code_reissues", 0)
            if reissues >= cfg.get("MAX_CODE_REISSUES", 3):
                db.audit("otp_rate_limited", username=username, ip=_client_ip())
                flash("Too many code requests. Wait a moment and try again.", "error")
                return render_template("login.html")
            db.set_failed_attempts(user["id"], 0, None)
            code = auth.generate_code(cfg["OTP_LENGTH"])
            code_hash = auth.hash_code(code)
            expires_at = auth.expiry_timestamp(cfg["OTP_TTL_SECONDS"])
            db.store_code(user["id"], code_hash, expires_at)
            try:
                channel = send_code(user["email"], code, cfg["OTP_TTL_SECONDS"])
            except Exception:
                current_app.logger.exception("Failed to deliver code to %s", user["email"])
                db.audit("otp_delivery_failed", username=username, ip=_client_ip())
                flash("Could not send the verification code. Check your email address and try again.", "error")
                return render_template("login.html")
            db.audit("otp_sent", username=username, detail=f"via {channel}", ip=_client_ip())
            session.clear()
            session["_csrf_token"] = secrets.token_hex(32)
            session["pending_user_id"] = user["id"]
            session["pending_username"] = user["username"]
            session["code_reissues"] = reissues + 1
            flash(f"A verification code was sent to your email ({channel} mode).", "success")
            return redirect(url_for("main.verify"))
        if user is not None:
            attempts = user["failed_attempts"] + 1
            locked = None
            if attempts >= cfg["MAX_LOGIN_ATTEMPTS"]:
                locked = auth.lock_until(cfg["LOCKOUT_SECONDS"])
                db.audit("account_locked", username=username, ip=_client_ip())
            db.set_failed_attempts(user["id"], attempts, locked)
        else:
            auth.verify_password(password, "$2b$12$0000000000000000000000000000000000000000000000000000000")
        db.audit("login_failed", username=username, ip=_client_ip())
        flash("Invalid username or password.", "error")
    return render_template("login.html")

@bp.route("/verify", methods=["GET", "POST"])
def verify():
    pending_id = session.get("pending_user_id")
    if not pending_id:
        flash("Start by logging in with your username and password.", "error")
        return redirect(url_for("main.login"))
    username = session.get("pending_username")
    cfg = current_app.config
    if request.method == "POST":
        submitted = (request.form.get("code") or "").strip()
        record = db.get_active_code(pending_id)
        if record is None:
            session.clear(); flash("No active code. Please log in again.", "error")
            return redirect(url_for("main.login"))
        if auth.is_expired(record["expires_at"]):
            db.consume_code(record["id"]); db.audit("otp_expired", username=username, ip=_client_ip())
            session.clear()
            flash("That code has expired. Please log in again to get a new one.", "error")
            return redirect(url_for("main.login"))
        if record["attempts"] >= cfg["MAX_OTP_ATTEMPTS"]:
            db.consume_code(record["id"]); db.audit("otp_attempts_exceeded", username=username, ip=_client_ip())
            session.clear()
            flash("Too many incorrect codes. Please log in again.", "error")
            return redirect(url_for("main.login"))
        if auth.verify_code(submitted, record["code_hash"]):
            db.consume_code(record["id"]); db.audit("login_success", username=username, ip=_client_ip())
            session.clear()
            session["authenticated"] = True
            session["user_id"] = pending_id; session["username"] = username
            flash("Authentication successful. Welcome!", "success")
            return redirect(url_for("main.dashboard"))
        db.bump_code_attempts(record["id"]); db.audit("otp_failed", username=username, ip=_client_ip())
        remaining = cfg["MAX_OTP_ATTEMPTS"] - (record["attempts"] + 1)
        flash(f"Incorrect code. Attempts remaining: {remaining}.", "error")
    return render_template("verify.html", username=username)

@bp.route("/dashboard")
@login_required
def dashboard(): return render_template("dashboard.html", username=session.get("username"))

@bp.route("/logout", methods=["POST"])
def logout():
    if session.get("username"): db.audit("logout", username=session.get("username"), ip=_client_ip())
    session.clear(); flash("You have been logged out.", "success")
    return redirect(url_for("main.login"))
