"""MFA routes: register, login, verify, and dashboard."""
import re, sqlite3
from functools import wraps
from flask import Blueprint, flash, redirect, render_template, request, session, url_for
from . import auth, database as db
bp = Blueprint("main", __name__)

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
            db.create_user(username, pw_hash, email, phone)
            flash("Account created. You can now log in.", "success")
            return redirect(url_for("main.login"))
    return render_template("register.html")
