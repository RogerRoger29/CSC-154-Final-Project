# CSC154 - Multi-Factor Authentication Project

A Flask web app that implements two-factor authentication. Users register with a username, email, and password. Logging in requires both the password (factor 1) and a one-time verification code sent to their email (factor 2).

## What it does

- Registration with bcrypt password hashing
- Login with password verification
- One-time code generated and delivered by email (or printed to the console if no SMTP is set up)
- Code verification with expiry and attempt limits
- Account lockout after repeated failed passwords
- Audit logging of security events
- HTTPS support with a self-signed certificate

## Project structure

- `app.py` - starts the server
- `config.py` - settings loaded from `.env`
- `server/` - Flask app factory, routes, auth, database, mailer
- `templates/` - HTML pages (Jinja2)
- `static/style.css` - dark theme stylesheet
- `scripts/` - database init and TLS cert generation
- `tests/` - end-to-end flow test and SQL injection test

## Setup

Requires Python 3.10 or newer.

1. Create a virtual environment and activate it:
   ```
   python -m venv .venv
   .venv\Scripts\activate
   ```

2. Install dependencies:
   ```
   pip install -r requirements.txt
   ```

3. Copy `.env.example` to `.env` and set a secret key:
   ```
   copy .env.example .env
   ```
   Generate a key: `python -c "import secrets; print(secrets.token_hex(32))"` and paste it as `SECRET_KEY` in `.env`.

4. Initialize the database:
   ```
   python scripts/init_db.py --reset
   ```

## Running the app

HTTP (quick start):
```
python app.py
```
Open http://127.0.0.1:5000

HTTPS:
```
python scripts/make_cert.py
python app.py --tls
```
Open https://127.0.0.1:5000 (browser will warn about the self-signed cert, click through to proceed).

## Getting the verification code

By default the app runs in console mode. The one-time code is printed in the terminal where the server is running. To send real emails instead, fill in the `SMTP_*` settings in `.env` (works with Gmail app passwords, Mailtrap, etc.).

## Using the app

1. Go to `/register` and create an account
2. Log in at `/login` with your username and password
3. Check the server terminal for the verification code
4. Enter the code on the verify page
5. You'll see the dashboard if both factors pass

## Running the tests

```
python tests/test_flow.py
python tests/test_sql_injection.py
```

## References

- Flask (https://flask.palletsprojects.com/)
- bcrypt (https://pypi.org/project/bcrypt/)
- python-dotenv (https://pypi.org/project/python-dotenv/)
- cryptography (https://pypi.org/project/cryptography/)
