"""Run the MFA authentication server.

Usage:
    python app.py           # HTTP on http://127.0.0.1:5000
    python app.py --tls     # HTTPS on https://127.0.0.1:5000
"""
import argparse
from pathlib import Path

from server import create_app

BASE_DIR = Path(__file__).resolve().parent


def main() -> None:
    parser = argparse.ArgumentParser(description="CSC154 MFA server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--tls", action="store_true",
                        help="Serve over HTTPS using certs/cert.pem + certs/key.pem")
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args()

    app = create_app()

    ssl_context = None
    if args.tls:
        cert = BASE_DIR / "certs" / "cert.pem"
        key = BASE_DIR / "certs" / "key.pem"
        if not cert.exists() or not key.exists():
            raise SystemExit(
                "TLS requested but certs/cert.pem or certs/key.pem is missing.\n"
                "Generate them with:  python scripts/make_cert.py"
            )
        ssl_context = (str(cert), str(key))
        # Only mark cookies 'Secure' when we are actually on HTTPS.
        app.config["SESSION_COOKIE_SECURE"] = True

    scheme = "https" if ssl_context else "http"
    print(f"Serving on {scheme}://{args.host}:{args.port}")
    app.run(host=args.host, port=args.port, debug=args.debug, ssl_context=ssl_context)


if __name__ == "__main__":
    main()
