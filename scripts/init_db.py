"""Create or reset the SQLite database."""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config import Config
from server import create_app
from server import database


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--reset", action="store_true",
                        help="Delete the existing database first.")
    args = parser.parse_args()

    db_path = Path(Config.DATABASE)
    if args.reset and db_path.exists():
        db_path.unlink()
        print(f"Deleted {db_path}")

    app = create_app()
    with app.app_context():
        database.init_db()
    print(f"Database ready at {db_path}")


if __name__ == "__main__":
    main()
