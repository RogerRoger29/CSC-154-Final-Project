"""Flask application factory."""
import logging
from flask import Flask
from config import Config
from . import database

def create_app(config_object: type = Config) -> Flask:
    app = Flask(__name__, template_folder="../templates", static_folder="../static")
    app.config.from_object(config_object)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    with app.app_context(): database.init_db()
    app.teardown_appcontext(database.close_db)
    from .routes import bp
    app.register_blueprint(bp)
    @app.errorhandler(404)
    def not_found(_e): return "<h1>404 - Page not found</h1>", 404
    @app.errorhandler(500)
    def server_error(_e): return "<h1>500 - Internal server error</h1>", 500
    return app
