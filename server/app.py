"""Flask application factory."""
from flask import Flask
from config import Config
from . import database

def create_app(config_object: type = Config) -> Flask:
    app = Flask(__name__, template_folder="../templates", static_folder="../static")
    app.config.from_object(config_object)
    with app.app_context(): database.init_db()
    app.teardown_appcontext(database.close_db)
    from .routes import bp
    app.register_blueprint(bp)
    return app
