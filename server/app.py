"""Flask application factory."""
from flask import Flask
from config import Config

def create_app(config_object: type = Config) -> Flask:
    app = Flask(__name__, template_folder="../templates", static_folder="../static")
    app.config.from_object(config_object)
    return app
