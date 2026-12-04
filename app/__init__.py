from flask import Flask


def create_app(config_object: str = "config.DevelopmentConfig") -> Flask:
    """Application factory for ScamCheck."""
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(config_object)

    # Persisted scan history (HEAD).
    from app.database import init_db

    init_db(app)

    # Register application routes/blueprints.
    from app.routes import register_routes

    register_routes(app)

    return app
