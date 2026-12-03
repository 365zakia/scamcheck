from flask import Flask


def create_app(config_object: str = "config.DevelopmentConfig") -> Flask:
    """Application factory for ScamCheck."""
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(config_object)

    # Blueprints/routes will be registered in later development stages.
    from app.routes import register_routes

    register_routes(app)

    return app
