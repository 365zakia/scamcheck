from flask import Flask


def register_routes(app: Flask) -> None:
    """Register application routes/blueprints."""
    from app.routes.main import main_bp

    app.register_blueprint(main_bp)

