import os

from app import create_app


# ``create_app()`` selects DevelopmentConfig unless FLASK_ENV=production.
# Debug stays off unless the chosen config enables it (development only) or
# FLASK_DEBUG explicitly enables it -- never silently in production.
app = create_app()


if __name__ == "__main__":
    debug = app.config.get("DEBUG", False)
    flask_debug = os.getenv("FLASK_DEBUG", "").strip().lower()
    if flask_debug in {"1", "true", "yes", "on"} and not app.config.get("TESTING"):
        # Explicit opt-in only; honoured in development, ignored when the
        # app is running under the production config.
        debug = debug or os.getenv("FLASK_ENV", "").strip().lower() != "production"
    host = os.getenv("HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "5000"))
    app.run(host=host, port=port, debug=bool(debug))
