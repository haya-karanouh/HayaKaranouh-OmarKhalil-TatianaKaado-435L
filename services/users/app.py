"""Flask application for the users service."""

import os

from flask import Flask

from common.db import init_db
from common.sprint2_http import register_sprint2_errors
from services.users.rate_limit import LoginRateLimiter
from services.users.routes import blueprint


def create_app(config=None):
    app = Flask(__name__)
    import common.models  # noqa: F401

    app.config.from_mapping(
        USERS_LOGIN_LIMIT=int(os.getenv("USERS_LOGIN_LIMIT", "30")),
        USERS_LOGIN_WINDOW=int(os.getenv("USERS_LOGIN_WINDOW", "60")),
    )
    app.config.update(config or {})
    app.extensions["login_limiter"] = LoginRateLimiter(
        app.config["USERS_LOGIN_LIMIT"], app.config["USERS_LOGIN_WINDOW"],
    )
    init_db(app)
    register_sprint2_errors(app)
    app.register_blueprint(blueprint)
    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001)
