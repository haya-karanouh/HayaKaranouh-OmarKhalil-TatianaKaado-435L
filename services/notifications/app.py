"""Flask application for the notifications service."""

import logging
import os

from flask import Flask

from common.db import init_db
from common.sprint2_http import register_sprint2_errors
from services.notifications.circuit import RecipientCircuit
from services.notifications.routes import blueprint


def create_app(config=None):
    app = Flask(__name__)
    app.logger.setLevel(logging.INFO)
    import common.models  # noqa: F401

    app.config.from_mapping(
        NOTIFICATIONS_USERS_TIMEOUT=float(os.getenv("NOTIFICATIONS_USERS_TIMEOUT", "1")),
        NOTIFICATIONS_BREAKER_THRESHOLD=int(os.getenv("NOTIFICATIONS_BREAKER_THRESHOLD", "3")),
        NOTIFICATIONS_BREAKER_COOLDOWN=float(os.getenv("NOTIFICATIONS_BREAKER_COOLDOWN", "15")),
    )
    app.config.update(config or {})
    if app.config["NOTIFICATIONS_USERS_TIMEOUT"] <= 0:
        raise ValueError("Notifications Users timeout must be positive")
    app.extensions["recipient_circuit"] = RecipientCircuit(
        app.config["NOTIFICATIONS_BREAKER_THRESHOLD"],
        app.config["NOTIFICATIONS_BREAKER_COOLDOWN"],
        app.logger,
    )
    init_db(app)
    register_sprint2_errors(app)
    app.register_blueprint(blueprint)
    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5008)
