"""Flask application for the playbooks service."""

from flask import Flask

from common.db import init_db
from common.http_errors import register_sprint2_errors
from services.playbooks.routes import blueprint


def create_app():
    app = Flask(__name__)
    import common.models  # noqa: F401
    init_db(app)
    register_sprint2_errors(app)
    app.register_blueprint(blueprint)
    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5009)
