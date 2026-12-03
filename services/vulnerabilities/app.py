"""Flask application for the vulnerabilities service."""

from flask import Flask
from common.operations import install_operations

from common.db import init_db
from common.runtime_errors import register_runtime_errors
from services.vulnerabilities.routes import blueprint


def create_app():
    app = Flask(__name__)
    import common.models  # noqa: F401
    init_db(app)
    register_runtime_errors(app)
    app.register_blueprint(blueprint)
    install_operations(app, "vulnerabilities")
    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5007)
