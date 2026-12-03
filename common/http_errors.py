"""Sprint II HTTP behavior for Omar Khalil's services."""

from sqlalchemy.exc import OperationalError
from werkzeug.exceptions import ServiceUnavailable

from common.db import db
from common.errors import ValidationError, error_response, register_error_handlers


def register_sprint2_errors(app):
    register_error_handlers(app)

    @app.errorhandler(ValidationError)
    def bad_request(error):
        return error_response(error.message, 400)

    @app.errorhandler(ServiceUnavailable)
    def dependency_unavailable(error):
        response, status = error_response(error.description, 503)
        response.headers["Cache-Control"] = "no-store"
        return response, status

    @app.errorhandler(OperationalError)
    def database_error(error):
        # SQLite extended result codes retain the primary result in the low byte.
        code = getattr(error.orig, "sqlite_errorcode", 0) or 0
        if code & 0xFF in {5, 6, 14}:  # BUSY, LOCKED, CANTOPEN
            app.logger.warning("Database temporarily unavailable")
            return error_response("Database temporarily unavailable", 503)
        app.logger.exception("Database operation failed")
        return error_response("Internal server error", 500)

