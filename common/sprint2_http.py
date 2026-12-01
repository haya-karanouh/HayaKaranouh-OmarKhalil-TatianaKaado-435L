"""HTTP error handling for the three Sprint II services."""

import sqlite3

from sqlalchemy.exc import OperationalError
from werkzeug.exceptions import HTTPException

from common.db import db
from common.errors import ValidationError, error_response, register_error_handlers


def register_sprint2_errors(app):
    register_error_handlers(app)

    @app.errorhandler(ValidationError)
    def invalid_input(error):
        return error_response(error.message, 400)

    @app.errorhandler(HTTPException)
    def http_error(error):
        response, status = error_response(error.description, error.code or 500)
        response.status_code = status
        for header, value in error.get_headers():
            if header.lower() != "content-type":
                response.headers.add(header, value)
        return response

    @app.errorhandler(OperationalError)
    def database_error(error):
        db.session.rollback()
        sqlite_code = getattr(error.orig, "sqlite_errorcode", 0) or 0
        temporary = (sqlite_code & 0xFF) in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)
        if temporary or error.connection_invalidated:
            app.logger.warning("Temporarily unable to access the database")
            return error_response("Database temporarily unavailable", 503)
        app.logger.exception("Unexpected database error")
        return error_response("Internal server error", 500)
