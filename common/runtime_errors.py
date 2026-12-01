"""Sprint II error extensions installed by Tatiana's three app factories."""
from sqlalchemy.exc import OperationalError
from common.db import db
from common.errors import ValidationError, error_response, register_error_handlers


def register_runtime_errors(app):
    register_error_handlers(app)

    @app.errorhandler(ValidationError)
    def bad_request(error):
        return error_response(error.message, 400)

    @app.errorhandler(OperationalError)
    def database_failure(error):
        db.session.rollback()
        code = getattr(error.orig, 'sqlite_errorcode', 0) or 0
        if code & 0xFF in {5, 6, 14}:
            app.logger.warning('Database temporarily unavailable')
            return error_response('Database temporarily unavailable', 503)
        app.logger.exception('Database operation failed')
        return error_response('Internal server error', 500)
