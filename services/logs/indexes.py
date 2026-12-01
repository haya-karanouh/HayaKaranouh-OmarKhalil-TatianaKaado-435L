"""Apply the audit log index to an existing SQLite database without reseeding it."""

from common.db import db
from common.models import Log
from services.logs.app import create_app


def install_indexes(engine):
    if engine.dialect.name != "sqlite":
        raise ValueError("The audit log calendar-date index requires SQLite")
    # SQLite reflection skips expression indexes, so use its idempotent DDL.
    with engine.begin() as connection:
        connection.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_logs_calendar_date "
            "ON logs (date(timestamp), timestamp DESC, id DESC)"
        )


if __name__ == "__main__":
    with create_app().app_context():
        install_indexes(db.engine)
        print(f"Installed or verified {Log.calendar_date_index.name}")
