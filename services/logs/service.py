"""Business logic for logs service."""

from datetime import datetime

from common.config import SERVICE_PORTS
from common.constants import DATA_DELETED, LOG_ACTIONS, LOG_SEVERITIES
from common.db import db
from common.errors import NotFoundError, ValidationError
from common.models import Log, User
from common.service_client import log_event
from common.validators import require_fields, valid_enum, validate_text


class LogsService:
    def create(self, data):
        allowed = {"user_id", "action", "description", "severity", "related_service"}
        require_fields(data, {"action", "description", "severity", "related_service"}, allowed)
        validate_text(data, action=80, description=None, severity=80, related_service=80)
        if not valid_enum(data["action"], LOG_ACTIONS):
            raise ValidationError("action is not supported")
        if not valid_enum(data["severity"], LOG_SEVERITIES):
            raise ValidationError("severity is not supported")
        if data["related_service"] not in SERVICE_PORTS:
            raise ValidationError("related_service is not supported")
        user_id = data.get("user_id")
        if user_id is not None:
            if isinstance(user_id, bool) or not isinstance(user_id, int) or not 0 < user_id < 2**63:
                raise ValidationError("user_id must be a positive SQLite integer or null")
            if db.session.get(User, user_id) is None:
                raise NotFoundError("User not found")
        record = Log(
            user_id=user_id, action=data["action"], description=data["description"],
            severity=data["severity"], related_service=data["related_service"],
        )
        db.session.add(record)
        db.session.commit()
        return self.serialize(record)

    def list_logs(self):
        records = db.session.query(Log).order_by(Log.timestamp.desc(), Log.id.desc()).all()
        return [self.serialize(record) for record in records]

    def get_log(self, log_id):
        record = db.session.get(Log, log_id)
        if record is None:
            raise NotFoundError("Log not found")
        return self.serialize(record)

    def search(self, filters):
        allowed = {"user_id", "date", "action", "severity", "related_service"}
        unexpected = set(filters) - allowed
        if unexpected:
            raise ValidationError(f"Unexpected search filters: {', '.join(sorted(unexpected))}")
        query = db.session.query(Log)
        if filters.get("user_id"):
            try:
                user_id = int(filters["user_id"])
            except (TypeError, ValueError) as error:
                raise ValidationError("user_id must be a positive integer") from error
            if not 0 < user_id < 2**63:
                raise ValidationError("user_id must be a positive integer")
            query = query.filter(Log.user_id == user_id)
        if filters.get("date"):
            value = filters["date"]
            try:
                if len(value) != 10 or value[4] != "-" or value[7] != "-":
                    raise ValueError
                date = datetime.strptime(value, "%Y-%m-%d").date()
            except (TypeError, ValueError) as error:
                raise ValidationError("date must use YYYY-MM-DD format") from error
            query = query.filter(db.func.date(Log.timestamp) == date.isoformat())
        for field, allowed_values in (("action", LOG_ACTIONS), ("severity", LOG_SEVERITIES)):
            value = filters.get(field)
            if value:
                if not valid_enum(value, allowed_values):
                    raise ValidationError(f"{field} is not supported")
                query = query.filter(getattr(Log, field) == value)
        related_service = filters.get("related_service")
        if related_service:
            if related_service not in SERVICE_PORTS:
                raise ValidationError("related_service is not supported")
            query = query.filter(Log.related_service == related_service)
        records = query.order_by(Log.timestamp.desc(), Log.id.desc()).all()
        return [self.serialize(record) for record in records]

    def logs_for_user(self, user_id):
        if db.session.get(User, user_id) is None:
            raise NotFoundError("User not found")
        records = db.session.query(Log).filter_by(user_id=user_id).order_by(
            Log.timestamp.desc(), Log.id.desc()
        ).all()
        return [self.serialize(record) for record in records]

    def delete_log(self, log_id, actor):
        record = db.session.get(Log, log_id)
        if record is None:
            raise NotFoundError("Log not found")
        db.session.delete(record)
        db.session.commit()
        log_event(actor["user_id"], DATA_DELETED, f"Deleted audit log {log_id}", "Warning", "logs")
        return {"id": log_id}

    @staticmethod
    def serialize(record):
        return {
            "id": record.id,
            "user_id": record.user_id,
            "action": record.action,
            "description": record.description,
            "timestamp": record.timestamp.isoformat() if record.timestamp else None,
            "severity": record.severity,
            "related_service": record.related_service,
        }

    def health(self):
        return {"service": "logs", "status": "healthy"}
