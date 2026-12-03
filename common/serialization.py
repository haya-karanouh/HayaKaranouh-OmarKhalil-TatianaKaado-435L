"""Serialize read-only SQL mappings without constructing tracked ORM objects."""
from datetime import date, datetime


def serialize_mapping(row):
    return {key: value.isoformat() if isinstance(value, (date, datetime)) else value
            for key, value in row.items()}
