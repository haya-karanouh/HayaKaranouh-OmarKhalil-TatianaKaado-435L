"""Load a signing key without embedding development credentials in source."""
import os
from pathlib import Path


def signing_key():
    value = os.getenv('JWT_SECRET')
    secret_file = os.getenv('JWT_SECRET_FILE')
    if value and secret_file:
        raise RuntimeError('Configure only one of JWT_SECRET or JWT_SECRET_FILE')
    if secret_file:
        value = Path(secret_file).read_text().strip()
    if not value or value == 'replace-with-a-long-random-secret' or len(value.encode('utf-8')) < 32:
        raise RuntimeError('A signing key of at least 32 bytes is required via JWT_SECRET or JWT_SECRET_FILE')
    return value
