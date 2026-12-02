"""Signing key validation, file loading and rotation semantics."""
import jwt
import pytest
from common.secure_config import signing_key


def test_missing_secret_fails_closed(monkeypatch):
    monkeypatch.delenv('JWT_SECRET', raising=False)
    monkeypatch.delenv('JWT_SECRET_FILE', raising=False)
    with pytest.raises(RuntimeError, match='at least 32'):
        signing_key()


def test_short_secret_rejected(monkeypatch):
    monkeypatch.setenv('JWT_SECRET', 'short')
    with pytest.raises(RuntimeError):
        signing_key()


def test_file_secret_and_conflict(monkeypatch, tmp_path):
    key = tmp_path / 'key'
    key.write_text('x' * 48)
    monkeypatch.setenv('JWT_SECRET_FILE', str(key))
    with pytest.raises(RuntimeError, match='only one'):
        signing_key()
    monkeypatch.delenv('JWT_SECRET')
    assert signing_key() == 'x' * 48


def test_rotation_rejects_previous_tokens(monkeypatch):
    old = 'old-signing-key-' * 4
    new = 'new-signing-key-' * 4
    monkeypatch.setenv('JWT_SECRET', old)
    token = jwt.encode({'sub': 'admin'}, signing_key(), algorithm='HS256')
    monkeypatch.setenv('JWT_SECRET', new)
    with pytest.raises(jwt.InvalidSignatureError):
        jwt.decode(token, signing_key(), algorithms=['HS256'])
    replacement = jwt.encode({'sub': 'admin'}, signing_key(), algorithm='HS256')
    assert jwt.decode(replacement, new, algorithms=['HS256'])['sub'] == 'admin'
