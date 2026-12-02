"""Create private local configuration; rotate explicitly with --rotate."""
from pathlib import Path
import argparse
import os
import secrets


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--rotate', action='store_true')
    parser.add_argument('--env-file', type=Path, default=Path(__file__).resolve().parents[1] / '.env')
    args = parser.parse_args()
    target = args.env_file
    if target.exists() and not args.rotate:
        raise SystemExit('.env exists; left unchanged. Use --rotate to replace the signing key.')
    lines = target.read_text().splitlines() if target.exists() else []
    lines = [line for line in lines if not line.startswith(('JWT_SECRET=', 'JWT_SECRET_FILE='))]
    lines.append('JWT_SECRET=' + secrets.token_urlsafe(48))
    # Write an owner-only file, including when a previous .env had broader permissions.
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, 'w') as stream:
        stream.write('\n'.join(lines) + '\n')
    print('Private .env written (0600); key value is not printed.')
    print('Restart all services together. Previously issued JWTs become invalid after rotation.')


if __name__ == '__main__':
    main()
