"""Shared implementation of per-service build tasks."""
from pathlib import Path
import compileall
import subprocess
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[1]


def build(service):
    for path in (ROOT / 'common', ROOT / 'services' / service):
        if not compileall.compile_dir(path, quiet=1, maxlevels=0):
            raise RuntimeError(f'Compilation failed: {path}')
    print(f'Validated Python modules for {service}')


def test(service):
    subprocess.run([sys.executable, '-m', 'pytest', 'tests', '--service', service,
                    '-q', '--cov=common', f'--cov=services.{service}',
                    '--cov-report=term-missing', f'--cov-report=xml:artifacts/{service}/coverage.xml'],
                   cwd=ROOT, check=True)


def package(service):
    target = ROOT / 'artifacts' / service / f'{service}-2.0.0.tar.gz'
    target.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(target, 'w:gz') as archive:
        for relative in ('common', f'services/{service}', 'services/__init__.py', 'requirements.txt'):
            path = ROOT / relative
            paths = path.rglob('*') if path.is_dir() else [path]
            for item in paths:
                if item.is_file() and (item.suffix == '.py' or item.name == 'requirements.txt') and item.name != 'build.py' and not any(part.startswith('.') or part in ('__pycache__', 'target') for part in item.relative_to(ROOT).parts):
                    archive.add(item, arcname=str(item.relative_to(ROOT)))
    print(f'Package: {target.relative_to(ROOT)} ({target.stat().st_size} bytes)')
