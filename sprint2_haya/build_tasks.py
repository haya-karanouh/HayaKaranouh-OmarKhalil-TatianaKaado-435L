"""PyBuilder tasks shared by the Users, Audit Logs, and Notifications builds."""

import compileall
import shutil
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

from pybuilder.core import depends, init, task


def source_files(root, service):
    yield from sorted(path for path in service.glob("*.py") if path.name != "build.py")
    yield from sorted((root / "common").glob("*.py"))
    yield root / "services" / "__init__.py"
    if service.name == "logs":
        yield from sorted((root / "database").glob("*.py"))
        yield root / "database" / "schema.sql"


@init
def configure(project):
    root = Path(project.basedir).parents[1]
    for requirements in (root / "requirements.txt", root / "sprint2_haya" / "runtime.txt"):
        for dependency in requirements.read_text().splitlines():
            if dependency and not dependency.startswith("-r"):
                project.depends_on(dependency)


@task
def build(project, logger):
    service = Path(project.basedir)
    for source in source_files(service.parents[1], service):
        if not compileall.compile_file(source, quiet=1):
            raise RuntimeError(f"Compilation failed for {source}")
    logger.info("Compiled %s and its runtime modules", service.name)


@task
@depends("build")
def package(project, logger):
    service = Path(project.basedir)
    root = service.parents[1]
    target = service / "target"
    target.mkdir(exist_ok=True)
    output = target / f"{project.name}-{project.version}.zip"
    with ZipFile(output, "w", ZIP_DEFLATED) as archive:
        for source in (*source_files(root, service), root / "requirements.txt",
                       root / "sprint2_haya" / "runtime.txt"):
            archive.write(source, source.relative_to(root))
    logger.info("Packaged %s", output.relative_to(service))


@task
def clean(project):
    target = Path(project.basedir) / "target"
    if target.exists():
        shutil.rmtree(target)
