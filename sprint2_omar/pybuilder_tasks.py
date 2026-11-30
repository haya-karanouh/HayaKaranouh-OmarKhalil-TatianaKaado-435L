from pathlib import Path
import compileall
import shutil
from zipfile import ZIP_DEFLATED, ZipFile

from pybuilder.core import depends, init, task


def project_paths(project):
    service_dir = Path(project.basedir)
    return service_dir.parents[1], service_dir


@init
def configure(project):
    root, _ = project_paths(project)
    for requirement in (root / "requirements.txt").read_text().splitlines():
        if requirement.strip():
            project.depends_on(requirement.strip())
    project.depends_on("waitress>=3.0,<4.0")


@task
def build(project, logger):
    root, service_dir = project_paths(project)
    for directory in (service_dir, root / "common", root / "sprint2_omar"):
        if not compileall.compile_dir(directory, quiet=1, maxlevels=0):
            raise RuntimeError(f"Compilation failed in {directory.name}")
    logger.info("Compiled %s and its shared modules", service_dir.name)


@task
@depends("build")
def package(project, logger):
    root, service_dir = project_paths(project)
    output = service_dir / "target" / f"{project.name}-{project.version}.zip"
    output.parent.mkdir(exist_ok=True)
    with ZipFile(output, "w", ZIP_DEFLATED) as archive:
        for directory in (service_dir, root / "common", root / "sprint2_omar"):
            for path in sorted(directory.glob("*.py")):
                if path.name not in {"build.py", "pybuilder_tasks.py", "profile.py", "demo.py"}:
                    archive.write(path, path.relative_to(root))
        for path in (root / "requirements.txt", root / "services" / "__init__.py",
                     root / "sprint2_omar" / "runtime.txt"):
            archive.write(path, path.relative_to(root))
    logger.info("Created %s", output)


@task
def clean(project):
    _, service_dir = project_paths(project)
    target = service_dir / "target"
    if target.exists():
        shutil.rmtree(target)
