"""Sprint II build automation for vulnerabilities; owner: Tatiana Kaado."""
from pathlib import Path
import sys
from pybuilder.core import init, task, depends
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from scripts import build_service

name = "security-vulnerabilities"
version = "2.0.0"
default_task = ["build", "test", "package"]

@init
def initialize(project):
    project.set_property("service", "vulnerabilities")
    project.set_property("owner", "Tatiana Kaado")
    project.set_property("description", "Security incident backend: vulnerabilities")
    for requirement in (Path(__file__).resolve().parents[2] / "requirements.txt").read_text().splitlines():
        if requirement.strip() and not requirement.startswith("#"):
            project.depends_on(requirement)

@task
def build(project):
    build_service.build(project.get_property("service"))

@task
@depends("build")
def test(project):
    build_service.test(project.get_property("service"))

@task
@depends("build")
def package(project):
    build_service.package(project.get_property("service"))
