import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from sprint2_omar.pybuilder_tasks import build, clean, configure, package

name = "omar-playbooks"
version = "2.0.0"
summary = "Omar Khalil - playbooks service"
default_task = "build"
