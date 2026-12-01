"""PyBuilder configuration for the notifications service."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from sprint2_haya.build_tasks import build, clean, configure, package  # noqa: E402

name = "haya-notifications"
version = "2.0.0"
summary = "Haya Karanouh Sprint II notifications service"
default_task = "build"
