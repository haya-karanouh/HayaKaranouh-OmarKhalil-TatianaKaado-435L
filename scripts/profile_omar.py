"""Compare Sprint I and Sprint II list operations using the original Sprint I ZIP."""

import argparse
import cProfile
import importlib
import io
import platform
import pstats
import sqlite3
from pathlib import Path
from statistics import median
from time import perf_counter
import tracemalloc
from types import ModuleType
from zipfile import ZipFile

from flask import Flask
from line_profiler import LineProfiler
from memory_profiler import memory_usage
from sqlalchemy import insert

from common import config
from common.constants import ADMIN
from common.db import db, init_db
from common.models import Asset, Incident, Playbook, User

MODELS = {"assets": Asset, "incidents": Incident, "playbooks": Playbook}


def baseline(archive_path, service):
    suffix = f"services/{service}/service.py"
    with ZipFile(archive_path) as archive:
        [member] = [name for name in archive.namelist() if name.endswith(suffix)]
        original = archive.read(member)
    # Give line_profiler a real source path for the baseline's line report.
    directory = Path("omar-sprint2-results") / "baseline" / service
    directory.mkdir(parents=True, exist_ok=True)
    source_path = directory / "service.py"
    source_path.write_bytes(original)
    module = ModuleType(f"baseline_{service}")
    exec(compile(original, str(source_path.resolve()), "exec"), module.__dict__)
    return module


def setup(rows):
    db.create_all()
    db.session.execute(insert(User), [{
        "id": 1, "username": "profile", "full_name": "Profile User", "email": "profile@example.test",
        "password_hash": "unused", "department": "IT", "role": ADMIN,
    }])
    db.session.execute(insert(Asset), [
        {"name": f"Asset {i}", "asset_type": "Server", "department": "IT" if i % 2 else "Ops",
         "owner_id": 1, "location": "Lab", "criticality": "High"} for i in range(rows)
    ])
    db.session.execute(insert(Incident), [
        {"title": f"Incident {i}", "description": "Synthetic", "category": "Other",
         "severity": "High", "reporter_id": 1, "asset_id": i % 2 + 1} for i in range(rows)
    ])
    db.session.execute(insert(Playbook), [
        {"name": f"Playbook {i}", "description": "Synthetic", "incident_category": "Other",
         "severity": "High", "created_by": 1} for i in range(rows)
    ])
    db.session.commit()


def listing(module, service):
    method = getattr(module, f"{service.title()}Service")().list
    args = {"assets": ({"department": "IT"},), "incidents": ({"asset_id": "1"},), "playbooks": ()}[service]

    def run():
        db.session.remove()
        return method(*args)

    return method, run


def timed(run, repeat):
    start = perf_counter()
    for _ in range(repeat):
        run()
    return 1000 * (perf_counter() - start) / repeat


def details(method, run, repeat):
    cpu = cProfile.Profile()
    cpu.runcall(timed, run, repeat)
    output = io.StringIO()
    pstats.Stats(cpu, stream=output).strip_dirs().sort_stats("cumulative").print_stats(12)
    print(output.getvalue())
    lines = LineProfiler()
    lines.add_function(method)
    lines(timed)(run, repeat)
    lines.print_stats()
    tracemalloc.start()
    try:
        timed(run, repeat)
        _, allocated_peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    print(f"tracemalloc Python allocation peak {allocated_peak / 1024**2:.2f} MiB")
    # Sample RSS while the workload runs in the current Flask context.
    measurements = memory_usage((timed, (run, repeat)), interval=0.01, max_iterations=1)
    print(f"memory_profiler RSS baseline {measurements[0]:.2f} MiB; "
          f"peak {max(measurements):.2f} MiB; delta {max(measurements) - measurements[0]:.2f} MiB")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("service", choices=MODELS)
    parser.add_argument("--baseline-zip", type=Path, required=True)
    parser.add_argument("--rows", type=int, default=4000)
    parser.add_argument("--repeat", type=int, default=8)
    options = parser.parse_args()
    if options.rows < 2 or options.repeat < 1:
        parser.error("--rows must be at least 2 and --repeat must be positive")

    config.DATABASE_URL = "sqlite://"
    app = Flask(__name__)
    init_db(app)
    service = options.service
    old = listing(baseline(options.baseline_zip, service), service)
    new = listing(importlib.import_module(f"services.{service}.service"), service)
    with app.app_context():
        setup(options.rows)
        before, after = old[1](), new[1]()
        if before != after:
            raise RuntimeError("Sprint I and Sprint II returned different list results")
        print(f"{service}: {platform.platform()}; Python {platform.python_version()}; SQLite {sqlite3.sqlite_version}")
        print(f"rows/table={options.rows}; rows/result={len(before)}; repeats/batch={options.repeat}; result parity=True")
        del before, after
        samples = [[], []]
        for batch in range(6):
            for index in ([0, 1] if batch % 2 == 0 else [1, 0]):
                samples[index].append(timed((old, new)[index][1], options.repeat))
        for label, times, (method, run) in zip(("BEFORE", "AFTER"), samples, (old, new), strict=True):
            print(f"\n{label} median {median(times):.2f} ms/request; batches={[round(t, 2) for t in times]}")
            details(method, run, options.repeat)


if __name__ == "__main__":
    main()

