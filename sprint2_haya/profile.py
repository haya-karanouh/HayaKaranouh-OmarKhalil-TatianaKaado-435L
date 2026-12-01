"""Profile one service against a disposable, repeatable SQLite workload."""

import argparse
import cProfile
import hashlib
import importlib
import json
import logging
import os
import platform
import pstats
import sqlite3
import sys
import tracemalloc
from datetime import datetime, timedelta
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import perf_counter

from line_profiler import LineProfiler
from memory_profiler import memory_usage


def profile(workload, functions, repeats):
    result = workload()
    fingerprint = hashlib.sha256(json.dumps(result, sort_keys=True).encode()).hexdigest()
    print(f"Output: {len(result)} records, SHA-256 {fingerprint}")
    timings = []
    for _ in range(repeats):
        start = perf_counter()
        workload()
        timings.append((perf_counter() - start) * 1000)
    print(f"Median wall time: {median(timings):.2f} ms ({repeats} runs)")

    print("\ncProfile (cumulative time)")
    with cProfile.Profile() as cpu:
        workload()
    pstats.Stats(cpu).strip_dirs().sort_stats("cumulative").print_stats(12)

    print("line_profiler (selected service functions)")
    lines = LineProfiler(*functions)
    lines(workload)()
    lines.print_stats()

    finished = Event()
    rss = [memory_usage(-1, interval=0.01, timeout=0.01, max_usage=True)]

    def sample_rss():
        while not finished.wait(0.002):
            rss.append(memory_usage(-1, interval=0.01, timeout=0.01, max_usage=True))

    sampler = Thread(target=sample_rss)
    sampler.start()
    try:
        workload()
    finally:
        finished.set()
        sampler.join()
    rss.append(memory_usage(-1, interval=0.01, timeout=0.01, max_usage=True))
    tracemalloc.start()
    try:
        workload()
        _, allocation_peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    print(f"memory_profiler RSS: baseline {rss[0]:.2f} MiB, sampled peak {max(rss):.2f} MiB")
    print(f"tracemalloc peak Python allocations: {allocation_peak / 2**20:.2f} MiB")


def populate(db, count, service):
    from common.constants import ADMIN, EMPLOYEE
    from common.models import Log, User

    start = datetime(2026, 1, 1)
    if service != "logs":
        db.session.execute(db.insert(User), [
            {"id": value, "username": f"employee{value}", "email": f"{value}@example.test",
             "full_name": f"Employee {value}", "department": "Engineering", "role": EMPLOYEE,
             "password_hash": "x" * 60, "created_at": start}
            for value in range(1, count + 1)
        ])
    else:
        db.session.execute(db.insert(Log), [
            {"action": "LOGIN_SUCCESS", "description": "Synthetic audit record",
             "severity": "Information", "related_service": "users",
             "timestamp": start + timedelta(days=value % 365, seconds=value % 86400)}
            for value in range(count)
        ])
    db.session.commit()
    db.session.remove()
    return {"user_id": 1, "username": "profile", "role": ADMIN}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("service", choices=["users", "logs", "notifications"])
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--repeats", type=int, default=7)
    args = parser.parse_args()
    sys.path.insert(0, str(args.source.resolve()))

    with TemporaryDirectory(prefix="haya-profile-") as tmp:
        os.environ["DATABASE_URL"] = f"sqlite:///{tmp}/profile.db"
        from common.config import SERVICE_URLS
        from common.db import db

        app_module = importlib.import_module(f"services.{args.service}.app")
        service_module = importlib.import_module(f"services.{args.service}.service")
        app = app_module.create_app()
        users_server = None
        users_thread = None
        count = 120_000 if args.service == "logs" else 10_000
        print(f"Environment: Python {platform.python_version()}, SQLite {sqlite3.sqlite_version}, "
              f"{platform.system()} {platform.machine()}")

        with app.app_context():
            db.create_all()
            actor = populate(db, count, args.service)
            if args.service == "users":
                from services.users.service import UsersService

                service = UsersService()
                workload = service.list_users
                functions = [service.list_users, service.serialize]
                print(f"Workload: list all {count:,} users")
            elif args.service == "logs":
                from services.logs.service import LogsService

                service = LogsService()

                def workload():
                    return service.search({"date": "2026-02-17"})

                functions = [service.search, service.serialize]
                statement = "SELECT * FROM logs WHERE date(timestamp)=? ORDER BY timestamp DESC, id DESC"
                with db.engine.connect() as connection:
                    plan = connection.exec_driver_sql("EXPLAIN QUERY PLAN " + statement, ("2026-02-17",))
                    print("Plan:", " | ".join(row[3] for row in plan))
                print(f"Workload: search one date across {count:,} logs")
            else:
                from werkzeug.serving import make_server
                from services.notifications.service import NotificationsService
                from services.users.app import create_app

                users_server = make_server("127.0.0.1", 0, create_app(), threaded=True)
                users_thread = Thread(target=users_server.serve_forever, daemon=True)
                users_thread.start()
                SERVICE_URLS["users"] = f"http://127.0.0.1:{users_server.server_port}"
                logging.getLogger("werkzeug").setLevel(logging.ERROR)
                service_module.log_event = lambda *values: None
                service = NotificationsService()
                body = {"user_id": count, "title": "Profile alert", "message": "Synthetic profile",
                        "severity": "High", "notification_type": "Security Alert"}

                def workload():
                    results = []
                    for _ in range(5):
                        item = service.create(body, actor)
                        results.append({key: item[key] for key in (*body, "status", "read_at")})
                    return results

                functions = [service.create]
                if hasattr(service, "_verify_recipient"):
                    functions.append(service._verify_recipient)
                print(f"Workload: create five notifications using the Users HTTP API in a {count:,}-user database")
            try:
                profile(workload, functions, args.repeats)
            finally:
                if users_server is not None:
                    users_server.shutdown()
                    users_thread.join()
                    users_server.server_close()


if __name__ == "__main__":
    main()
