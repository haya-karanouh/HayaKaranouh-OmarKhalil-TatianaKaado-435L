"""Run Sprint II HTTP demonstrations with loopback listeners and a disposable database."""

import argparse
import json
import logging
import os
import secrets
import sqlite3
import subprocess
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import perf_counter, sleep

import bcrypt
import requests
from flask import request
from sqlalchemy.exc import OperationalError
from werkzeug.serving import make_server


@contextmanager
def listener(app, port):
    server = make_server("127.0.0.1", port, app, threaded=True)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


def enable_fault_demo(target, method):
    actual = getattr(target, method)

    def simulate(*args, **kwargs):
        fault = request.headers.get("X-Sprint2-Demo-Fault")
        if fault == "unexpected":
            raise RuntimeError("internal demo details")
        if fault == "database":
            cause = sqlite3.OperationalError("internal demo details")
            cause.sqlite_errorcode = sqlite3.SQLITE_BUSY
            raise OperationalError("internal demo details", {}, cause)
        return actual(*args, **kwargs)

    setattr(target, method, simulate)


def demonstrate_circuit(url, token, delay):
    headers = {"Authorization": f"Bearer {token}"}
    body = {"user_id": 1, "title": "Circuit probe", "message": "Disposable demo notification",
            "notification_type": "Security Alert", "severity": "High"}
    print(f"POST {url}/notifications")
    print(json.dumps(body))

    def post(label, expected):
        start = perf_counter()
        response = requests.post(url + "/notifications", json=body, headers=headers, timeout=5)
        retry = response.headers.get("Retry-After")
        print(f"{label}: {response.status_code} ({(perf_counter() - start)*1000:.1f} ms)"
              + (f", Retry-After {retry}s" if retry else ""), flush=True)
        print(json.dumps(response.json(), ensure_ascii=False))
        assert response.status_code == expected
        return retry

    post("Closed, Users verifies recipient", 201)
    delay[0] = 0.50
    post("First Users timeout", 503)
    post("Second Users timeout, threshold reached", 503)
    retry = post("Circuit open, immediate fallback", 503)
    delay[0] = 0
    sleep(int(retry) + 0.1)
    post("Half-open probe succeeds, circuit closes", 201)
    post("Closed, subsequent request succeeds", 201)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--postman", help="Path to the Postman CLI")
    parser.add_argument("--offset", type=int, default=0, help="Add to the default demo ports")
    args = parser.parse_args()
    ports = {name: port + args.offset for name, port in
             (("users", 15001), ("logs", 15005), ("notifications", 15008), ("throttle", 15011))}
    urls = {name: f"http://127.0.0.1:{port}" for name, port in ports.items()}
    root = Path(__file__).resolve().parents[1]

    with TemporaryDirectory(prefix="haya-http-demo-") as tmp:
        os.environ["DATABASE_URL"] = f"sqlite:///{tmp}/demo.db"
        os.environ["JWT_SECRET"] = secrets.token_hex(32)
        for service in ("users", "logs", "notifications"):
            os.environ[f"{service.upper()}_SERVICE_URL"] = urls[service]

        from common.constants import ADMIN, EMPLOYEE
        from common.db import db
        from common.models import User
        from services.logs.app import create_app as logs_app
        from services.logs.routes import service as logs
        from services.notifications.app import create_app as notifications_app
        from services.notifications.routes import service as notifications
        from services.users.app import create_app as users_app
        from services.users.routes import service as users

        for target, method in ((users, "list_users"), (logs, "list_logs"), (notifications, "search")):
            enable_fault_demo(target, method)

        primary_users = users_app({"USERS_LOGIN_LIMIT": 30, "USERS_LOGIN_WINDOW": 60})
        limited_users = users_app({"USERS_LOGIN_LIMIT": 2, "USERS_LOGIN_WINDOW": 60})
        notices = notifications_app({
            "NOTIFICATIONS_BREAKER_THRESHOLD": 2, "NOTIFICATIONS_BREAKER_COOLDOWN": 2,
            "NOTIFICATIONS_USERS_TIMEOUT": 0.25,
        })
        delay = [0]

        @primary_users.before_request
        def delay_dependency_for_demo():
            if request.path.startswith("/internal/users/") and delay[0]:
                sleep(delay[0])

        with primary_users.app_context():
            db.create_all()
            for username, role, password in (("admin", ADMIN, "Sprint2Admin1"),
                                             ("employee", EMPLOYEE, "Sprint2Employee1")):
                db.session.add(User(
                    username=username, role=role, full_name=username.title(),
                    email=f"{username}@example.test", department="Demo",
                    password_hash=bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=4)).decode(),
                ))
            db.session.commit()

        logging.getLogger("werkzeug").setLevel(logging.WARNING)
        with (listener(primary_users, ports["users"]), listener(logs_app(), ports["logs"]),
              listener(notices, ports["notifications"]), listener(limited_users, ports["throttle"])):
            for name, url in urls.items():
                print(f"{name}: {url}", flush=True)
            if args.postman:
                collection = root / "postman" / "HayaKaranouh-Sprint2.postman_collection.json"
                command = [args.postman, "collection", "run", str(collection)]
                for name, url in urls.items():
                    command.extend(["--env-var", f"{name}Url={url}"])
                subprocess.run(command, check=True)
                auth = requests.post(
                    urls["users"] + "/users/login", json={"username": "admin", "password": "Sprint2Admin1"},
                    timeout=5,
                )
                auth.raise_for_status()
                demonstrate_circuit(urls["notifications"], auth.json()["data"]["token"], delay)
            else:
                print("Import the Sprint II collection and run it in order. Press Ctrl-C to quit.")
                try:
                    Event().wait()
                except KeyboardInterrupt:
                    pass


if __name__ == "__main__":
    main()
