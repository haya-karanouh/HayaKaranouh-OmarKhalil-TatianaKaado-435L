"""Run the Sprint II Postman collection against isolated loopback demo servers."""

from argparse import ArgumentParser
from contextlib import ExitStack, contextmanager
from importlib import import_module
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread

from flask import request


PORTS = {"users": 15001, "assets": 15002, "incidents": 15003, "logs": 15005, "playbooks": 15009}
COLLECTION = Path("postman/OmarKhalil-Sprint2.postman_collection.json")


def example(name, service, path, status, *, role=None, method="GET", body=None, fault=None, login=None):
    headers = []
    if role:
        headers.append({"key": "Authorization", "value": "Bearer {{" + role + "_token}}"})
    if fault:
        headers.append({"key": "X-Omar-Demo-Fault", "value": fault})
    req = {"method": method, "url": f"http://127.0.0.1:{PORTS[service]}{path}", "header": headers}
    if body is not None:
        headers.append({"key": "Content-Type", "value": "application/json"})
        req["body"] = {"mode": "raw", "raw": body}
    script = [
        f'pm.test("HTTP {status}", () => pm.response.to.have.status({status}));',
        'const payload = pm.response.json();',
    ]
    if login:
        script.append(f'pm.collectionVariables.set("{login}_token", payload.data.token);')
    else:
        expected = "error" if status >= 400 else "success"
        script.extend([
            f'pm.test("JSON response", () => pm.expect(payload.status).to.eql("{expected}"));',
            'const input = pm.request.body ? " body=" + pm.request.body.raw : "";',
            'console.log(pm.request.method + " " + pm.request.url.toString() + input',
            '    + " -> " + pm.response.code + " " + JSON.stringify(payload));',
        ])
    return {"name": name, "request": req, "event": [
        {"listen": "test", "script": {"type": "text/javascript", "exec": script}},
    ]}


def generate():
    logins = [example(f"Sign in as {role}", "users", "/users/login", 200, method="POST",
                      body=json.dumps({"username": role, "password": password}), login=role)
              for role, password in (("admin", "Admin@1234"), ("employee", "Employee@1234"))]
    folders = [{"name": "Sign in", "item": logins}]
    for service in ("assets", "incidents", "playbooks"):
        path = f"/{service}"
        scenarios = [
            example("400 Malformed JSON", service, path, 400, role="admin", method="POST", body="{"),
            example("401 Missing credentials", service, path, 401),
            example("403 Employee role denied", service, path, 403, role="employee"),
            example("404 Missing record", service, f"{path}/999999", 404, role="admin"),
            example("500 Controlled unexpected failure", service, path, 500, role="admin", fault="unexpected"),
            example("503 Controlled SQLite busy", service, path, 503, role="admin", fault="busy"),
        ]
        folders.append({"name": service.title(), "item": scenarios})
    folders.append({"name": "Professional enhancements", "item": [
        example("Assets readiness", "assets", "/ready", 200),
        example("Incident distribution", "incidents", "/incidents/analytics", 200, role="admin"),
        example("Playbooks legacy response", "playbooks", "/playbooks", 200, role="admin"),
        example("Playbooks v2 page", "playbooks", "/api/v2/playbooks?limit=1&offset=1", 200, role="admin"),
        example("Playbooks v2 invalid page size", "playbooks", "/api/v2/playbooks?limit=0", 400, role="admin"),
    ]})
    COLLECTION.write_text(json.dumps({
        "info": {"name": "Omar Khalil - Sprint II",
                 "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
        "item": folders,
    }, indent=2) + "\n", encoding="utf-8")


def install_demo_faults(service):
    from sqlalchemy.exc import OperationalError

    routes = import_module(f"services.{service}.routes")
    normal_list = routes.service.list

    def demo_list(*args, **kwargs):
        mode = request.headers.get("X-Omar-Demo-Fault")
        if mode == "unexpected":
            raise RuntimeError("Controlled demo exception")
        if mode == "busy":
            error = sqlite3.OperationalError("Controlled demo SQLite busy")
            error.sqlite_errorcode = sqlite3.SQLITE_BUSY
            raise OperationalError(None, None, error)
        return normal_list(*args, **kwargs)

    routes.service.list = demo_list


@contextmanager
def listen(name):
    from werkzeug.serving import make_server

    from common.db import db

    app = import_module(f"services.{name}.app").app
    server = make_server("127.0.0.1", PORTS[name], app, threaded=True)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
        with app.app_context():
            db.engine.dispose()


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--postman", type=Path, help="run Postman CLI automatically, then verify a Users outage")
    args = parser.parse_args()
    if args.generate:
        generate()
        return

    import requests

    with TemporaryDirectory(prefix="omar-sprint2-") as directory:
        os.environ["DATABASE_URL"] = f"sqlite:///{(Path(directory) / 'demo.db').as_posix()}"
        os.environ["JWT_SECRET"] = secrets.token_urlsafe(48)
        for service, port in {**dict.fromkeys(("notifications", "vulnerabilities"), 1), **PORTS}.items():
            os.environ[f"{service.upper()}_SERVICE_URL"] = f"http://127.0.0.1:{port}"
        subprocess.run([sys.executable, "-m", "database.seed"], check=True)
        with ExitStack() as apps:
            for name in ("logs", "assets", "incidents", "playbooks"):
                apps.enter_context(listen(name))
                if name != "logs":
                    install_demo_faults(name)
            with listen("users"):
                print(f"Demo listeners ready on loopback: {PORTS}", flush=True)
                if args.postman is None:
                    try:
                        Event().wait()
                    except KeyboardInterrupt:
                        return
                else:
                    subprocess.run([str(args.postman.resolve()), "collection", "run", str(COLLECTION.resolve())], check=True)
            for endpoint, status in (("ready", 503), ("health", 200)):
                url = f"http://127.0.0.1:{PORTS['assets']}/{endpoint}"
                response = requests.get(url, timeout=8)
                print(f"Users listener stopped | GET {url} -> {response.status_code} {response.text.strip()}")
                if response.status_code != status:
                    raise RuntimeError(f"Expected {status} from {endpoint}")


if __name__ == "__main__":
    main()


