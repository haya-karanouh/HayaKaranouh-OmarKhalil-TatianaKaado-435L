"""Verify the running Compose deployment and capture command and API evidence."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import uuid

import requests

from common.constants import REPORT_GENERATED
from database.seed import USERS


ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "evidence/Tatiana_Kaado/Sprint_II/additional_evidence/docker"
COMPOSE = ("docker", "compose", "-f", "compose.tatiana.yaml")
PORTS = {"threats": 5004, "reports": 5006, "vulnerabilities": 5007}
JWT = re.compile(r"\beyJ[\w-]+\.[\w-]+\.[\w-]+\b")


class Capture:
    def __init__(self, stream):
        self.stream = stream
        self.secrets = []
        for line in (ROOT / ".env").read_text(encoding="utf-8").splitlines():
            if line.startswith("JWT_SECRET="):
                self.secrets.append(line.partition("=")[2])
        if os.getenv("JWT_SECRET"):
            self.secrets.append(os.environ["JWT_SECRET"])
        self.http = requests.Session()
        self.http.trust_env = False

    def log(self, message):
        message = JWT.sub("[redacted JWT]", message)
        for value in self.secrets:
            if value:
                message = message.replace(value, "[redacted signing key]")
        print(message, file=self.stream, flush=True)

    def run(self, *command):
        self.log("$ " + " ".join(command))
        result = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, encoding="utf-8", errors="replace")
        output = result.stdout.rstrip()
        self.log(output)
        self.log(f"Exit code: {result.returncode}")
        result.check_returncode()
        return output

    def compose(self, *args):
        return self.run(*COMPOSE, *args)

    def host_port(self, service, internal_port):
        mapping = self.compose("port", service, str(internal_port))
        host, port = mapping.rsplit(":", 1)
        assert host == "127.0.0.1"
        return int(port)

    def request(self, port, path, *, method="GET", payload=None, expected=200, summarize=None):
        url = f"http://127.0.0.1:{port}{path}"
        self.log(f"{method} {url}")
        with self.http.request(method, url, json=payload, timeout=12) as response:
            self.log(f"HTTP {response.status_code}")
            assert response.status_code == expected, f"Expected HTTP {expected} for {method} {path}"
            body = response.json()["data"] if expected < 400 else response.json().get("data")
            if summarize:
                self.log(json.dumps(summarize(body), sort_keys=True))
            return body

    def verify_host_config(self, service, port):
        container = self.compose("ps", "-q", service)
        fmt = '{{.Id}} {{.State.Health.Status}} {{.Config.User}} {{range .Mounts}}{{.Type}}:{{.Name}}:{{.Destination}}:{{.RW}}{{end}}'
        fields = self.run("docker", "inspect", "--format", fmt, container).split()
        assert fields[:3] == [container, "healthy", "app"]
        assert fields[3] == "volume:tatiana-sprint2_security-data:/data:true"
        assert self.host_port(service, port) == port
        return container

    def stopped(self, service, port):
        self.compose("stop", service)
        self.compose("ps", "-a", service)
        try:
            with self.http.get(f"http://127.0.0.1:{port}/health", timeout=3):
                pass
        except requests.ConnectionError:
            self.log(f"GET http://127.0.0.1:{port}/health -> connection unavailable")
        else:
            raise AssertionError(f"{service} still responds after docker compose stop")


def verify(capture):
    request = capture.request
    capture.run("docker", "version", "--format", "Client={{.Client.Version}} Server={{.Server.Version}} OS={{.Server.Os}}")
    capture.run("docker", "compose", "version")
    capture.compose("config", "--quiet")
    capture.compose("build", "initialize", *PORTS)
    capture.compose("up", "--no-build", "-d", "--wait", "--wait-timeout", "120")
    capture.compose("ps", "-a")
    capture.compose("images", "initialize", *PORTS)
    capture.run("docker", "network", "inspect", "--format",
                '{{.Driver}} {{range .Containers}}{{.Name}} {{end}}', "tatiana-sprint2_security")
    volume = capture.run("docker", "volume", "inspect", "--format",
                         "{{.Name}} {{.Driver}}", "tatiana-sprint2_security-data")
    assert volume == "tatiana-sprint2_security-data local"
    user = USERS[0]
    users_port = capture.host_port("users", 5001)
    login = request(users_port, "/users/login", method="POST",
                    payload={"username": user[1], "password": user[3]})
    capture.secrets.append(login["token"])
    capture.http.headers["Authorization"] = f"Bearer {login['token']}"
    capture.log("Seeded administrator authenticated; response credentials omitted.")

    marker = uuid.uuid4().hex[:10]
    assets_port = capture.host_port("assets", 5002)
    asset = request(assets_port, "/assets")["assets"][0]["id"]
    threat = request(5004, "/threats", method="POST", expected=201, payload={
        "threat_type": "Domain", "threat_value": f"docker-{marker}.example",
        "description": "Docker persistence check", "severity": "Low", "source": "Sprint II verification",
    }, summarize=lambda row: {"id": row["id"], "threat_value": row["threat_value"]})
    vulnerability = request(5007, "/vulnerabilities", method="POST", expected=201, payload={
        "title": f"Docker verification {marker}", "description": "Synthetic persistence record",
        "cve_id": "CVE-2099-9999", "cvss_score": 2.5, "severity": "Low",
        "asset_id": asset, "discovery_source": "Sprint II verification",
    }, summarize=lambda row: {"id": row["id"], "title": row["title"], "asset_id": row["asset_id"]})

    def report():
        return request(5006, "/reports/summary", summarize=lambda data: {
            key: value for key, value in data.items() if key != "recent_activities"
        })

    def report_audits():
        rows = request(5005, "/logs")["logs"]
        return {row["id"] for row in rows
                if row["action"] == REPORT_GENERATED and row["related_service"] == "reports"}

    prior_audits = report_audits()
    report()
    audit_id, = report_audits() - prior_audits
    capture.log(f"Reports generated durable audit record id={audit_id}.")

    for name, port in PORTS.items():
        capture.log(f"\n=== {name}: readiness, stop/start, recreation and persistence ===")
        original = capture.verify_host_config(name, port)
        capture.compose("exec", "-T", name, "python", "-c",
                        "import os; assert os.environ.get('JWT_SECRET'); "
                        "assert os.environ['DATABASE_URL'] == 'sqlite:////data/security_incidents.db'; "
                        "print('Required signing configuration present; SQLite configured under /data')")
        readiness = request(port, "/ready", summarize=lambda data: data)
        assert readiness["service"] == name and all(readiness["checks"].values())
        capture.compose("logs", "--no-color", "--tail", "20", name)
        try:
            capture.stopped(name, port)
            if name != "reports":
                degraded = request(5006, "/ready", expected=503, summarize=lambda data: data)
                assert degraded["checks"][name] is False
                request(5006, "/reports/summary", expected=503)
        finally:
            capture.compose("start", name)
        capture.compose("up", "--no-deps", "--no-build", "-d", "--wait", "--wait-timeout", "90", name)
        assert capture.verify_host_config(name, port) == original
        request(port, "/ready", summarize=lambda data: data)
        capture.compose("up", "--no-deps", "--no-build", "--force-recreate", "-d",
                        "--wait", "--wait-timeout", "90", name)
        replacement = capture.verify_host_config(name, port)
        assert original != replacement
        capture.log(f"Container ID changed: {original[:12]} -> {replacement[:12]}")
        request(port, "/ready", summarize=lambda data: data)
        if name == "threats":
            row = request(port, f"/threats/{threat['id']}",
                          summarize=lambda data: {"id": data["id"], "threat_value": data["threat_value"]})
            assert row["threat_value"] == threat["threat_value"]
        elif name == "vulnerabilities":
            row = request(port, f"/vulnerabilities/{vulnerability['id']}",
                          summarize=lambda data: {"id": data["id"], "title": data["title"], "asset_id": data["asset_id"]})
            assert row["title"] == vulnerability["title"] and row["asset_id"] == asset
        else:
            report()
            assert audit_id in report_audits()
            capture.log(f"Reports audit record id={audit_id} still present after recreation.")
        request(5006, "/ready", summarize=lambda data: data)
        capture.compose("logs", "--no-color", "--tail", "12", name)
        capture.log(f"{name}: PASS")

    report()
    capture.compose("ps", "-a")
    capture.log("All three services passed; Compose stack and named volume remain available.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    TARGET.mkdir(parents=True, exist_ok=True)
    with (TARGET / "execution.log").open("w", encoding="utf-8") as stream:
        verify(Capture(stream))
    print(f"Verification passed. Transcript: {TARGET / 'execution.log'}")


if __name__ == "__main__":
    main()
