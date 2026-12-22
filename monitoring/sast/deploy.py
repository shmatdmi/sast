"""Install SAST observability in the existing server monitoring stack.

Run on the monitoring host as root, after copying this directory there.
The Grafana password is read interactively and is never written to disk.
"""
import base64
import getpass
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import time
import urllib.error
import urllib.request

BASE = Path(__file__).resolve().parent
ALLOY = Path("/opt/dcomp/monitoring-loki/config.alloy")
SECRET = Path("/opt/dcomp/monitoring/sast-grafana-db-password")
CONTAINER = "codesentry-sast-postgres-1"
ROLE = "sast_grafana_monitor"
DS_UID = "sast-postgres"
FOLDER_UID = "sast-monitoring"
STAMP = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())


def command(args, **kwargs):
    return subprocess.run(args, check=True, text=True, capture_output=True, **kwargs).stdout


password = getpass.getpass("Grafana admin password: ")
auth = base64.b64encode(("admin:" + password).encode()).decode()
del password


def api(method, path, body=None):
    payload = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request("http://127.0.0.1:3000" + path, data=payload, method=method,
                                     headers={"Authorization": "Basic " + auth, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise RuntimeError(f"Grafana API {method} {path}: HTTP {error.code}") from error


org = api("GET", "/api/org")
if not org:
    raise SystemExit("Grafana authentication failed")
print("Grafana API доступен", flush=True)

postgres = json.loads(command(["docker", "inspect", CONTAINER]))[0]
env = dict(item.split("=", 1) for item in postgres["Config"]["Env"] if "=" in item)
database = env["POSTGRES_DB"]
admin = env["POSTGRES_USER"]
if not re.fullmatch(r"[A-Za-z0-9_]+", database):
    raise SystemExit("Unexpected database name; refusing to generate SQL")


def psql(sql):
    return command(["docker", "exec", "-i", CONTAINER, "psql", "-v", "ON_ERROR_STOP=1", "-U", admin,
                    "-d", database, "-At"], input=sql)


existing_ds = api("GET", "/api/datasources/uid/" + DS_UID)
if existing_ds and (existing_ds.get("type") not in ("postgres", "grafana-postgresql-datasource") or existing_ds.get("name") != "SAST PostgreSQL"):
    raise SystemExit("Datasource UID already belongs to another datasource")
if not existing_ds:
    role_exists = psql("SELECT 1 FROM pg_roles WHERE rolname = 'sast_grafana_monitor';").strip() == "1"
    if SECRET.exists():
        secret = SECRET.read_text().strip()
        if not re.fullmatch(r"[0-9a-f]{64}", secret):
            raise SystemExit("Invalid stored monitoring credential")
    elif role_exists:
        raise SystemExit("Monitoring role already exists but its credential is unavailable")
    else:
        secret = secrets.token_hex(32)
        fd = os.open(SECRET, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w") as handle:
            handle.write(secret + "\n")
    if not role_exists:
        psql(f"CREATE ROLE {ROLE} LOGIN PASSWORD '{secret}';")
    psql(f'GRANT CONNECT ON DATABASE "{database}" TO {ROLE};\n'
         f"GRANT USAGE ON SCHEMA public TO {ROLE};\n"
         f"GRANT SELECT (created_at, status, duration_ms, files_scanned, summary) ON public.scan_runs TO {ROLE};")
    network = json.loads(command(["docker", "network", "inspect", "monitoring"]))[0]
    gateway = network["IPAM"]["Config"][0]["Gateway"]
    host_port = postgres["NetworkSettings"]["Ports"]["5432/tcp"][0]["HostPort"]
    # Verify the same network path Grafana will use before registering the datasource.
    command(["docker", "run", "--rm", "--network", "monitoring", "-e", "PGPASSWORD=" + secret,
             "postgres:17-alpine", "psql", "-h", gateway, "-p", host_port, "-U", ROLE,
             "-d", database, "-Atc", "SELECT count(created_at) FROM public.scan_runs"])
    api("POST", "/api/datasources", {"name": "SAST PostgreSQL", "uid": DS_UID, "type": "postgres",
        "access": "proxy", "url": gateway + ":" + host_port, "user": ROLE,
        "jsonData": {"database": database, "sslmode": "disable", "postgresVersion": 1700,
                     "maxOpenConns": 2, "maxIdleConns": 1}, "secureJsonData": {"password": secret}})
    del secret
# Keep the read-only column grants in sync with dashboard queries on repeat runs.
psql(f"GRANT SELECT (created_at, status, duration_ms, files_scanned, scanned_lines, language, summary) ON public.scan_runs TO {ROLE};")
print("Источник статистики SAST настроен", flush=True)

health = api("GET", "/api/datasources/uid/" + DS_UID + "/health")
if not health or health.get("status") != "OK":
    raise SystemExit("Grafana cannot connect to SAST PostgreSQL datasource")
print("Подключение Grafana к PostgreSQL проверено", flush=True)

# Alloy keeps reading the old configuration until restart. Validate the new one first.
original = ALLOY.read_text()
updated = original
if 'discovery.docker "sast"' not in updated:
    updated = updated.rstrip() + "\n\n" + (BASE / "alloy.alloy").read_text()
else:
    # stage.replace replaces capture groups, not bare regex matches.
    updated = updated.replace('expression = "\\\\?[^ ]*"', 'expression = "(\\\\?[^ ]*)"')
if updated != original:
    backup = Path(str(ALLOY) + ".bak-sast-" + STAMP)
    shutil.copy2(ALLOY, backup)
    ALLOY.write_text(updated)
    try:
        command(["docker", "exec", "monitoring-loki-alloy-1", "alloy", "validate", "/etc/alloy/config.alloy"])
        command(["docker", "restart", "monitoring-loki-alloy-1"])
    except Exception:
        shutil.copy2(backup, ALLOY)
        command(["docker", "restart", "monitoring-loki-alloy-1"])
        raise
print("Сбор логов Alloy включён", flush=True)

folder = api("GET", "/api/folders/" + FOLDER_UID)
if folder and folder.get("title") != "SAST":
    raise SystemExit("Dashboard folder UID already belongs to another folder")
if not folder:
    api("POST", "/api/folders", {"uid": FOLDER_UID, "title": "SAST"})
for filename in ("sast-application.json", "sast-logs.json"):
    dashboard = json.loads((BASE / filename).read_text(encoding="utf-8"))
    existing = api("GET", "/api/dashboards/uid/" + dashboard["uid"])
    if existing and existing.get("meta", {}).get("folderUid") != FOLDER_UID:
        raise SystemExit("Dashboard UID already belongs to another folder: " + dashboard["uid"])
    result = api("POST", "/api/dashboards/db", {"dashboard": dashboard, "folderUid": FOLDER_UID,
                                                  "overwrite": bool(existing)})
    print("Dashboard:", result.get("url"), flush=True)
print("Настройка Grafana завершена", flush=True)
