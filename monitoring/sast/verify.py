"""Check Grafana queries and the SAST Loki redaction on the monitoring host."""
import base64
import getpass
import http.client
import json
import secrets
import subprocess
import time
import urllib.parse
import urllib.request

password = getpass.getpass("Grafana admin password: ")
auth = base64.b64encode(("admin:" + password).encode()).decode()
del password


def api(method, path, body=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request("http://127.0.0.1:3000" + path, data=data, method=method,
                                 headers={"Authorization": "Basic " + auth, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as response:
        return json.load(response)


end = int(time.time() * 1000)
errors = []
for uid in ("sast-application", "sast-logs"):
    dashboard = api("GET", "/api/dashboards/uid/" + uid)["dashboard"]
    print("Dashboard:", dashboard["title"], flush=True)
    for panel in dashboard["panels"]:
        target = panel["targets"][0].copy()
        for field in ("expr", "rawSql"):
            if field in target:
                target[field] = target[field].replace("$__rate_interval", "1m").replace("$__interval", "5m")
        target.update({"intervalMs": 300000, "maxDataPoints": 300})
        try:
            data = api("POST", "/api/ds/query", {"from": str(end - 86400000), "to": str(end), "queries": [target]})
            result = data["results"]["A"]
            if result.get("error") or result.get("status", 200) != 200:
                raise RuntimeError(result.get("error", result.get("status")))
            print("  OK:", panel["title"], "frames=", len(result.get("frames", [])), flush=True)
        except Exception as error:
            errors.append(panel["title"] + ": " + str(error))
            print("  ERROR:", panel["title"], str(error), flush=True)

# Generate a harmless access log line to check actual collection and query redaction.
tag = secrets.token_hex(4)
connection = http.client.HTTPConnection("127.0.0.1", 80, timeout=5)
connection.request("GET", "/api/health?sast_monitoring_probe=probe-" + tag,
                   headers={"User-Agent": "sast-verify-" + tag})
response = connection.getresponse()
response.read()
connection.close()
for attempt in range(12):
    time.sleep(5)
    query = urllib.parse.urlencode({"query": '{job="sast",component="nginx"} |= "sast-verify-' + tag + '"',
                                    "limit": "100", "start": str((int(time.time()) - 600) * 1000000000)})
    try:
        data = json.loads(subprocess.check_output(["docker", "exec", "grafana", "wget", "-qO-",
                                "http://loki:3100/loki/api/v1/query_range?" + query], text=True))
        lines = [value[1] for stream in data["data"]["result"] for value in stream["values"]]
        if any("/api/health?REDACTED" in line for line in lines):
            if any("probe-" + tag in line for line in lines):
                errors.append("URL query was not redacted")
            else:
                print("Loki: запрос Nginx получен, параметры URL скрыты", flush=True)
            break
    except Exception as error:
        if attempt == 11:
            errors.append("Loki query: " + str(error))
else:
    errors.append("Не удалось подтвердить поступление тестовой строки в Loki")
if errors:
    print("ERRORS:", "; ".join(errors), flush=True)
    raise SystemExit(1)
print("Все проверки выполнены", flush=True)
