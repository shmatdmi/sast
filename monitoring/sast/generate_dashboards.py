"""Generate portable Grafana dashboards for the SAST installation."""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROM = {"type": "prometheus", "uid": "ffp3nn0z0phc0c"}
LOKI = {"type": "loki", "uid": "weather-loki"}
PG = {"type": "grafana-postgresql-datasource", "uid": "sast-postgres"}


def panel(i, title, kind, datasource, target, x, y, w, h, unit=None, description=None):
    result = {"id": i, "title": title, "type": kind, "datasource": datasource,
              "gridPos": {"x": x, "y": y, "w": w, "h": h}, "targets": [target],
              "fieldConfig": {"defaults": {}, "overrides": []}, "options": {}}
    if unit:
        result["fieldConfig"]["defaults"]["unit"] = unit
    if description:
        result["description"] = description
    return result


def prom(expression, legend=""):
    return {"refId": "A", "expr": expression, "legendFormat": legend, "datasource": PROM}


def sql(query, kind="time_series"):
    return {"refId": "A", "rawSql": query, "format": kind, "datasource": PG, "editorMode": "code"}


def loki(expression):
    return {"refId": "A", "expr": expression, "datasource": LOKI, "queryType": "range"}


def dashboard(uid, title, panels, tags):
    return {"uid": uid, "title": title, "schemaVersion": 39, "version": 1,
            "timezone": "browser", "refresh": "30s", "time": {"from": "now-24h", "to": "now"},
            "tags": tags, "panels": panels}


where = "$__timeFilter(created_at) AND status = 'completed'"
app = [
    panel(1, "Контейнер приложения доступен", "stat", PROM,
          prom('max((time() - container_last_seen{name=~"codesentry-sast-app-.*"}) < bool 60) or vector(0)'), 0, 0, 6, 4,
          description="1 — контейнер наблюдается cAdvisor; это не проверка HTTP и базы данных."),
    panel(2, "Завершённые сканирования", "stat", PG,
          sql(f"SELECT count(created_at) AS value FROM public.scan_runs WHERE {where}", "table"), 6, 0, 6, 4,
          description="По сохранённым результатам за выбранный период. Ошибочные и несохранённые попытки не учитываются."),
    panel(3, "Средняя длительность сканирования", "stat", PG,
          sql(f"SELECT coalesce(avg(duration_ms), 0) / 1000.0 AS value FROM public.scan_runs WHERE {where}", "table"), 12, 0, 6, 4, "s"),
    panel(4, "Просканировано файлов", "stat", PG,
          sql(f"SELECT coalesce(sum(files_scanned), 0) AS value FROM public.scan_runs WHERE {where}", "table"), 18, 0, 6, 4),
    panel(5, "Сканирования по времени", "timeseries", PG,
          sql(f"SELECT $__timeGroupAlias(created_at, '$__interval'), count(created_at) AS scans FROM public.scan_runs WHERE {where} GROUP BY 1 ORDER BY 1"), 0, 4, 12, 8),
    panel(6, "Находки по критичности", "timeseries", PG,
          sql(f"SELECT $__timeGroupAlias(created_at, '$__interval'), coalesce(sum((summary->>'critical')::bigint),0) AS critical, coalesce(sum((summary->>'high')::bigint),0) AS high, coalesce(sum((summary->>'medium')::bigint),0) AS medium, coalesce(sum((summary->>'low')::bigint),0) AS low, coalesce(sum((summary->>'info')::bigint),0) AS info FROM public.scan_runs WHERE {where} GROUP BY 1 ORDER BY 1"), 12, 4, 12, 8,
          description="Сумма находок в сохранённых отчётах; повторные сканирования могут содержать одни и те же находки."),
    panel(7, "Длительность сканирований", "timeseries", PG,
          sql(f"SELECT $__timeGroupAlias(created_at, '$__interval'), avg(duration_ms) / 1000.0 AS seconds FROM public.scan_runs WHERE {where} GROUP BY 1 ORDER BY 1"), 0, 12, 12, 8, "s"),
    panel(8, "Нагрузка CPU приложения", "timeseries", PROM,
          prom('sum(rate(container_cpu_usage_seconds_total{name=~"codesentry-sast-app-.*"}[$__rate_interval]))', "CPU"), 12, 12, 6, 8, "cores"),
    panel(9, "Память приложения", "timeseries", PROM,
          prom('sum(container_memory_working_set_bytes{name=~"codesentry-sast-app-.*"})', "Память"), 18, 12, 6, 8, "bytes"),
    panel(10, "HTTP-ответы по коду", "timeseries", LOKI,
          loki('sum by (status) (rate({job="sast",component="nginx"} | regexp "\\\" (?P<status>[1-5][0-9][0-9]) " [$__interval]))'),
          0, 20, 12, 8, "ops", "По access-логам Nginx; включает запросы к прокси и статике."),
    panel(11, "HTTP-ошибки 5xx", "timeseries", LOKI,
          loki('sum(rate({job="sast",component="nginx"} | regexp "\\\" (?P<status>5[0-9][0-9]) " [$__interval]))'),
          12, 20, 12, 8, "ops", "Ошибки, записанные в access-лог Nginx."),
    panel(12, "Проверено строк", "stat", PG,
          sql(f"SELECT coalesce(sum(scanned_lines), 0) AS value FROM public.scan_runs WHERE {where}", "table"), 0, 28, 6, 4),
    panel(13, "Находки critical и high", "stat", PG,
          sql(f"SELECT coalesce(sum(coalesce((summary->>'critical')::bigint, 0) + coalesce((summary->>'high')::bigint, 0)), 0) AS value FROM public.scan_runs WHERE {where}", "table"),
          6, 28, 6, 4, description="Сумма по отчётам за выбранный период, не число уникальных уязвимостей."),
    panel(14, "Все находки в отчётах", "stat", PG,
          sql(f"SELECT coalesce(sum((summary->>'total')::bigint), 0) AS value FROM public.scan_runs WHERE {where}", "table"), 12, 28, 6, 4),
    panel(15, "Последнее сканирование", "stat", PG,
          sql("SELECT extract(epoch from max(created_at)) * 1000 AS value FROM public.scan_runs WHERE status = 'completed'", "table"),
          18, 28, 6, 4, "dateTimeAsIso", "Последнее сохранённое сканирование за всё время."),
    panel(16, "Сканирования по языкам", "table", PG,
          sql(f"SELECT language AS \"Язык\", count(created_at) AS \"Сканирования\", coalesce(sum(scanned_lines), 0) AS \"Строки\", round(avg(duration_ms) / 1000.0, 2) AS \"Среднее, с\" FROM public.scan_runs WHERE {where} GROUP BY language ORDER BY count(created_at) DESC LIMIT 10", "table"),
          0, 32, 12, 8, description="До 10 языков с наибольшим числом сохранённых сканирований."),
    panel(17, "HTTP-ошибки 4xx", "timeseries", LOKI,
          loki('sum(rate({job="sast",component="nginx"} | regexp "\\\" (?P<status>4[0-9][0-9]) " [$__interval]))'),
          12, 32, 12, 8, "ops", "Ответы 4xx, записанные в access-лог Nginx."),
]

logs = [
    panel(1, "События в секунду", "timeseries", LOKI,
          loki('sum by (component) (rate({job="sast"}[$__interval]))'), 0, 0, 12, 7, "ops"),
    panel(2, "Ошибки приложения", "timeseries", LOKI,
          loki('sum(count_over_time({job="sast",component="app"} |~ "(?i)error|failed|exception" [$__interval]))'), 12, 0, 12, 7,
          description="Поиск по тексту логов, не гарантирует обнаружение всех ошибок."),
    panel(3, "Логи SAST", "logs", LOKI, loki('{job="sast"}'), 0, 7, 24, 16,
          description="Логи приложения и Nginx. Параметры запроса в Nginx удаляются при сборе; IP-адреса могут присутствовать."),
]

for name, data in [("sast-application.json", dashboard("sast-application", "SAST — прикладной мониторинг", app, ["sast"])),
                   ("sast-logs.json", dashboard("sast-logs", "SAST — логи", logs, ["sast", "logs"]))]:
    (HERE / name).write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
