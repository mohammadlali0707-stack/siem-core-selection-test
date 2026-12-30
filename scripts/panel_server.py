"""Read-only Persian SIEM panel backend connected to local OpenSearch."""
import base64, json, os, ssl, urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

OS_BASE = os.environ.get("OS_BASE", "https://127.0.0.1:9200")
_pw = os.environ["OS_ADMIN_PASSWORD"]
AUTH = "Basic " + base64.b64encode(f"admin:{_pw}".encode()).decode()
CTX = ssl._create_unverified_context()
PRIORITY = {"success-after-failures": ("موفقیت پس از شکست‌ها", "بالاترین", 0),
            "brute-force": ("حملهٔ حدس رمز", "بالا", 1),
            "password-spraying": ("پاشش رمز عبور", "بالا", 1)}
UI = Path(__file__).with_name("panel_ui.html").read_text(encoding="utf-8")

def fetch_alerts():
    body = json.dumps({"size": 100, "sort": [{"start_time": "desc"}],
                       "query": {"match_all": {}}}).encode()
    req = urllib.request.Request(
        OS_BASE + "/.opensearch-alerting-alerts*/_search", data=body,
        headers={"Authorization": AUTH, "Content-Type": "application/json"},
        method="POST")
    with urllib.request.urlopen(req, context=CTX, timeout=30) as r:
        data = json.loads(r.read().decode())
    alerts = []
    for hit in data.get("hits", {}).get("hits", []):
        s = hit.get("_source", {})
        name = s.get("monitor_name", "")
        label, priority, rank = PRIORITY.get(name, (name, "متوسط", 2))
        alerts.append({"id": hit.get("_id"), "type": label, "monitor": name,
                       "priority": priority, "rank": rank,
                       "start_time": s.get("start_time"),
                       "bucket_keys": s.get("agg_alert_content", {}).get("bucket_keys"),
                       "state": s.get("state")})
    alerts.sort(key=lambda a: (a["rank"], -(a["start_time"] or 0)))
    return alerts

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/api/alerts":
            try:
                payload = json.dumps({"alerts": fetch_alerts()}, ensure_ascii=False).encode()
                code = 200
            except Exception as e:
                payload = json.dumps({"error": type(e).__name__}).encode(); code = 502
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
        else:
            payload = UI.encode(); self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload))); self.end_headers()
        self.wfile.write(payload)
    def log_message(self, *args):
        pass

if __name__ == "__main__":
    HTTPServer(("127.0.0.1", int(os.environ.get("PANEL_PORT", "8766"))), Handler).serve_forever()
