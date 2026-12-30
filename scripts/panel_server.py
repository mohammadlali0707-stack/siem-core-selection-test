"""Read-only Persian SIEM panel backend connected to local OpenSearch."""
import base64, hashlib, json, os, ssl, urllib.request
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
    req = urllib.request.Request(
        OS_BASE + "/_plugins/_alerting/monitors/alerts?size=100",
        headers={"Authorization": AUTH}, method="GET")
    with urllib.request.urlopen(req, context=CTX, timeout=30) as r:
        data = json.loads(r.read().decode())
    alerts = []
    for a in data.get("alerts", []):
        name = a.get("monitor_name", "")
        label, priority, rank = PRIORITY.get(name, (name, "متوسط", 2))
        alerts.append({"id": a.get("id"), "type": label, "monitor": name,
                       "priority": priority, "rank": rank,
                       "start_time": a.get("start_time"),
                       "bucket_keys": a.get("agg_alert_content", {}).get("bucket_keys"),
                       "state": a.get("state")})
    alerts.sort(key=lambda a: (a["rank"], -(a["start_time"] or 0)))
    return alerts

class Handler(BaseHTTPRequestHandler):
    def authorized(self):
        h = self.headers.get("Authorization", "")
        if not h.startswith("Basic "):
            return False
        try:
            user, pw = base64.b64decode(h[6:]).decode().split(":", 1)
        except Exception:
            return False
        return user == os.environ.get("PANEL_USER", "mohammad") and hashlib.sha256(pw.encode()).hexdigest() == os.environ.get("PANEL_PASSWORD_SHA256", "")
    def do_GET(self):
        if not self.authorized():
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="SIEM"')
            self.end_headers()
            return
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
