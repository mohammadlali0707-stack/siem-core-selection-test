"""Before/after evidence: panel reads real alerts, new synthetic event updates list."""
import json, os, subprocess, sys, time, urllib.request
from datetime import datetime, timedelta, timezone
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import integrated_test as it

def panel_alerts():
    with urllib.request.urlopen("http://127.0.0.1:8766/api/alerts", timeout=30) as r:
        return json.loads(r.read().decode())["alerts"]

def main():
    evidence = {}
    proc = subprocess.Popen([sys.executable, "scripts/panel_server.py"],
                            env={**os.environ, "PANEL_PORT": "8766"})
    try:
        for _ in range(30):
            try:
                evidence["before"] = panel_alerts(); break
            except Exception:
                time.sleep(2)
        now = datetime.now(timezone.utc)
        lines = []
        for i in range(6):
            e = {"@timestamp": it.iso(now - timedelta(minutes=3 - i * 0.4)),
                 "user_name": "newbf", "source_ip": "192.0.2.50",
                 "event_auth_result": "failure", "service": "ssh",
                 "scenario": "panel_new_event"}
            lines += [json.dumps({"index": {"_index": it.INDEX}}), json.dumps(e)]
        s, b = it.call("POST", "/_bulk?refresh=true", "\n".join(lines) + "\n", ndjson=True)
        evidence["new_event_ingest"] = {"status": s, "errors": b.get("errors"), "events": 6}
        s, b = it.call("GET", "/_plugins/_alerting/monitors/_search",
                       {"query": {"match": {"monitor.name": "brute-force"}}})
        hits = b.get("hits", {}).get("hits", []) if isinstance(b, dict) else []
        mid = hits[0]["_id"] if hits else ""
        evidence["brute_force_monitor_found"] = bool(mid)
        s, b = it.call("POST", f"/_plugins/_alerting/monitors/{mid}/_execute")
        evidence["execute_status"] = s
        time.sleep(3)
        evidence["after"] = panel_alerts()
        before_ids = {a["id"] for a in evidence["before"]}
        evidence["new_alerts"] = [a for a in evidence["after"] if a["id"] not in before_ids]
        with urllib.request.urlopen("http://127.0.0.1:8766/", timeout=30) as r:
            evidence["ui_status"] = r.status
            evidence["ui_has_title"] = "پنل هشدارهای SIEM" in r.read().decode()
    finally:
        proc.terminate()
    os.makedirs("results", exist_ok=True)
    with open("results/panel-evidence.json", "w") as f:
        json.dump(evidence, f, indent=2, ensure_ascii=False)
    print(json.dumps({"before": len(evidence.get("before", [])),
                      "after": len(evidence.get("after", [])),
                      "new": evidence.get("new_alerts")}, ensure_ascii=False))

if __name__ == "__main__":
    main()
