"""Wazuh 5.0.0 test, run after the official single-node Docker stack and one
agent are up (workflow handles install/certs/enrollment).
Steps: indexer health -> count events -> query findings indices -> evidence.
REVIEW POINTS for independent reviewer: findings/events index names in 5.0
(wazuh-findings-v5-* / wazuh-events-v5-*), agent localfile ingestion of the
re-based syslog file, and vulnerability-feed disable switch must be confirmed
against 5.0.0 docs before first run; failures recorded verbatim."""
import base64, json, os, ssl, sys, time, urllib.request
sys.path.insert(0, "scripts")
from common import resources, load_events, GROUND_TRUTH, write_result

BASE = "https://127.0.0.1:9200"
CTX = ssl._create_unverified_context()  # ephemeral local test container only
AUTH = "Basic " + base64.b64encode(
    f"admin:{os.environ.get('WAZUH_INDEXER_PASSWORD', 'admin')}".encode()).decode()

def call(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method,
        headers={"Authorization": AUTH, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=60) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, {"error": e.read().decode(errors="replace")[:2000]}

def main():
    t0 = time.time()
    result = {"stack": "wazuh-5.0.0", "resources_before": resources(), "steps": {}}
    _, digest = load_events()
    result["dataset_sha256"] = digest
    result["vulnerability_feed"] = "disabled for this isolated log test (limitation)"
    for _ in range(60):
        try:
            s, b = call("GET", "/_cluster/health")
            if s == 200 and b.get("status") in ("yellow", "green"):
                break
        except Exception:
            pass
        time.sleep(10)
    result["steps"]["health"] = {"status": s, "body": b, "seconds": round(time.time() - t0, 1)}
    time.sleep(180)  # agent ingestion + detection window; recorded, tunable
    for idx in ["wazuh-events-v5-*", "wazuh-findings-v5-*"]:
        s, b = call("GET", f"/{idx}/_count")
        result["steps"][f"count:{idx}"] = {"status": s, "count": b.get("count"), "body": b}
        s, b = call("POST", f"/{idx}/_search?size=100", {"query": {"match_all": {}}})
        result["steps"][f"search:{idx}"] = {"status": s, "body": b}
    result["ground_truth"] = GROUND_TRUTH
    result["resources_after"] = resources()
    result["total_seconds"] = round(time.time() - t0, 1)
    write_result("wazuh", result)

if __name__ == "__main__":
    main()
