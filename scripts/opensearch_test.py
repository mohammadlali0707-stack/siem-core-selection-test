"""OpenSearch 3.10.1 + Security Analytics test.
Steps: health -> index+mapping -> ingest re-based synthetic events (scenario
field stripped before ingestion) -> count -> detector (linux log type) ->
findings query -> evidence record. Password comes from env, never printed.
REVIEW POINT for independent reviewer: detector payload / prepackaged rule
selection and findings endpoint shape must be confirmed against 3.10.1 docs
before first run; failures are recorded verbatim in the result JSON."""
import base64, json, os, ssl, sys, time, urllib.request
sys.path.insert(0, "scripts")
from common import resources, load_events, rebase, GROUND_TRUTH, write_result

BASE = "https://127.0.0.1:9200"
CTX = ssl._create_unverified_context()  # ephemeral local test container only
AUTH = "Basic " + base64.b64encode(f"admin:{os.environ['OS_ADMIN_PASSWORD']}".encode()).decode()

def call(method, path, body=None, ndjson=False):
    data = None
    headers = {"Authorization": AUTH}
    if body is not None:
        data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        headers["Content-Type"] = "application/x-ndjson" if ndjson else "application/json"
    req = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=60) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, {"error": e.read().decode(errors="replace")[:2000]}

def main():
    t0 = time.time()
    result = {"stack": "opensearch-3.10.1", "resources_before": resources(), "steps": {}}
    # health wait (max 10 min)
    for _ in range(60):
        try:
            s, b = call("GET", "/_cluster/health")
            if s == 200 and b.get("status") in ("yellow", "green"):
                break
        except Exception:
            pass
        time.sleep(10)
    result["steps"]["health"] = {"status": s, "body": b, "seconds": round(time.time() - t0, 1)}
    result["steps"]["version"] = call("GET", "/")[1].get("version", {})
    result["steps"]["plugins"] = call("GET", "/_cat/plugins?format=json")[1]
    # index with explicit mapping (normalization effort is part of the test)
    s, b = call("PUT", "/siem-auth-logs", {"mappings": {"properties": {
        "@timestamp": {"type": "date"}, "user": {"type": "keyword"},
        "src_ip": {"type": "ip"}, "auth_result": {"type": "keyword"},
        "service": {"type": "keyword"}, "message": {"type": "text"}}}})
    result["steps"]["create_index"] = {"status": s}
    events, digest = load_events()
    events, shift = rebase(events)
    result["dataset_sha256"] = digest
    result["timestamp_shift"] = shift
    lines = []
    for e in events:
        doc = {"@timestamp": e["timestamp"], "user": e["user"], "src_ip": e["src_ip"],
               "auth_result": e["auth_result"], "service": e["service"], "message": e["message"]}
        lines += [json.dumps({"index": {"_index": "siem-auth-logs"}}), json.dumps(doc)]
    t_ing = time.time()
    s, b = call("POST", "/_bulk?refresh=true", "\n".join(lines) + "\n", ndjson=True)
    result["steps"]["ingest"] = {"status": s, "errors": b.get("errors"),
                                 "seconds": round(time.time() - t_ing, 2)}
    s, b = call("GET", "/siem-auth-logs/_count")
    result["steps"]["searchable_count"] = b.get("count")
    # detector: linux log type over the test index (REVIEW POINT, see header)
    s, b = call("POST", "/_plugins/_security_analytics/detectors", {
        "enabled": True, "name": "siem-core-test-detector", "detector_type": "linux",
        "inputs": {"detector_input": [{"description": "synthetic auth logs",
                                        "indices": ["siem-auth-logs"]}]},
        "triggers": []})
    result["steps"]["create_detector"] = {"status": s, "body": b}
    time.sleep(120)  # detector schedule window; recorded, tunable after review
    s, b = call("GET", "/_plugins/_security_analytics/findings/_search?size=100")
    result["steps"]["findings"] = {"status": s, "body": b}
    result["ground_truth"] = GROUND_TRUTH
    result["resources_after"] = resources()
    result["total_seconds"] = round(time.time() - t0, 1)
    write_result("opensearch", result)

if __name__ == "__main__":
    main()
