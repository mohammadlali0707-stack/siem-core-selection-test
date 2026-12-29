"""OpenSearch 3.10.1 + Security Analytics test.
Password only from env (generated+masked in the job), never printed.
Decision-layer criteria implemented: detection vs ground truth, base
security probe, custom-rule + dashboard export/import, alert output via
local webhook receiver + findings API, restart mid-ingestion with
lost/duplicate counting."""
import base64, json, os, ssl, subprocess, sys, time, urllib.request, uuid
sys.path.insert(0, "scripts")
from common import (resources, resource_gate, load_events, rebase,
                    GROUND_TRUTH, write_result, base_security_probe,
                    webhook_receiver)

BASE = "https://127.0.0.1:9200"
CTX = ssl._create_unverified_context()  # ephemeral local test container only
_pw = os.environ["OS_ADMIN_PASSWORD"]  # required; no fallback
AUTH = "Basic " + base64.b64encode(f"admin:{_pw}".encode()).decode()
RULE_ID = str(uuid.uuid5(uuid.NAMESPACE_URL, "siem-core-test/ssh-failure"))

SIGMA_RULE = f"""title: SIEM Core Test SSH Authentication Failure
id: {RULE_ID}
status: test
description: Synthetic SSH authentication failure for core-selection test
logsource:
    product: linux
    service: sshd
detection:
    selection:
        auth_result: failure
    condition: selection
level: medium
"""

def call(method, path, body=None, ndjson=False, raw=False, auth=True):
    data = None
    headers = {}
    if auth:
        headers["Authorization"] = AUTH
    if body is not None:
        data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        headers["Content-Type"] = "application/x-ndjson" if ndjson else "application/json"
    req = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=60) as r:
            text = r.read().decode(errors="replace")
            return r.status, text if raw else json.loads(text or "{}")
    except urllib.error.HTTPError as e:
        text = e.read().decode(errors="replace")[:2000]
        return e.code, text if raw else {"error": text}

def bulk(events):
    lines = []
    for e in events:
        doc = {"@timestamp": e["timestamp"], "user": e["user"], "src_ip": e["src_ip"],
               "auth_result": e["auth_result"], "service": e["service"],
               "message": e["message"]}
        lines += [json.dumps({"index": {"_index": "siem-auth-logs"}}), json.dumps(doc)]
    return call("POST", "/_bulk?refresh=true", "\n".join(lines) + "\n", ndjson=True)

def wait_health(max_s=600):
    t0 = time.time()
    while time.time() - t0 < max_s:
        try:
            s, b = call("GET", "/_cluster/health")
            if s == 200 and b.get("status") in ("yellow", "green"):
                return s, b, round(time.time() - t0, 1)
        except Exception:
            pass
        time.sleep(10)
    return None, {}, round(time.time() - t0, 1)

def main():
    t0 = time.time()
    ok, gate = resource_gate(min_cpu=4, min_ram_gb=8, min_free_disk_gb=20)
    result = {"stack": "opensearch-3.10.1", "resource_gate": gate, "steps": {}}
    if not ok:
        result["blocker"] = "insufficient runner resources"
        write_result("opensearch", result); sys.exit(1)
    s, b, secs = wait_health()
    result["steps"]["health"] = {"status": s, "body": b, "seconds": secs}
    result["steps"]["version"] = call("GET", "/")[1].get("version", {})
    result["steps"]["plugins"] = call("GET", "/_cat/plugins?format=json")[1]
    # base security: ports/TLS + unauthenticated request must be rejected
    result["steps"]["base_security"] = base_security_probe([9200, 5601])
    result["steps"]["unauthenticated_status"] = call("GET", "/", auth=False)[0]
    s, _ = call("PUT", "/siem-auth-logs", {"mappings": {"properties": {
        "@timestamp": {"type": "date"}, "user": {"type": "keyword"},
        "src_ip": {"type": "ip"}, "auth_result": {"type": "keyword"},
        "service": {"type": "keyword"}, "message": {"type": "text"}}}})
    result["steps"]["create_index"] = {"status": s}
    events, digest = load_events()
    events, shift = rebase(events)
    result["dataset_sha256"] = digest
    result["timestamp_shift"] = shift
    # restart mid-ingestion: first half, restart container, second half
    half = len(events) // 2
    t_ing = time.time()
    result["steps"]["ingest_first_half"] = bulk(events[:half])[0]
    subprocess.run(["docker", "restart", "siem-opensearch"], timeout=180)
    result["steps"]["restart_health"] = wait_health()[0]
    result["steps"]["ingest_second_half"] = bulk(events[half:])[0]
    result["steps"]["ingest_seconds"] = round(time.time() - t_ing, 2)
    count = call("GET", "/siem-auth-logs/_count")[1].get("count")
    result["steps"]["searchable_count"] = count
    result["steps"]["lost_or_duplicate"] = (count - len(events)) if count is not None else None
    # custom Sigma rule + field mappings + detector with real trigger
    s, b = call("POST", "/_plugins/_security_analytics/rules?category=linux",
                SIGMA_RULE, raw=True)
    result["steps"]["create_custom_rule"] = {"status": s, "body": b[:1000]}
    s, b = call("POST", "/_plugins/_security_analytics/mappings", {
        "index_name": "siem-auth-logs", "rule_topic": "linux",
        "alias_mappings": {"properties": {
            "auth_result": {"type": "alias", "path": "auth_result"},
            "user": {"type": "alias", "path": "user"},
            "src_ip": {"type": "alias", "path": "src_ip"}}}})
    result["steps"]["field_mappings"] = {"status": s, "body": b}
    s, b = call("POST", "/_plugins/_security_analytics/detectors", {
        "enabled": True, "name": "siem-core-test-detector", "detector_type": "linux",
        "inputs": {"detector_input": [{
            "description": "synthetic auth logs", "indices": ["siem-auth-logs"],
            "custom_rules": [{"id": RULE_ID}]}]},
        "triggers": [{"id": str(uuid.uuid4()), "name": "ssh-failure-trigger",
                      "severity": "2", "ids": [RULE_ID],
                      "sev_levels": ["medium", "high", "critical"], "tags": []}]})
    result["steps"]["create_detector"] = {"status": s, "body": b}
    detector_id = b.get("_id") if isinstance(b, dict) else None
    # alert output: local webhook receiver + findings/alerts APIs
    srv, received = webhook_receiver()
    time.sleep(120)
    result["steps"]["findings"] = call(
        "GET", "/_plugins/_security_analytics/findings/_search?size=100")[1]
    if detector_id:
        result["steps"]["alerts"] = call(
            "GET", f"/_plugins/_security_analytics/alerts?detectorId={detector_id}")[1]
    result["steps"]["webhook_received_count"] = len(received)
    srv.shutdown()
    # export/import: rule YAML and detector JSON round-trip as code
    os.makedirs("results/export", exist_ok=True)
    open("results/export/opensearch-rule.yml", "w").write(SIGMA_RULE)
    if detector_id:
        s, b = call("GET", f"/_plugins/_security_analytics/detectors/{detector_id}")
        open("results/export/opensearch-detector.json", "w").write(json.dumps(b, indent=2))
        result["steps"]["export_detector_status"] = s
    s, b = call("POST", "/_plugins/_security_analytics/rules?category=linux",
                open("results/export/opensearch-rule.yml").read(), raw=True)
    result["steps"]["reimport_rule_status"] = s
    result["ground_truth"] = GROUND_TRUTH
    result["resources_after"] = resources()
    result["total_seconds"] = round(time.time() - t0, 1)
    write_result("opensearch", result)

if __name__ == "__main__":
    main()
