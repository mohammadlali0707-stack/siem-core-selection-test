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
status: experimental
description: Synthetic SSH authentication failure for core-selection test
author: SIEM core-selection test
date: 2026/12/29
modified: 2026/12/29
references:
    - https://docs.opensearch.org/latest/security-analytics/api-tools/rule-api/
tags:
    - attack.credential_access
logsource:
    product: linux
    service: sshd
detection:
    selection:
        auth_result: failure
    condition: selection
level: medium
falsepositives:
    - Unknown
"""

def call(method, path, body=None, ndjson=False, raw=False, auth=True,
         timeout=60):
    data = None
    headers = {}
    if auth:
        headers["Authorization"] = AUTH
    if body is not None:
        data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        headers["Content-Type"] = "application/x-ndjson" if ndjson else "application/json"
    req = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=timeout) as r:
            text = r.read().decode(errors="replace")
            return r.status, text if raw else json.loads(text or "{}")
    except urllib.error.HTTPError as e:
        text = e.read().decode(errors="replace")[:2000]
        return e.code, text if raw else {"error": text}
    except Exception as e:  # timeout / connection error: record, do not crash
        msg = f"{type(e).__name__}: {e}"
        return None, msg if raw else {"error": msg}

def default_password_test():
    """Try vendor-default credential pairs; record status only, no values."""
    out = {}
    for user in ["admin", "kibanaserver"]:
        cred = base64.b64encode(f"{user}:{user}".encode()).decode()
        req = urllib.request.Request(BASE + "/", headers={"Authorization": "Basic " + cred})
        try:
            with urllib.request.urlopen(req, context=CTX, timeout=30) as r:
                out[user] = r.status
        except urllib.error.HTTPError as e:
            out[user] = e.code
        except Exception as e:
            out[user] = f"error: {type(e).__name__}"
    return out

def dashboards_call(method, path, body=None, raw=False):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request("http://127.0.0.1:5601" + path, data=data,
        method=method, headers={"Authorization": AUTH, "osd-xsrf": "true",
                                "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            text = r.read().decode(errors="replace")
            return r.status, text if raw else json.loads(text or "{}")
    except urllib.error.HTTPError as e:
        text = e.read().decode(errors="replace")[:2000]
        return e.code, text if raw else {"error": text}
    except Exception as e:  # timeout / connection error: record, do not crash
        msg = f"{type(e).__name__}: {e}"
        return None, msg if raw else {"error": msg}

def bulk(events):
    lines = []
    for e in events:
        # Index field names differ from Sigma field names: an alias named
        # e.g. "user" cannot replace the existing keyword mapper "user"
        # (run 52562218384: mapper [user] type conflict).
        doc = {"@timestamp": e["timestamp"], "user_name": e["user"],
               "source_ip": e["src_ip"],
               "event_auth_result": e["auth_result"], "service": e["service"],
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
    result["steps"]["default_password_status"] = default_password_test()
    s, _ = call("PUT", "/siem-auth-logs", {"mappings": {"properties": {
        "@timestamp": {"type": "date"}, "user_name": {"type": "keyword"},
        "source_ip": {"type": "ip"}, "event_auth_result": {"type": "keyword"},
        "service": {"type": "keyword"}, "message": {"type": "text"}}}})
    result["steps"]["create_index"] = {"status": s}
    events, digest = load_events()
    events, rebase_info = rebase(events)
    result["dataset_sha256"] = digest
    result["event_time_range"] = rebase_info
    # custom Sigma rule + field mappings + detector with real trigger.
    # Security Analytics can lag cluster health; retry rule creation with a
    # longer timeout and record attempts (run 52558322031 timed out here).
    def find_custom_rule():
        """Return generated _id if our Sigma rule already exists, else None.
        A timed-out create may still have succeeded server-side; retrying
        with the same Sigma id then fails (run 52562218384 attempt 2: 500)."""
        ss, bb = call("POST",
                      "/_plugins/_security_analytics/rules/_search?pre_packaged=false",
                      {"from": 0, "size": 100, "query": {"match_all": {}}})
        if ss == 200 and isinstance(bb, dict):
            for hit in bb.get("hits", {}).get("hits", []):
                if RULE_ID in json.dumps(hit.get("_source", {})):
                    return hit.get("_id")
        return None
    rule_attempts = []
    s, b = None, ""
    generated_rule_id = None
    for attempt in range(1, 6):
        s, b = call("POST", "/_plugins/_security_analytics/rules?category=linux",
                    SIGMA_RULE, raw=True, timeout=120)
        rule_attempts.append({"attempt": attempt, "status": s,
                              "body": b[:500] if isinstance(b, str) else b})
        if s in (200, 201):
            try:
                generated_rule_id = json.loads(b).get("_id")
            except Exception:
                generated_rule_id = None
            break
        # timeout or 5xx: the rule may exist already; look before retrying
        generated_rule_id = find_custom_rule()
        if generated_rule_id:
            rule_attempts.append({"attempt": attempt,
                                  "note": "rule found by search after failure",
                                  "generated_rule_id": generated_rule_id})
            s = 200
            break
        if s is not None and s < 500:
            break
        time.sleep(30)
    result["steps"]["create_custom_rule"] = {
        "status": s, "body": b[:1000] if isinstance(b, str) else b,
        "generated_rule_id": generated_rule_id,
        "attempts": rule_attempts}
    s, b = call("POST", "/_plugins/_security_analytics/mappings", {
        "index_name": "siem-auth-logs", "rule_topic": "linux",
        "partial": True,
        "alias_mappings": {"properties": {
            "auth_result": {"type": "alias", "path": "event_auth_result"},
            "user": {"type": "alias", "path": "user_name"},
            "src_ip": {"type": "alias", "path": "source_ip"}}}})
    result["steps"]["field_mappings"] = {"status": s, "body": b}
    # mapping proof for the Sigma rule field auth_result
    result["steps"]["mappings_view"] = call(
        "GET", "/_plugins/_security_analytics/mappings/view",
        {"index_name": "siem-auth-logs", "rule_topic": "linux"})[1]
    result["steps"]["mappings_get"] = call(
        "GET", "/_plugins/_security_analytics/mappings?index_name=siem-auth-logs")[1]
    # notification webhook channel -> local receiver (host gateway)
    srv, received = webhook_receiver()
    s, b = call("POST", "/_plugins/_notifications/configs", {
        "config_id": "siem-core-test-webhook",
        "config": {"name": "siem-core-test-webhook", "description": "local receiver",
                   "config_type": "webhook", "is_enabled": True,
                   "webhook": {"url": "http://host.docker.internal:18080/alert"}}})
    result["steps"]["webhook_channel"] = {"status": s, "body": b}
    # Detector payload follows the documented example: inputs is a list of
    # {detector_input: {...}} and a custom rule is referenced by the
    # generated _id from rule creation, not the Sigma UUID
    # (run 52562218384: parsing_exception with the old shape).
    detector_rule_id = generated_rule_id or RULE_ID
    s, b = call("POST", "/_plugins/_security_analytics/detectors", {
        "enabled": True, "name": "siem-core-test-detector", "detector_type": "linux",
        "type": "detector",
        "schedule": {"period": {"interval": 1, "unit": "MINUTES"}},
        "inputs": [{"detector_input": {
            "description": "synthetic auth logs", "indices": ["siem-auth-logs"],
            "custom_rules": [{"id": detector_rule_id}]}}],
        "triggers": [{"id": str(uuid.uuid4()), "name": "ssh-failure-trigger",
                      "severity": "2", "ids": [detector_rule_id],
                      "types": [],
                      "sev_levels": ["medium", "high", "critical"],
                      "tags": ["attack.credential_access"],
                      "actions": [{"id": str(uuid.uuid4()),
                                   "name": "webhook-action",
                                   "destination_id": "siem-core-test-webhook",
                                   "subject_template": {"source": "SIEM test alert",
                                                        "lang": "mustache"},
                                   "message_template": {"source": "detector {{ctx.monitor.name}} triggered",
                                                        "lang": "mustache"},
                                   "throttle_enabled": False}]}]})
    result["steps"]["create_detector"] = {"status": s, "body": b}
    result["steps"]["detector_window"] = {
        "schedule": "1 minute period", "data_rebased_to": "compressed scenario gaps; last event 3 minutes before run (see event_time_range)",
        "note": "detector created before ingestion; findings queried after 120s"}
    detector_id = b.get("_id") if isinstance(b, dict) else None
    # ingestion AFTER detector exists, so its window covers the data;
    # restart mid-ingestion with lost/duplicate counting
    # restart mid-ingestion: first half, restart container, second half
    half = len(events) // 2
    t_ing = time.time()
    result["steps"]["ingest_first_half"] = bulk(events[:half])[0]
    try:
        subprocess.run(["docker", "restart", "siem-opensearch"], timeout=180)
        result["steps"]["restart_container"] = {"status": "ok"}
    except Exception as e:
        result["steps"]["restart_container"] = {
            "status": f"error: {type(e).__name__}: {e}"}
    result["steps"]["restart_health"] = wait_health()[0]
    result["steps"]["ingest_second_half"] = bulk(events[half:])[0]
    result["steps"]["ingest_seconds"] = round(time.time() - t_ing, 2)
    count = call("GET", "/siem-auth-logs/_count")[1].get("count")
    result["steps"]["searchable_count"] = count
    result["steps"]["lost_or_duplicate"] = (count - len(events)) if count is not None else None
    time.sleep(120)
    findings_path = "/_plugins/_security_analytics/findings/_search?size=100"
    if detector_id:
        findings_path += f"&detector_id={detector_id}"
    result["steps"]["findings"] = call("GET", findings_path)[1]
    if detector_id:
        result["steps"]["alerts"] = call(
            "GET", f"/_plugins/_security_analytics/alerts?detector_id={detector_id}")[1]
    result["steps"]["webhook_test_send"] = call(
        "POST", "/_plugins/_notifications/feature/test/siem-core-test-webhook",
        {"message": "SIEM core test webhook proof"})[0]
    time.sleep(5)
    result["steps"]["webhook_received_count"] = len(received)
    srv.shutdown()
    # export/import: rule YAML and detector JSON round-trip as code
    os.makedirs("results/export", exist_ok=True)
    open("results/export/opensearch-rule.yml", "w").write(SIGMA_RULE)
    if detector_id:
        s, b = call("GET", f"/_plugins/_security_analytics/detectors/{detector_id}")
        open("results/export/opensearch-detector.json", "w").write(json.dumps(b, indent=2))
        result["steps"]["export_detector_status"] = s
    reimport_yaml = open("results/export/opensearch-rule.yml").read().replace(
        RULE_ID, str(uuid.uuid4()))
    s, b = call("POST", "/_plugins/_security_analytics/rules?category=linux",
                reimport_yaml, raw=True)
    result["steps"]["reimport_rule_status"] = s
    # dashboard saved-objects export/import round-trip
    dashboards_call("POST", "/api/saved_objects/index-pattern/siem-auth",
                    {"attributes": {"title": "siem-auth-logs", "timeFieldName": "@timestamp"}})
    dashboards_call("POST", "/api/saved_objects/dashboard/siem-core-test",
                    {"attributes": {"title": "SIEM core test", "panelsJSON": "[]"}})
    s, ndjson = dashboards_call("POST", "/api/saved_objects/_export",
        {"objects": [{"type": "dashboard", "id": "siem-core-test"}],
         "includeReferencesDeep": True}, raw=True)
    open("results/export/opensearch-dashboard.ndjson", "w").write(ndjson)
    result["steps"]["dashboard_export_status"] = s
    import subprocess as _sp
    imp = _sp.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
                   "-H", "osd-xsrf: true", "-H", f"Authorization: {AUTH}",
                   "-F", "file=@results/export/opensearch-dashboard.ndjson",
                   "http://127.0.0.1:5601/api/saved_objects/_import?overwrite=true"],
                  capture_output=True, text=True, timeout=60)
    result["steps"]["dashboard_import_status"] = imp.stdout.strip()
    result["ground_truth"] = GROUND_TRUTH
    result["resources_after"] = resources()
    result["total_seconds"] = round(time.time() - t0, 1)
    write_result("opensearch", result)

if __name__ == "__main__":
    main()
