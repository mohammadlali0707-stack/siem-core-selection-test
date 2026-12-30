"""Threshold brute-force test in OpenSearch Alerting (bucket-level monitor).

Scope: >=5 authentication failures for the same (user_name, source_ip)
pair within 5 minutes -> one alert per bucket. This is an Alerting
bucket-level monitor with terms grouping, not a Security Analytics
correlation rule. Synthetic data only; password only from env.
"""
import base64, json, os, ssl, time, urllib.request, urllib.error
from datetime import datetime, timedelta, timezone

BASE = "https://127.0.0.1:9200"
CTX = ssl._create_unverified_context()  # ephemeral local test container only
_pw = os.environ["OS_ADMIN_PASSWORD"]
AUTH = "Basic " + base64.b64encode(f"admin:{_pw}".encode()).decode()
INDEX = "threshold-auth-logs"

def call(method, path, body=None, ndjson=False, timeout=60):
    data = None; headers = {"Authorization": AUTH}
    if body is not None:
        data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        headers["Content-Type"] = "application/x-ndjson" if ndjson else "application/json"
    req = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=timeout) as r:
            text = r.read().decode(errors="replace")
            return r.status, json.loads(text or "{}")
    except urllib.error.HTTPError as e:
        return e.code, {"error": e.read().decode(errors="replace")[:2000]}
    except Exception as e:
        return None, {"error": f"{type(e).__name__}: {e}"}

def wait_health(max_s=600):
    t0 = time.time()
    while time.time() - t0 < max_s:
        s, b = call("GET", "/_cluster/health")
        if s == 200 and isinstance(b, dict) and b.get("status") in ("yellow", "green"):
            return s, round(time.time() - t0, 1)
        time.sleep(25)
    return None, round(time.time() - t0, 1)

def scenarios(now):
    """(name, expected_alert, [(user, ip, result, minutes_ago), ...])"""
    F, S = "failure", "success"
    return [
        ("P1_10_failures_5min", True,
         [("pos10", "192.0.2.10", F, 4 - i * 0.4) for i in range(10)]),
        ("P2_exactly_5_failures_5min", True,
         [("pos5", "192.0.2.11", F, 4 - i) for i in range(5)]),
        ("N1_4_failures", False,
         [("neg4", "192.0.2.12", F, 3 - i * 0.5) for i in range(4)]),
        ("N2_6_failures_spread_30min", False,
         [("spread", "192.0.2.13", F, 30 - i * 6) for i in range(6)]),
        ("N3_different_users_same_ip", False,
         [("diffa", "192.0.2.14", F, 3 - i * 0.5) for i in range(4)] +
         [("diffb", "192.0.2.14", F, 3 - i * 0.5) for i in range(4)]),
        ("N4_different_ips_same_user", False,
         [("diffip", "192.0.2.15", F, 3 - i * 0.5) for i in range(4)] +
         [("diffip", "192.0.2.16", F, 3 - i * 0.5) for i in range(4)]),
        ("N5_4_failures_2_successes", False,
         [("mix", "192.0.2.17", F, 3 - i * 0.5) for i in range(4)] +
         [("mix", "192.0.2.17", S, 1), ("mix", "192.0.2.17", S, 0.5)]),
    ]

def main():
    result = {"test": "opensearch-alerting-bucket-threshold-webhook", "index": INDEX,
              "threshold": ">=5 failures per (user_name, source_ip) in 5 minutes",
              "steps": {}}
    s, secs = wait_health()
    result["steps"]["health"] = {"status": s, "seconds": secs}
    result["steps"]["version"] = call("GET", "/")[1].get("version", {})
    s, b = call("PUT", f"/{INDEX}", {"mappings": {"properties": {
        "@timestamp": {"type": "date"}, "user_name": {"type": "keyword"},
        "source_ip": {"type": "ip"}, "event_auth_result": {"type": "keyword"},
        "service": {"type": "keyword"}, "scenario": {"type": "keyword"}}}})
    result["steps"]["create_index"] = {"status": s, "body": b}

    s, b = call("POST", "/_plugins/_notifications/configs", {"config": {
        "name": "loopback-webhook", "description": "isolated loopback receiver",
        "config_type": "webhook", "is_enabled": True,
        "webhook": {"url": "http://127.0.0.1:8765/hook"}}}, timeout=120)
    result["steps"]["create_channel"] = {"status": s, "body": b}
    channel_id = b.get("config_id") if isinstance(b, dict) else None
    result["channel_id"] = channel_id
    if channel_id:
        result["steps"]["channel_readback"] = dict(zip(
            ("status", "body"),
            call("GET", f"/_plugins/_notifications/configs/{channel_id}")))
    result["steps"]["test_send"] = dict(zip(("status", "body"), call(
        "POST", f"/_plugins/_notifications/feature/test/{channel_id}", {}, timeout=120))) if channel_id else None
    time.sleep(5)
    try:
        with open("results/deliveries.jsonl") as fh:
            test_deliveries = [json.loads(x) for x in fh if x.strip()]
    except FileNotFoundError:
        test_deliveries = []
    result["steps"]["test_deliveries"] = test_deliveries
    delivery_offset = len(test_deliveries)
    monitor = {
        "name": "threshold-brute-force-monitor", "type": "monitor",
        "monitor_type": "bucket_level_monitor", "enabled": True,
        "schedule": {"period": {"interval": 1, "unit": "MINUTES"}},
        "inputs": [{"search": {"indices": [INDEX], "query": {
            "size": 0,
            "query": {"bool": {"filter": [
                {"term": {"event_auth_result": "failure"}},
                {"range": {"@timestamp": {
                    "gte": "{{period_end}}||-6m", "lte": "{{period_end}}",
                    "format": "epoch_millis"}}}]}},
            "aggs": {"by_user_ip": {
                "composite": {"size": 100, "sources": [
                    {"user_name": {"terms": {"field": "user_name"}}},
                    {"source_ip": {"terms": {"field": "source_ip"}}}]},
                "aggs": {"failure_count": {
                    "value_count": {"field": "user_name"}}}}}}}}],
        "triggers": [{"bucket_level_trigger": {
            "name": "brute-force-threshold", "severity": "2",
            "condition": {"parent_bucket_path": "by_user_ip",
                          "buckets_path": {"count_var": "_count"},
                          "script": {"source": "params.count_var >= 5",
                                     "lang": "painless"}},
            "actions": [{
                "name": "loopback-webhook-action",
                "destination_id": channel_id,
                "subject_template": {"source": "threshold-brute-force"},
                "message_template": {"source":
                    "{{#ctx.newAlerts}}bucket_keys={{bucket_keys}} {{/ctx.newAlerts}}"
                    "buckets={{#ctx.results.0.aggregations.by_user_ip.buckets}}"
                    "{{key.user_name}},{{key.source_ip}}={{doc_count}};"
                    "{{/ctx.results.0.aggregations.by_user_ip.buckets}}"},
                "throttle_enabled": False}]}}]}
    result["monitor_definition"] = monitor
    s, b = call("POST", "/_plugins/_alerting/monitors", monitor, timeout=120)
    result["steps"]["create_monitor"] = {"status": s, "body": b}
    monitor_id = b.get("_id") if isinstance(b, dict) else None
    result["monitor_id"] = monitor_id
    # verify monitor target before ingestion/scoring
    if monitor_id:
        s, b = call("GET", f"/_plugins/_alerting/monitors/{monitor_id}")
        result["steps"]["monitor_readback"] = {"status": s, "body": b}
        try:
            result["monitor_target_indices"] = \
                b["monitor"]["inputs"][0]["search"]["indices"]
        except Exception:
            result["monitor_target_indices"] = None

    now = datetime.now(timezone.utc)
    scens = scenarios(now)
    result["scenarios"] = [{"name": n, "expected_alert": e, "events": len(evs)}
                           for n, e, evs in scens]
    lines = []
    for name, _exp, evs in scens:
        for user, ip, res, mins_ago in evs:
            ts = now - timedelta(minutes=mins_ago)
            doc = {"@timestamp": ts.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                   "user_name": user, "source_ip": ip,
                   "event_auth_result": res, "service": "sshd",
                   "scenario": name}
            lines += [json.dumps({"index": {"_index": INDEX}}), json.dumps(doc)]
    s, b = call("POST", "/_bulk?refresh=true", "\n".join(lines) + "\n", ndjson=True)
    result["steps"]["ingest"] = {"status": s, "errors": b.get("errors") if isinstance(b, dict) else b}
    result["expected_event_count"] = sum(len(evs) for _n, _e, evs in scens)
    result["steps"]["index_count"] = call("GET", f"/{INDEX}/_count")[1]
    # per-pair failure counts inside the same 5-minute window, from source data
    agg = {"size": 0, "query": {"bool": {"filter": [
        {"term": {"event_auth_result": "failure"}},
        {"range": {"@timestamp": {"gte": "now-5m", "lte": "now"}}}]}},
        "aggregations": {"by_user": {"terms": {"field": "user_name", "size": 100},
            "aggregations": {"by_ip": {"terms": {"field": "source_ip", "size": 100}}}}}}
    result["steps"]["window_pair_counts"] = call("POST", f"/{INDEX}/_search", agg)[1]

    if monitor_id:
        s, b = call("POST",
                    f"/_plugins/_alerting/monitors/{monitor_id}/_execute?dryrun=false",
                    {}, timeout=120)
        result["steps"]["execute_monitor"] = {"status": s, "body": b}
        time.sleep(25)
        result["steps"]["alerts"] = call(
            "GET", f"/_plugins/_alerting/monitors/alerts?monitorId={monitor_id}&size=100")[1]
    deliveries = []
    try:
        with open("results/deliveries.jsonl") as fh:
            deliveries = [json.loads(line) for line in fh if line.strip()]
    except FileNotFoundError:
        deliveries = []
    result["steps"]["deliveries"] = deliveries[delivery_offset:]
    result["valid"] = bool(channel_id and monitor_id)
    os.makedirs("results", exist_ok=True)
    with open("results/webhook-result.json", "w") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
    print(json.dumps({"monitor_id": monitor_id,
                      "index_count": result["steps"]["index_count"],
                      "expected": result["expected_event_count"]}))

if __name__ == "__main__":
    main()
