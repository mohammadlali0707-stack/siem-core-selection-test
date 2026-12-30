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
INDEX = "spraying-auth-logs"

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
        time.sleep(10)
    return None, round(time.time() - t0, 1)

def scenarios(now):
    """(name, expected_alert, [(user, ip, result, minutes_ago), ...])"""
    F, S = "failure", "success"
    def spread(users, ip, count, span_min):
        return [(users[i % len(users)], ip, F, span_min - i * (span_min / max(count - 1, 1)))
                for i in range(count)]
    return [
        ("P1_8_failures_4_users_10min", True,
         spread(["sp1a", "sp1b", "sp1c", "sp1d"], "192.0.2.20", 8, 9)),
        ("P2_12_failures_6_users_10min", True,
         spread(["sp2a", "sp2b", "sp2c", "sp2d", "sp2e", "sp2f"], "192.0.2.21", 12, 9)),
        ("N1_brute_force_one_user_10_failures", False,
         spread(["brute"], "192.0.2.22", 10, 9)),
        ("N2_below_threshold_6_failures_3_users", False,
         spread(["low1", "low2", "low3"], "192.0.2.23", 6, 9)),
        ("N3_spread_60min_12_failures_6_users", False,
         spread(["spr1", "spr2", "spr3", "spr4", "spr5", "spr6"], "192.0.2.24", 12, 60)),
        ("N4_only_2_users_8_failures", False,
         spread(["two1", "two2"], "192.0.2.25", 8, 9)),
        ("N5_successes_not_counted_6_failures_4_users_4_successes", False,
         spread(["mix1", "mix2", "mix3", "mix4"], "192.0.2.26", 6, 9) +
         [("mix1", "192.0.2.26", S, 1), ("mix2", "192.0.2.26", S, 1),
          ("mix3", "192.0.2.26", S, 0.5), ("mix4", "192.0.2.26", S, 0.5)]),
    ]

def main():
    result = {"test": "opensearch-alerting-password-spraying", "index": INDEX,
              "threshold": ">=8 failures from one source_ip across >=4 distinct users in 10 minutes",
              "steps": {}}
    s, secs = wait_health()
    result["steps"]["health"] = {"status": s, "seconds": secs}
    result["steps"]["version"] = call("GET", "/")[1].get("version", {})
    s, b = call("PUT", f"/{INDEX}", {"mappings": {"properties": {
        "@timestamp": {"type": "date"}, "user_name": {"type": "keyword"},
        "source_ip": {"type": "ip"}, "event_auth_result": {"type": "keyword"},
        "service": {"type": "keyword"}, "scenario": {"type": "keyword"}}}})
    result["steps"]["create_index"] = {"status": s, "body": b}

    monitor = {
        "name": "password-spraying-monitor", "type": "monitor",
        "monitor_type": "bucket_level_monitor", "enabled": True,
        "schedule": {"period": {"interval": 1, "unit": "MINUTES"}},
        "inputs": [{"search": {"indices": [INDEX], "query": {
            "size": 0,
            "query": {"bool": {"filter": [
                {"term": {"event_auth_result": "failure"}},
                {"range": {"@timestamp": {
                    "gte": "{{period_end}}||-11m", "lte": "{{period_end}}",
                    "format": "epoch_millis"}}}]}},
            "aggs": {"by_ip": {
                "composite": {"size": 100, "sources": [
                    {"source_ip": {"terms": {"field": "source_ip"}}}]},
                "aggs": {"distinct_users": {
                    "cardinality": {"field": "user_name"}}}}}}}}],
        "triggers": [{"bucket_level_trigger": {
            "name": "password-spraying-threshold", "severity": "2",
            "condition": {"parent_bucket_path": "by_ip",
                          "buckets_path": {"count_var": "_count", "users_var": "distinct_users"},
                          "script": {"source": "params.count_var >= 8 && params.users_var >= 4",
                                     "lang": "painless"}},
            "actions": []}}]}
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
        {"range": {"@timestamp": {"gte": "now-10m", "lte": "now"}}}]}},
        "aggregations": {"by_user": {"terms": {"field": "user_name", "size": 100},
            "aggregations": {"by_ip": {"terms": {"field": "source_ip", "size": 100}}}}}}
    result["steps"]["window_pair_counts"] = call("POST", f"/{INDEX}/_search", agg)[1]

    if monitor_id:
        s, b = call("POST",
                    f"/_plugins/_alerting/monitors/{monitor_id}/_execute?dryrun=false",
                    {}, timeout=120)
        result["steps"]["execute_monitor"] = {"status": s, "body": b}
        time.sleep(10)
        result["steps"]["alerts"] = call(
            "GET", f"/_plugins/_alerting/monitors/alerts?monitorId={monitor_id}&size=100")[1]
    os.makedirs("results", exist_ok=True)
    with open("results/spraying-result.json", "w") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
    print(json.dumps({"monitor_id": monitor_id,
                      "index_count": result["steps"]["index_count"],
                      "expected": result["expected_event_count"]}))

if __name__ == "__main__":
    main()
