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
INDEX = "success-after-auth-logs"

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
    def fails(user, ip, start_ago, count):
        return [(user, ip, F, start_ago - i) for i in range(count)]
    return [
        ("P1_6_failures_success_2min_after_last", True,
         fails("sa1", "192.0.2.30", 14, 6) + [("sa1", "192.0.2.30", S, 7)]),
        ("P2_exactly_5_failures_success_5min_after_fifth", True,
         fails("sa2", "192.0.2.31", 15, 5) + [("sa2", "192.0.2.31", S, 6)]),
        ("N1_no_success_6_failures", False,
         fails("sa3", "192.0.2.32", 14, 6)),
        ("N2_4_failures_then_success", False,
         fails("sa4", "192.0.2.33", 14, 4) + [("sa4", "192.0.2.33", S, 8)]),
        ("N3_success_first_then_6_failures", False,
         [("sa5", "192.0.2.34", S, 16)] + fails("sa5", "192.0.2.34", 14, 6)),
        ("N4_failures_pair_a_success_pair_b", False,
         fails("sa6a", "192.0.2.35", 14, 6) + [("sa6b", "192.0.2.35", S, 7)]),
        ("N5_success_30min_after_fifth_failure", False,
         fails("sa7", "192.0.2.36", 40, 5) + [("sa7", "192.0.2.36", S, 6)]),
        ("N6_success_from_different_ip", False,
         fails("sa8", "192.0.2.37", 14, 6) + [("sa8", "192.0.2.38", S, 7)]),
    ]

def main():
    result = {"test": "opensearch-alerting-success-after-failures", "index": INDEX,
              "threshold": ">=5 failures then success for same (user_name, source_ip), success within 10 minutes after fifth failure",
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
        "name": "success-after-failures-monitor", "type": "monitor",
        "monitor_type": "bucket_level_monitor", "enabled": True,
        "schedule": {"period": {"interval": 1, "unit": "MINUTES"}},
        "inputs": [{"search": {"indices": [INDEX], "query": {
            "size": 0,
            "query": {"bool": {"filter": [
                {"range": {"@timestamp": {
                    "gte": "{{period_end}}||-45m", "lte": "{{period_end}}",
                    "format": "epoch_millis"}}}]}},
            "aggs": {"by_user_ip": {
                "composite": {"size": 100, "sources": [
                    {"user_name": {"terms": {"field": "user_name"}}},
                    {"source_ip": {"terms": {"field": "source_ip"}}}]},
                "aggs": {"sequence_match": {"scripted_metric": {
                    "init_script": "state.failures = []; state.successes = [];",
                    "map_script": "long t = doc['@timestamp'].value.toInstant().toEpochMilli(); if (doc['event_auth_result'].value == 'failure') { state.failures.add(t); } else if (doc['event_auth_result'].value == 'success') { state.successes.add(t); }",
                    "combine_script": "return state;",
                    "reduce_script": "def failures = []; def successes = []; for (def st : states) { failures.addAll(st.failures); successes.addAll(st.successes); } Collections.sort(failures); Collections.sort(successes); int result = 0; for (def succ : successes) { int cnt = 0; long fifth = 0; for (def f : failures) { if (f < succ) { cnt++; if (cnt == 5) { fifth = f; } } } if (cnt >= 5 && succ - fifth <= 600000) { result = 1; } } return result;"}}}}}}}}],
        "triggers": [{"bucket_level_trigger": {
            "name": "success-after-failures", "severity": "2",
            "condition": {"parent_bucket_path": "by_user_ip",
                          "buckets_path": {"seq_var": "sequence_match"},
                          "script": {"source": "params.seq_var >= 1",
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
        {"range": {"@timestamp": {"gte": "now-5m", "lte": "now"}}}]}},
        "aggregations": {"by_user": {"terms": {"field": "user_name", "size": 100},
            "aggregations": {"by_ip": {"terms": {"field": "source_ip", "size": 100}}}}}}
    result["steps"]["window_pair_counts"] = call("POST", f"/{INDEX}/_search", agg)[1]

    debug_query = {"size": 0, "aggs": monitor["inputs"][0]["search"]["query"]["aggs"]}
    result["steps"]["agg_debug"] = dict(zip(("status", "body"),
        call("POST", f"/{INDEX}/_search", debug_query)))
    if monitor_id:
        s, b = call("POST",
                    f"/_plugins/_alerting/monitors/{monitor_id}/_execute?dryrun=false",
                    {}, timeout=120)
        result["steps"]["execute_monitor"] = {"status": s, "body": b}
        time.sleep(10)
        result["steps"]["alerts"] = call(
            "GET", f"/_plugins/_alerting/monitors/alerts?monitorId={monitor_id}&size=100")[1]
    os.makedirs("results", exist_ok=True)
    with open("results/success-after-result.json", "w") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
    print(json.dumps({"monitor_id": monitor_id,
                      "index_count": result["steps"]["index_count"],
                      "expected": result["expected_event_count"]}))

if __name__ == "__main__":
    main()
