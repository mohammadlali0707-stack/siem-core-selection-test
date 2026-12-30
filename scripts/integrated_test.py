"""Threshold brute-force test in OpenSearch Alerting (bucket-level monitor).

Scope: >=5 authentication failures for the same (user_name, source_ip)
pair within 5 minutes -> one alert per bucket. This is an Alerting
bucket-level monitor with terms grouping, not a Security Analytics
correlation rule. Synthetic data only; password only from env.
"""
import base64, json, os, ssl, time, urllib.request, urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path

BASE = "https://127.0.0.1:9200"
CTX = ssl._create_unverified_context()  # ephemeral local test container only
_pw = os.environ["OS_ADMIN_PASSWORD"]
AUTH = "Basic " + base64.b64encode(f"admin:{_pw}".encode()).decode()
INDEX = "integrated-auth-logs"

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


def iso(dt):
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def scenarios(now):
    def ev(user, ip, result, minutes_ago, scenario):
        return {"@timestamp": iso(now - timedelta(minutes=minutes_ago)),
                "user_name": user, "source_ip": ip,
                "event_auth_result": result, "service": "ssh", "scenario": scenario}
    events = []
    # P1 brute force only
    events += [ev("bf1", "192.0.2.40", "failure", 4 - i * 0.4, "P1_brute_force") for i in range(10)]
    # P2 password spraying
    for u in range(4):
        events += [ev(f"sp{u}", "192.0.2.41", "failure", 8 - u, "P2_spraying"),
                   ev(f"sp{u}", "192.0.2.41", "failure", 7.5 - u, "P2_spraying")]
    # P3 success after failures
    events += [ev("sa9", "192.0.2.42", "failure", 14 - i, "P3_success_after") for i in range(6)]
    events += [ev("sa9", "192.0.2.42", "success", 7, "P3_success_after")]
    # N1 below brute-force threshold
    events += [ev("neg1", "192.0.2.43", "failure", 3 - i * 0.5, "N1_below_threshold") for i in range(4)]
    # N2 spraying below threshold
    for u in range(3):
        events += [ev(f"ng{u}", "192.0.2.44", "failure", 6 - u, "N2_spraying_below"),
                   ev(f"ng{u}", "192.0.2.44", "failure", 5.5 - u, "N2_spraying_below")]
    # N3 success first, then failures (brute-force alert expected, no success-after alert)
    events += [ev("neg3", "192.0.2.45", "success", 16, "N3_success_first")]
    events += [ev("neg3", "192.0.2.45", "failure", 4 - i * 0.4, "N3_success_first") for i in range(6)]
    # N4 four failures then success
    events += [ev("neg4", "192.0.2.46", "failure", 12 - i, "N4_four_then_success") for i in range(4)]
    events += [ev("neg4", "192.0.2.46", "success", 7, "N4_four_then_success")]
    return events


def monitor_body(name, channel_id, window, composite_sources, sub_aggs, buckets_path, script):
    return {
        "name": name, "type": "monitor", "monitor_type": "bucket_level_monitor",
        "enabled": True,
        "schedule": {"period": {"interval": 1, "unit": "MINUTES"}},
        "inputs": [{"search": {"indices": [INDEX], "query": {
            "size": 0,
            "query": {"bool": {"filter": [
                {"range": {"@timestamp": {"gte": "{{period_end}}||-" + window,
                                          "lte": "{{period_end}}"}}}]}},
            "aggs": {"by_key": {
                "composite": {"size": 100, "sources": composite_sources},
                "aggs": sub_aggs}}}}}],
        "triggers": [{"bucket_level_trigger": {
            "name": name, "severity": "1",
            "condition": {"buckets_path": buckets_path,
                          "parent_bucket_path": "by_key",
                          "script": {"source": script, "lang": "painless"}},
            "actions": [{
                "name": name + "-webhook", "destination_id": channel_id,
                "message_template": {"source": "monitor=" + name +
                    " {{#ctx.newAlerts}}bucket_keys={{bucket_keys}}{{/ctx.newAlerts}}",
                    "lang": "mustache"},
                "throttle_enabled": False}]}}]}


PAIR = [{"user_name": {"terms": {"field": "user_name"}}},
        {"source_ip": {"terms": {"field": "source_ip"}}}]
IPONLY = [{"source_ip": {"terms": {"field": "source_ip"}}}]


def main():
    result = {"test": "opensearch-integrated-siem-sample", "index": INDEX,
              "expected_event_count": 47, "steps": {}}
    result["steps"]["health"] = wait_health()
    call("DELETE", f"/{INDEX}")
    s, b = call("PUT", f"/{INDEX}", {"mappings": {"properties": {
        "@timestamp": {"type": "date"}, "user_name": {"type": "keyword"},
        "source_ip": {"type": "ip"}, "event_auth_result": {"type": "keyword"},
        "service": {"type": "keyword"}, "scenario": {"type": "keyword"}}}})
    result["steps"]["create_index"] = {"status": s}
    channel = {"config": {"name": "integrated-webhook-channel",
               "description": "loopback receiver for integrated test",
               "config_type": "webhook", "is_enabled": True,
               "webhook": {"url": "http://127.0.0.1:8765/hook"}}}
    s, b = call("POST", "/_plugins/_notifications/configs", channel)
    channel_id = b.get("config_id", "") if isinstance(b, dict) else ""
    result["channel_id"] = channel_id
    result["steps"]["create_channel"] = {"status": s, "body": b}
    s, b = call("POST", f"/_plugins/_notifications/feature/test/{channel_id}")
    result["steps"]["manual_test_send"] = {"status": s, "body": b}
    time.sleep(3)
    monitors = {
        "brute-force": monitor_body(
            "brute-force", channel_id, "6m", PAIR, {},
            {"count_var": "_count"}, "params.count_var >= 5"),
        "password-spraying": monitor_body(
            "password-spraying", channel_id, "11m", IPONLY,
            {"distinct_users": {"cardinality": {"field": "user_name"}}},
            {"count_var": "_count", "users_var": "distinct_users"},
            "params.count_var >= 8 && params.users_var >= 4"),
        "success-after-failures": monitor_body(
            "success-after-failures", channel_id, "45m", PAIR,
            {"failures": {"filter": {"term": {"event_auth_result": "failure"}},
                          "aggs": {"last_time": {"max": {"field": "@timestamp"}}}},
             "successes": {"filter": {"term": {"event_auth_result": "success"}},
                           "aggs": {"first_time": {"min": {"field": "@timestamp"}}}}},
            {"fail_var": "failures>_count", "succ_var": "successes>_count",
             "last_fail": "failures>last_time", "first_succ": "successes>first_time"},
            "params.fail_var >= 5 && params.succ_var >= 1 && "
            "params.first_succ > params.last_fail && "
            "params.first_succ - params.last_fail <= 600000"),
    }
    # brute-force and spraying count failures only
    for key in ("brute-force", "password-spraying"):
        monitors[key]["inputs"][0]["search"]["query"]["query"]["bool"]["filter"].append(
            {"term": {"event_auth_result": "failure"}})
    result["monitor_ids"] = {}
    for name, body in monitors.items():
        s, b = call("POST", "/_plugins/_alerting/monitors", body)
        mid = b.get("_id", "") if isinstance(b, dict) else ""
        result["monitor_ids"][name] = mid
        result["steps"][f"create_{name}"] = {"status": s}
        s2, b2 = call("GET", f"/_plugins/_alerting/monitors/{mid}")
        mon = b2.get("monitor", {}) if isinstance(b2, dict) else {}
        result["steps"][f"readback_{name}"] = {
            "status": s2,
            "indices": mon.get("inputs", [{}])[0].get("search", {}).get("indices")}
    events = scenarios(datetime.now(timezone.utc))
    lines = []
    for e in events:
        lines.append(json.dumps({"index": {"_index": INDEX}}))
        lines.append(json.dumps(e))
    s, b = call("POST", "/_bulk?refresh=true", "\n".join(lines) + "\n", ndjson=True)
    result["steps"]["ingest"] = {"status": s, "errors": b.get("errors")}
    s, b = call("GET", f"/{INDEX}/_count")
    result["steps"]["index_count"] = b
    for name, mid in result["monitor_ids"].items():
        s, b = call("POST", f"/_plugins/_alerting/monitors/{mid}/_execute")
        result["steps"][f"execute_{name}"] = {"status": s, "body": b}
        s, b = call("GET", f"/_plugins/_alerting/monitors/alerts?monitorId={mid}&size=100")
        result["steps"][f"alerts_{name}"] = b
    time.sleep(5)
    Path("results").mkdir(exist_ok=True)
    Path("results/integrated-result.json").write_text(
        json.dumps(result, indent=2, ensure_ascii=False))
    print(json.dumps({"monitors": result["monitor_ids"],
                      "count": result["steps"]["index_count"]}, ensure_ascii=False))


if __name__ == "__main__":
    main()
