"""Shared helpers: resource record, dataset re-basing, ground-truth matching.
Synthetic data only. No credentials are printed by this module."""
import datetime, hashlib, json, os, subprocess, time

def resources():
    out = {}
    for name, cmd in [("nproc", ["nproc"]), ("free", ["free", "-h"]),
                      ("df", ["df", "-h", "/"]), ("docker", ["docker", "--version"])]:
        try:
            out[name] = subprocess.run(cmd, capture_output=True, text=True, timeout=20).stdout.strip()
        except Exception as e:  # recorded, not fatal
            out[name] = f"error: {e}"
    out["vm_max_map_count"] = open("/proc/sys/vm/max_map_count").read().strip()
    return out

def load_events(path="data/synthetic-auth-logs.ndjson"):
    raw = open(path, "rb").read()
    events = [json.loads(line) for line in raw.decode().splitlines() if line.strip()]
    return events, hashlib.sha256(raw).hexdigest()

def rebase(events):
    """Shift fixed dataset timestamps so the first event is 2 hours ago,
    preserving all offsets. Identical method for both stacks; recorded."""
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    first = min(datetime.datetime.strptime(e["timestamp"], fmt) for e in events)
    base = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) - datetime.timedelta(hours=2)
    shift = base - first
    out = []
    for e in events:
        e = dict(e)
        e["timestamp"] = (datetime.datetime.strptime(e["timestamp"], fmt) + shift).strftime(fmt)
        out.append(e)
    return out, str(shift)

GROUND_TRUTH = {
    "S1_normal_login": {"expect": "no_alert"},
    "S2_brute_force": {"expect": "alert", "user": "alice", "src_ip": "203.0.113.50"},
    "S3_success_after_failures": {"expect": "alert", "user": "carol", "src_ip": "203.0.113.51"},
    "S4_password_spraying": {"expect": "alert", "src_ip": "203.0.113.52"},
    "S5_sudo_escalation": {"expect": "alert_or_searchable", "user": "dave"},
    "S6_negative_control": {"expect": "no_alert", "user": "erin"},
}

def write_result(name, payload):
    os.makedirs("results", exist_ok=True)
    path = f"results/{name}.json"
    with open(path, "w") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)
    print(f"result written: {path}")
    return path
