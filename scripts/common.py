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

TIMESTAMP_FMT = "%Y-%m-%dT%H:%M:%SZ"
# Between the last event of one scenario and the first event of the next.
SCENARIO_GAP_SECONDS = 60
# The last event of the whole dataset lands this many minutes before the run,
# so no event is in the future and all of them sit inside the detector /
# correlation window. With the fixed dataset (scenario durations summing to
# 22 minutes) the compressed span is 27 minutes.
LAST_EVENT_MINUTES_AGO = 3

def rebase(events, now=None):
    """Compress inter-scenario gaps and re-base onto the run time.

    Offsets inside each scenario are preserved exactly; only the gap
    between scenarios is compressed to SCENARIO_GAP_SECONDS. The last
    event is placed LAST_EVENT_MINUTES_AGO before `now` (UTC), so the
    whole dataset is in the recent past instead of stretching hours into
    the future. Ground truth is unchanged: only timestamps move.
    Identical method for both stacks. Returns (events, info) where info
    records the method and the actual event time range for the result.
    """
    parsed = [(datetime.datetime.strptime(e["timestamp"], TIMESTAMP_FMT), e)
              for e in events]
    scenarios = {}
    for t, e in parsed:
        if not e.get("scenario"):
            raise ValueError("event without scenario: cannot compress gaps")
        scenarios.setdefault(e["scenario"], []).append(t)
    # Scenario order follows each scenario's first original event.
    order = sorted(scenarios, key=lambda s: min(scenarios[s]))
    starts = {}
    cursor = datetime.timedelta(0)
    for name in order:
        starts[name] = cursor
        duration = max(scenarios[name]) - min(scenarios[name])
        cursor += duration + datetime.timedelta(seconds=SCENARIO_GAP_SECONDS)
    span = cursor - datetime.timedelta(seconds=SCENARIO_GAP_SECONDS)
    if now is None:
        now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    first_new = now - datetime.timedelta(minutes=LAST_EVENT_MINUTES_AGO) - span
    out = []
    windows = {}
    for t, e in parsed:
        offset = starts[e["scenario"]] + (t - min(scenarios[e["scenario"]]))
        new_t = first_new + offset
        e = dict(e)
        e["timestamp"] = new_t.strftime(TIMESTAMP_FMT)
        out.append(e)
        w = windows.setdefault(e["scenario"], [new_t, new_t])
        w[0] = min(w[0], new_t)
        w[1] = max(w[1], new_t)
    info = {
        "method": ("inter-scenario gaps compressed to "
                   f"{SCENARIO_GAP_SECONDS}s between scenario end and next "
                   "scenario start; intra-scenario offsets preserved exactly; "
                   f"last event {LAST_EVENT_MINUTES_AGO} minutes before run"),
        "scenario_gap_seconds": SCENARIO_GAP_SECONDS,
        "last_event_minutes_ago": LAST_EVENT_MINUTES_AGO,
        "original_first_event": min(t for t, _ in parsed).strftime(TIMESTAMP_FMT),
        "original_last_event": max(t for t, _ in parsed).strftime(TIMESTAMP_FMT),
        "rebased_first_event": first_new.strftime(TIMESTAMP_FMT),
        "rebased_last_event": (first_new + span).strftime(TIMESTAMP_FMT),
        "rebased_span_seconds": int(span.total_seconds()),
        "scenario_windows_utc": {
            name: [w[0].strftime(TIMESTAMP_FMT), w[1].strftime(TIMESTAMP_FMT)]
            for name, w in windows.items()},
    }
    return out, info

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

def resource_gate(min_cpu=4, min_ram_gb=8, min_free_disk_gb=50):
    """Gate consistent with stack-lock minimums and measured runner
    (4 CPU, 15 GiB RAM, 85 GiB free). Returns (ok, detail)."""
    import shutil
    cpu = os.cpu_count() or 0
    mem = {}
    for line in open("/proc/meminfo"):
        k, v = line.split(":", 1)
        mem[k] = int(v.split()[0]) / 1048576  # GiB
    free_disk = shutil.disk_usage("/").free / 2**30
    detail = {"cpu": cpu, "ram_total_gib": round(mem.get("MemTotal", 0), 1),
              "ram_available_gib": round(mem.get("MemAvailable", 0), 1),
              "free_disk_gib": round(free_disk, 1),
              "thresholds": {"cpu": min_cpu, "ram_gb": min_ram_gb,
                             "free_disk_gb": min_free_disk_gb}}
    ok = cpu >= min_cpu and mem.get("MemTotal", 0) >= min_ram_gb and free_disk >= min_free_disk_gb
    return ok, detail

def base_security_probe(ports):
    """Listening sockets + TLS presence per port. No credential values."""
    out = {}
    try:
        out["listening"] = subprocess.run(["ss", "-tln"], capture_output=True,
                                          text=True, timeout=20).stdout
    except Exception as e:
        out["listening"] = f"error: {e}"
    import socket, ssl as _ssl
    for port in ports:
        entry = {}
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                entry["tcp_open"] = True
                try:
                    ctx = _ssl._create_unverified_context()
                    with ctx.wrap_socket(s, server_hostname="127.0.0.1") as tls:
                        entry["tls"] = tls.version()
                except Exception:
                    entry["tls"] = None
        except Exception as e:
            entry["tcp_open"] = False
            entry["error"] = str(e)
        out[str(port)] = entry
    return out

def webhook_receiver(port=18080):
    """Local-only alert receiver; returns (server, received_list)."""
    import http.server, threading
    received = []
    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            received.append(body.decode(errors="replace")[:4000])
            self.send_response(200); self.end_headers()
        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(("127.0.0.1", port), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, received
