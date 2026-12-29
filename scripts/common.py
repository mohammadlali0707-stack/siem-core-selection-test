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
    """Shift fixed dataset timestamps so the first event is 5 minutes ago,
    preserving all offsets. Identical method for both stacks; recorded."""
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    first = min(datetime.datetime.strptime(e["timestamp"], fmt) for e in events)
    base = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) - datetime.timedelta(minutes=5)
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
