"""Automatic log ingestion: source log file -> Fluent Bit -> OpenSearch -> monitor -> panel API."""
import json,os,subprocess,sys,time,urllib.request,uuid
from datetime import datetime,timezone
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
import integrated_test as it
run_id=uuid.uuid4().hex[:8]
user=f"ingest_{run_id}"; control=f"control_{run_id}"
os.makedirs("results",exist_ok=True)
# reuse integrated setup for index+monitors (bulk seed is setup only, ingestion proof is file path)
it.main()
# source: only writes ordinary log lines to a file
log_path=os.path.abspath("results/source.log")
now=datetime.now(timezone.utc)
lines=[]
for i in range(6):
    lines.append(json.dumps({"@timestamp":it.iso(now),"user_name":user,"source_ip":"192.0.2.60","event_auth_result":"failure","service":"ssh","scenario":"ingest_demo","sample_id":f"{run_id}-{i}"}))
for i in range(2):
    lines.append(json.dumps({"@timestamp":it.iso(now),"user_name":control,"source_ip":"192.0.2.61","event_auth_result":"failure","service":"ssh","scenario":"ingest_control","sample_id":f"{run_id}-c{i}"}))
lines.append("this is not json {{{")
open(log_path,"w").close()
open("results/parsers.conf","w").write("[PARSER]\n    Name json\n    Format json\n    Time_Key @timestamp\n    Time_Format %Y-%m-%dT%H:%M:%SZ\n")
conf=f"""[SERVICE]
    Parsers_File /results/parsers.conf
    Flush 1
    Log_Level info
[INPUT]
    Name tcp
    Listen 127.0.0.1
    Port 5514
    Format json
[OUTPUT]
    Name opensearch
    Match *
    Host 127.0.0.1
    Port 9200
    Index {it.INDEX}
    HTTP_User admin
    HTTP_Passwd {os.environ['OS_ADMIN_PASSWORD']}
    tls On
    tls.verify Off
    Suppress_Type_Name On
"""
open("results/fluent-bit.conf","w").write(conf)
proc=subprocess.Popen(["docker","run","--rm","--network","host","-v",os.path.abspath("results")+":/results","fluent/fluent-bit:3.2.10","/fluent-bit/bin/fluent-bit","-c","/results/fluent-bit.conf"],stdout=open("results/fluent-bit.log","w"),stderr=subprocess.STDOUT)
time.sleep(5)
t0=time.time()
time.sleep(3)
import socket
sock=socket.create_connection(("127.0.0.1",5514))
for l in lines[:-1]: sock.sendall((l+"\n").encode())
sock.close()
time.sleep(2)
sock=socket.create_connection(("127.0.0.1",5514)); sock.sendall((lines[-1]+"\n").encode()); sock.close()
with open(log_path,"w") as f: f.write("\n".join(lines)+"\n")
received=0
for _ in range(60):
    time.sleep(2)
    s,b=it.call("POST",f"/{it.INDEX}/_count",{"query":{"term":{"scenario.keyword":"ingest_demo"}}})
    received=b.get("count",0)
    if received>=6: break
ingest_seconds=round(time.time()-t0,1)
# wait for periodic monitor (1 min schedule)
alert=None
for _ in range(45):
    s,b=it.call("GET","/_plugins/_alerting/monitors/alerts?size=100")
    for a in b.get("alerts",[]):
        if user in str(a.get("agg_alert_content",{}).get("bucket_keys")):
            alert=a; break
    if alert: break
    time.sleep(4)
alert_seconds=round(time.time()-t0,1)
s,b=it.call("GET","/_plugins/_alerting/monitors/alerts?size=100")
control_alert=any(control in str(a.get("agg_alert_content",{}).get("bucket_keys")) for a in b.get("alerts",[]))
proc.terminate()
result={"run_id":run_id,"produced":8,"received_demo":received,"ingest_seconds":ingest_seconds,
 "alert_found":bool(alert),"alert_id":alert.get("id") if alert else None,
 "alert_bucket":alert.get("agg_alert_content",{}).get("bucket_keys") if alert else None,
 "alert_seconds":alert_seconds,"control_alert":control_alert}
json.dump(result,open("results/ingest-result.json","w"),indent=2,ensure_ascii=False)
print(json.dumps(result,ensure_ascii=False))
assert received==6 and alert and not control_alert
