import json,os,sys,time,urllib.request,base64
from datetime import datetime,timedelta,timezone
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
import integrated_test as it
now=datetime.now(timezone.utc); lines=[]
for i in range(6):
    e={"@timestamp":it.iso(now-timedelta(minutes=3-i*0.4)),"user_name":"demo_043239","source_ip":"192.0.2.99","event_auth_result":"failure","service":"ssh","scenario":"panel_demo_live"}
    lines+=[json.dumps({"index":{"_index":it.INDEX}}),json.dumps(e)]
s,b=it.call("POST","/_bulk?refresh=true","\n".join(lines)+"\n",ndjson=True)
print("ingest",s,b.get("errors"))
s,b=it.call("GET","/_plugins/_alerting/monitors/_search",{"query":{"match":{"monitor.name":"brute-force"}}})
hits=b.get("hits",{}).get("hits",[]); mid=hits[0]["_id"]
s,b=it.call("POST",f"/_plugins/_alerting/monitors/{mid}/_execute")
print("execute",s)
