from datetime import datetime
import re
def parse_time(ts):
    return datetime.strptime(ts,"%Y-%m-%d %H:%M")

#auth log normalize
def normalize_auth(line):
    match=re.search(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}) (\w+) (\w+) (Failed|Success) authentication from ([\d.]+)",line)
    if not match:
        return None
    
    return{
        "timestamp":parse_time(match.group(1)),
        "event_type":"auth_fail" if match.group(4) == "Failed" else "auth_success",
        "user": match.group(2),
        "source_ip": match.group(5),
        "resource": match.group(3),
        "severity":"low"
    }

def normalize_FIM(line):
    match=re.search(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}) (.+) MODIFIED (\w+)",line)
    if not match:
        return None
    return{
        "timestamp":parse_time(match.group(1)),
        "event_type":"file_change",
        "user": match.group(3),
        "source_ip": None,
        "resource": match.group(2),
        "severity":"high"
    }

def normalize_system(line):
    match=re.search(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}) sudo command executed by (\w+)",line)
    if not match:
        return None
    return {
        "timestamp":parse_time(match.group(1)),
        "event_type":"privilege_use",
        "user":match.group(2),
        "source_ip":None,
        "resource":"sudo",
        "severity":"medium"
    }

def collect_event():
    events=[]
    with open("E:\\defensive project 2026\\MiniSOC\\logs\\auth.log") as f:
        for line in f:
            e= normalize_auth(line)
            if e:
                events.append(e)

    with open("E:\\defensive project 2026\\MiniSOC\\logs\\file_alerts.log") as f:
        for line in f:
            e=normalize_FIM(line)
            if e:
                events.append(e)

    with open("E:\\defensive project 2026\\MiniSOC\\logs\\system.log") as f:
        for line in f:
            e=normalize_system(line)
            if e:
                events.append(e)

    return sorted(events,key=lambda x:x["timestamp"])