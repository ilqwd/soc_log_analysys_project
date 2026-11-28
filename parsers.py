import ipaddress
import sys
from datetime import datetime

TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
FIREWALL_ACTIONS = {"ALLOWED","BLOCKED"}
AUTH_EVENTS = {"LOGIN_SUCCESS","LOGIN_FAILED","ACCOUNT_LOCKED","LOGOUT"}

def split_line(line):
    parts = line.split()
    if len(parts) < 3:
        raise ValueError
    try:
        timestamp = datetime.strptime(parts[0] + " " + parts[1],TIME_FORMAT)
    except ValueError:
        raise ValueError("invalid timestamp")

    fields = {}
    for part in parts[3:]:
        if "=" in part:
            key,value = part.split("=",1)
            fields[key] = value
    return timestamp,parts[2],fields

def check_required(fields,required):
    missing = [name for name in required if not fields.get(name)]
    if missing:
        raise ValueError("missing required fields: " + ",".join(missing))

def check_ip(value,field_name):
    try:
        ipaddress.ip_address(value)
    except ValueError:
        raise ValueError(f"invalid IP address in {field_name}")

def parse_firewall_line(line):
    timestamp,action,fields = split_line(line)
    if action not in FIREWALL_ACTIONS:
        raise ValueError(f"invalid action: {action}")
    check_required(fields,["src","dst","proto","port","bytes"])
    check_ip(fields["src"],"src")
    check_ip(fields["dst"],"dst")

    if not fields["port"].isdigit():
        raise ValueError(f"Port must be a number")
    port = int(fields["port"])
    if port > 65535:
        raise ValueError(f"Out of Range.Port must be less than 65535!")
    if not fields["bytes"].isdigit():
        raise ValueError(f"Bytes must be a number")

    return {
        "time":timestamp,
        "action":action,
        "src":fields["src"],
        "dst":fields["dst"],
        "proto":fields["proto"],
        "port":port,
        "bytes":int(fields["bytes"]),
    }

def parse_auth_line(line):
    timestamp,event,fields = split_line(line)
    if event not in AUTH_EVENTS:
        raise ValueError(f"unknown event '{event}'")
    check_required(fields,["user","src","host","method"])
    check_ip(fields["src"],"src")
    return {
        "time":timestamp,
        "event":event,
        "user":fields["user"],
        "src":fields["src"],
        "host":fields["host"],
        "method":fields["method"],
    }

def load_log(path,parse_function):
    events = []
    skipped = []
    try:
        #error = replace
        #the damaged lines - fails
        with open(path,encoding="utf-8",errors="replace") as log_file:
            for line_number,line in enumerate(log_file,start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    events.append(parse_function(line))
                except ValueError as error:
                    skipped.append({"line":line_number,"reason":str(error),"text":line[:70]})
    except FileNotFoundError:
        sys.exit(f"Log file not found: {path}")
    except OSError as e:
        sys.exit(f"Could not read {path}: {e}")
    return events,skipped

def load_watchlist(path):
    watchlist = set()
    try:
        with open(path,encoding="utf-8") as ip_file:
            for line in ip_file:
                ip = line.strip()
                if not ip or line.startswith("#"):
                    continue
                try:
                    ipaddress.ip_address(ip)
                    watchlist.add(ip)
                except ValueError:
                    print(f"WARNING | Ignoring invalid IP in watchlist: {ip}")
    except OSError:
        print(f"WARNING | Watchlist not loaded ({path}).Continuing without it!")
    return watchlist
