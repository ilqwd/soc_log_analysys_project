import ipaddress
import sys
from datetime import datetime

TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
FIREWALL_ACTIONS = {"ALLOWED","BLOCKED"}
AUTH_EVENTS = {"LOGIN_SUCCESS","LOGIN_FAILED","ACCOUNT_LOCKED","LOGOUT"}

"""spliting a raw line into timestamp,keyword and fields.
Also rises valueerror if the line is too short or the stamp is invalid."""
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

"""Rising Value Error and naming every field that was missing"""
def check_required(fields,required):
    missing = [name for name in required if not fields.get(name)]
    if missing:
        raise ValueError("missing required fields: " + ",".join(missing))

"""Rising error if ipv 4/6 is not a valid value"""
def check_ip(value,field_name):
    try:
        ipaddress.ip_address(value)
    except ValueError:
        raise ValueError(f"invalid IP address in {field_name}")

    """Turn on firewall.log line into an event dictionary or raise ValueError"""
def parse_firewall_log(line):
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
"""authentication.log into an event dictionary or raise ValueError"""
def parse_auth_line(line):
    timestamp,event,fields = split_line(line)
    if event not in AUTH_EVENTS:
        raise ValueError(f"invalid event '{action}'")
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
