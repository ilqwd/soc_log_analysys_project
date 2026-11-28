"""Main purpose of analysys.py is to show basic statistics for the firewall and authentication logs.
These functions are designed to only count,so it doesnt decide what is suspicious"""
from collections import Counter

def analyse_firewall(events, top_n=5):
    blocked = [e for e in events if e["action"] == "BLOCKED"]
    actions = Counter(e["action"] for e in events)

    return {
        "valid_events": len(events),
        "allowed": actions["ALLOWED"],
        "blocked": actions["BLOCKED"],
        "unique_source_ips": len({e["src"] for e in events}),
        "top_blocked_ips": Counter(e["src"] for e in blocked).most_common(top_n),
        "top_targeted_ports": Counter(e["port"] for e in events).most_common(top_n),
        "top_blocked_ports": Counter(e["port"] for e in blocked).most_common(top_n),
    }
def analyse_auth(events, top_n=5):
    failed = [e for e in events if e["event"] == "LOGIN_FAILED"]
    locked = [e for e in events if e["event"] == "ACCOUNT_LOCKED"]
    counts = Counter(e["event"] for e in events)

    return {
        "valid_events": len(events),
        "login_success": counts["LOGIN_SUCCESS"],
        "login_failed": counts["LOGIN_FAILED"],
        "account_locked": counts["ACCOUNT_LOCKED"],
        "logout": counts["LOGOUT"],
        "unique_source_ips": len({e["src"] for e in events}),
        "top_failed_ips": Counter(e["src"] for e in failed).most_common(top_n),
        "top_targeted_users": Counter(e["user"] for e in failed).most_common(top_n),
        "locked_users": Counter(e["user"] for e in locked).most_common(top_n),
    }

def count_reasons(skipped):
    return Counter(item["reason"] for item in skipped).most_common()

def time_range(*event_lists):
    times = [e["time"] for events in event_lists for e in events]
    if not times:
        return None, None
    return min(times), max(times)
