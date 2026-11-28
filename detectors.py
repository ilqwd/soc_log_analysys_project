"""Rules that look for attack patterns in the parsed events are managed here.
Every detector will return a list of findings - in a dictionary with the same four keys
so the scoring and report code can treat all detectors the same"""
from collections import Counter, defaultdict

def make_finding(ip, finding_type, evidence, mitre):
    return {"ip": ip, "type": finding_type, "evidence": evidence, "mitre": mitre}

def detect_brute_force(auth_events, threshold=10):
    failures = Counter()
    first_seen = {}
    last_seen = {}
    for e in sorted(auth_events, key=lambda event: event["time"]):
        if e["event"] == "LOGIN_FAILED":
            key = (e["src"], e["user"])
            failures[key] += 1
            first_seen.setdefault(key, e["time"])
            last_seen[key] = e["time"]
    targets = defaultdict(list)
    for (ip, user), count in failures.most_common():
        if count >= threshold:
            minutes = (last_seen[(ip, user)] - first_seen[(ip, user)]).total_seconds() / 60
            targets[ip].append(f"{user} ({count} failures in {minutes:.0f} min)")

    findings = []
    for ip, users in targets.items():
        evidence = "Brute force against: " + ", ".join(users)
        findings.append(make_finding(ip, "brute_force", evidence, "T1110.001"))
    return findings

def detect_password_spray(auth_events, min_users=3, min_failures=10):
    users_by_ip = defaultdict(set)
    failures_by_ip = Counter()
    lockouts_by_ip = Counter()
    for e in auth_events:
        if e["event"] == "LOGIN_FAILED":
            users_by_ip[e["src"]].add(e["user"])
            failures_by_ip[e["src"]] += 1
        elif e["event"] == "ACCOUNT_LOCKED":
            lockouts_by_ip[e["src"]] += 1
    findings = []
    for ip, users in users_by_ip.items():
        if len(users) >= min_users and failures_by_ip[ip] >= min_failures:
            evidence = (f"{failures_by_ip[ip]} failed logins across {len(users)} accounts "
                        f"({', '.join(sorted(users))})")
            if lockouts_by_ip[ip]:
                evidence += f"; {lockouts_by_ip[ip]} ACCOUNT_LOCKED events recorded from this IP"
            findings.append(make_finding(ip, "password_spray", evidence, "T1110.003"))
    return findings

def detect_port_scan(fw_events, min_ports=10):
    ports_by_ip = defaultdict(set)
    times_by_ip = defaultdict(list)
    for e in fw_events:
        ports_by_ip[e["src"]].add(e["port"])
        times_by_ip[e["src"]].append(e["time"])
    findings = []
    for ip, ports in ports_by_ip.items():
        if len(ports) >= min_ports:
            minutes = (max(times_by_ip[ip]) - min(times_by_ip[ip])).total_seconds() / 60
            evidence = f"{len(ports)} different ports contacted within {minutes:.0f} minutes"
            findings.append(make_finding(ip, "port_scan", evidence, "T1046"))
    return findings

def detect_success_after_failures(auth_events, min_failures=5, max_gap_minutes=60):
    failures = Counter()
    last_attempt = {}
    findings = []
    for e in sorted(auth_events, key=lambda event: event["time"]):
        if e["event"] not in ("LOGIN_FAILED", "LOGIN_SUCCESS"):
            continue
        key = (e["src"], e["user"])
        if key in last_attempt:
            gap_minutes = (e["time"] - last_attempt[key]).total_seconds() / 60
            if gap_minutes > max_gap_minutes:
                failures[key] = 0
        last_attempt[key] = e["time"]
        if e["event"] == "LOGIN_FAILED":
            failures[key] += 1
        elif e["event"] == "LOGIN_SUCCESS":
            if failures[key] >= min_failures:
                evidence = (f"{failures[key]} failed logins, then LOGIN_SUCCESS as "
                            f"'{e['user']}' on {e['host']} at {e['time']:%Y-%m-%d %H:%M}")
                findings.append(make_finding(e["src"], "success_after_failures", evidence, "T1078"))
            failures[key] = 0
    return findings

def detect_many_blocked(fw_events, threshold=20):
    blocked = Counter()
    ports = defaultdict(Counter)
    for e in fw_events:
        if e["action"] == "BLOCKED":
            blocked[e["src"]] += 1
            ports[e["src"]][e["port"]] += 1
    findings = []
    for ip, count in blocked.items():
        if count >= threshold:
            top_port, top_count = ports[ip].most_common(1)[0]
            if top_count * 2 >= count:
                detail = f"mostly port {top_port}"
            else:
                detail = f"spread over {len(ports[ip])} ports"
            evidence = f"{count} blocked connections ({detail})"
            findings.append(make_finding(ip, "many_blocked", evidence, "-"))
    return findings

def detect_allowed_after_blocked(fw_events, min_blocked=20):
    blocked = Counter()
    first_block = {}
    allowed = defaultdict(list)
    for e in sorted(fw_events, key=lambda event: event["time"]):
        ip = e["src"]
        if e["action"] == "BLOCKED":
            blocked[ip] += 1
            first_block.setdefault(ip, e["time"])
        elif ip in first_block:
            allowed[ip].append(e)
    findings = []
    for ip, events in allowed.items():
        if blocked[ip] >= min_blocked:
            ports = ", ".join(str(port) for port in sorted({e["port"] for e in events}))
            evidence = (f"{len(events)} connection(s) ALLOWED after being blocked, first at "
                        f"{events[0]['time']:%Y-%m-%d %H:%M} (port(s) {ports})")
            findings.append(make_finding(ip, "allowed_after_blocked", evidence, "-"))
    return findings

def check_watchlist(fw_events, auth_events, watchlist):
    seen = {e["src"] for e in fw_events} | {e["src"] for e in auth_events}
    findings = []
    for ip in sorted(watchlist):
        if ip not in seen:
            continue

        allowed = sum(1 for e in fw_events if e["src"] == ip and e["action"] == "ALLOWED")
        logins = [e for e in auth_events if e["src"] == ip and e["event"] == "LOGIN_SUCCESS"]
        evidence = f"On the watchlist: {allowed} allowed connection(s), {len(logins)} successful login(s)"
        findings.append(make_finding(ip, "watchlist", evidence, "-"))
        for e in logins:
            evidence = f"Watchlist IP logged in as '{e['user']}' on {e['host']} at {e['time']:%Y-%m-%d %H:%M}"
            findings.append(make_finding(ip, "watchlist_login", evidence, "-"))
    not_seen = sorted(watchlist - seen)
    return findings, not_seen

def run_all_detectors(fw_events, auth_events, thresholds):
    findings = []
    findings += detect_success_after_failures(auth_events, thresholds["success_after"], thresholds["success_window"])
    findings += detect_brute_force(auth_events, thresholds["brute_force"])
    findings += detect_password_spray(auth_events, thresholds["spray_users"], thresholds["spray_failures"])
    findings += detect_port_scan(fw_events, thresholds["scan_ports"])
    findings += detect_many_blocked(fw_events, thresholds["blocked"])
    findings += detect_allowed_after_blocked(fw_events, thresholds["blocked"])
    return findings
