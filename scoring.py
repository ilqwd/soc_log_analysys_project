"""Rule book with plain data at the top"""
from collections import defaultdict

WEIGHTS = {
    "success_after_failures": 60,
    "allowed_after_blocked": 30,
    "brute_force": 25,
    "password_spray": 30,
    "watchlist_login": 25,
    "port_scan": 20,
    "many_blocked": 15,
    "watchlist": 5,
}
LEVEL_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

def calculate_risk(finding_types):
    types = set(finding_types)
    score = min(sum(WEIGHTS.get(t, 0) for t in types), 100)
    if "success_after_failures" in types:
        level = "CRITICAL"
    elif score >= 45:
        level = "HIGH"
    elif score >= 20:
        level = "MEDIUM"
    else:
        level = "LOW"
    return score, level

def score_ips(findings):
    findings_by_ip = defaultdict(list)
    for finding in findings:
        findings_by_ip[finding["ip"]].append(finding)

    results = []
    for ip, ip_findings in findings_by_ip.items():
        ip_findings.sort(key=lambda f: WEIGHTS.get(f["type"], 0), reverse=True)
        score, level = calculate_risk([f["type"] for f in ip_findings])
        results.append({"ip": ip, "score": score, "level": level, "findings": ip_findings})
    results.sort(key=lambda r: (LEVEL_ORDER[r["level"]], -r["score"], r["ip"]))
    for rank, result in enumerate(results, start=1):
        result["rank"] = rank
    return results