"""Presenting result to an analyst
build_text_report() creates one text version that is printed to the console and also save as report.txt
so the two can never disagree. JSON keeps the full structured data while CSV gives one row per ranked IP"""
import csv
import json
import os
import textwrap
from collections import Counter

# CHANGED: WIDTH -> REPORT_WIDTH - the name now says what the width is for
REPORT_WIDTH = 76
# CHANGED: the non-breaking space is now a named constant - textwrap never breaks a line there, so an item and its count stay together, e.g. "192.168.1.30 (3)"
NBSP = " "

# CHANGED: LEVEL_MEANING -> LEVEL_ADVICE with new wording - each level now describes the rule that produces it (see scoring.calculate_risk), so the advice can no longer contradict the score
LEVEL_ADVICE = [
    ("CRITICAL", "A login succeeded after repeated failures from the same source. "
                 "Reset the account and review its sessions now."),
    ("HIGH", "Strong attack evidence (score 45 or more) but no confirmed compromise. "
             "Block the source and check the accounts and hosts it targeted."),
    ("MEDIUM", "Some attack evidence (score 20 to 44). Monitor the source and consider blocking it."),
    ("LOW", "Context only (score under 20), such as a watchlist match with little activity."),
]


FINDING_MEANING = {
    "success_after_failures": "Password was posibly guessed.Treat the account as required until it has been checked.",
    "allowed_after_blocked": "The Firewall had been blocking the source of a traffic from a source ,it later got through. "
                             "Check the hosts it reached and why was it allowed.",
    "brute_force": "There was repeated password guessing against the same account.",
    "password_spray": "Failed logins spread over several accounts, which is really typical of password spraying.",
    "watchlist_login": "AN IP from the watchlist has successfully logged in. Review what that account did afterwards. ",
    "port_scan": "Many different ports were tried, which is typical of mapping which services are open.",
    "many_blocked": "The firewall kept rejecting this source. The blocked traffic was stopped,but the source is persistent.",
    "watchlist": "On the watchlist, but no attack pattern was found in these logs.",
}

def format_counts(pairs):
    if not pairs:
        return "none"
    return ", ".join(f"{item}{NBSP}({count})" for item, count in pairs)

def add_wrapped(lines, label, text, label_width=23):
    prefix = f" {label:<{label_width}}: "
    wrapped = textwrap.fill(text, width=REPORT_WIDTH, initial_indent=prefix, subsequent_indent=" " * len(prefix))
    lines.append(wrapped.replace(NBSP, " "))

def section(lines, title):
    lines.append("")
    lines.append(f"-- {title} ".ljust(REPORT_WIDTH, "-"))

def build_text_report(data):
    fw, auth = data["firewall"], data["auth"]
    start, end = data["period"]
    rules = data["thresholds"]
    lines = ["=" * REPORT_WIDTH, " SOC LOG INVESTIGATION REPORT", "=" * REPORT_WIDTH]
    add_wrapped(lines, "Generated", data["generated"], 10)
    add_wrapped(lines, "Inputs", ", ".join(data["inputs"].values()), 10)
    if start:
        add_wrapped(lines, "Period", f"{start:%Y-%m-%d %H:%M} to {end:%Y-%m-%d %H:%M}", 10)
    add_wrapped(lines, "Rules", f"brute force {rules['brute_force']} | spray {rules['spray_users']} accounts "
                f"and {rules['spray_failures']} failures | scan {rules['scan_ports']} ports | "
                f"success after {rules['success_after']} failures within {rules['success_window']} min | "
                f"blocked {rules['blocked']}", 10)

    section(lines, "1.DATA QUALITY")
    quality = data["data_quality"]
    add_wrapped(lines, data["inputs"]["firewall"], f"{fw['valid_events']} valid, "
                f"{len(quality['firewall_skipped'])} malformed lines skipped")
    add_wrapped(lines, data["inputs"]["auth"], f"{auth['valid_events']} valid, "
                f"{len(quality['auth_skipped'])} malformed lines skipped")
    add_wrapped(lines, "Skipped by reason", format_counts(quality["reasons"]))

    section(lines, "2.FIREWALL SUMMARY")
    add_wrapped(lines, "Events", f"ALLOWED {fw['allowed']} | BLOCKED {fw['blocked']} | "
                f"unique source IPs {fw['unique_source_ips']}")
    add_wrapped(lines, "Top blocked source IPs", format_counts(fw["top_blocked_ips"]))
    add_wrapped(lines, "Most targeted ports", format_counts(fw["top_targeted_ports"]))
    add_wrapped(lines, "Most blocked ports", format_counts(fw["top_blocked_ports"]))

    section(lines, "3. AUTHENTICATION SUMMARY")
    add_wrapped(lines, "Events", f"SUCCESS {auth['login_success']} | FAILED {auth['login_failed']} | "
                f"LOCKED {auth['account_locked']} | LOGOUT {auth['logout']}")
    add_wrapped(lines, "Top failed-login IPs", format_counts(auth["top_failed_ips"]))
    add_wrapped(lines, "Most targeted users", format_counts(auth["top_targeted_users"]))
    add_wrapped(lines, "Locked accounts", format_counts(auth["locked_users"]))

    section(lines, "4.RANKED FINDINGS (highest first)")
    if not data["ranked"]:
        lines.append("No suspicious activity found with the current thresholds.")
    else:
        levels = Counter(r["level"] for r in data["ranked"])
        summary = ", ".join(f"{levels[name]} {name}" for name, advice in LEVEL_ADVICE if levels[name])
        add_wrapped(lines, "Ranked IPs", summary, 10)
    for result in data["ranked"]:
        lines.append("")
        lines.append(f" #{result['rank']:<3}{result['level']:<10}score {result['score']:>3}   {result['ip']}")
        for finding in result["findings"]:
            tag = f" [{finding['mitre']}]" if finding["mitre"] != "-" else ""
            lines.append(textwrap.fill(f"- {finding['evidence']}{tag}", width=REPORT_WIDTH,initial_indent="  ", subsequent_indent=" "))
        meaning = FINDING_MEANING[result["findings"][0]["type"]]
        lines.append(textwrap.fill(f"Meaning: {meaning}", width=REPORT_WIDTH,initial_indent=" ", subsequent_indent=" "))

    section(lines, "5.WATCHLIST CHECK")
    not_seen = data["watchlist_not_seen"]
    add_wrapped(lines, "Listed but not in logs", ", ".join(not_seen) if not_seen else "none")
    section(lines, "6.HOW TO READ THIS REPORT")
    for level, advice in LEVEL_ADVICE:
        add_wrapped(lines, level, advice, 9)
    lines.append("")
    lines.append(textwrap.fill(
        "Scores come from simple rules. They show an analyst what to check first; "
        "they are not proof that an address is malicious.", width=REPORT_WIDTH,
        initial_indent=" ", subsequent_indent=" "))
    lines.append("=" * REPORT_WIDTH)
    return "\n".join(lines)

def save_txt(text, out_dir):
    path = os.path.join(out_dir, "report.txt")
    with open(path, "w", encoding="utf-8") as f:
        f.write(text + "\n")
    return path

def save_json(data, out_dir):
    path = os.path.join(out_dir, "investigation.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, default=str)
    return path

def save_csv(ranked, out_dir):
    path = os.path.join(out_dir, "findings.csv")
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["rank", "ip", "level", "score", "finding_types", "mitre", "evidence"])
        for r in ranked:
            writer.writerow([
                r["rank"], r["ip"], r["level"], r["score"],
                "; ".join(f["type"] for f in r["findings"]),
                "; ".join(f["mitre"] for f in r["findings"] if f["mitre"] != "-"),
                " | ".join(f["evidence"] for f in r["findings"]),
            ])
    return path

def save_reports(data, text, out_dir):
    try:
        os.makedirs(out_dir, exist_ok=True)
        return [save_txt(text, out_dir), save_json(data, out_dir), save_csv(data["ranked"], out_dir)]
    except OSError as error:
        print(f"[ERROR] Could not save reports to '{out_dir}': {error}")
        return []